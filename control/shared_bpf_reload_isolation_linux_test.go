//go:build linux && !dae_stub_ebpf

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func TestPreparedSharedBpfReloadRollbackPreservesKernelFakeIPLpmMap(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    20,
		ValueSize:  4,
		MaxEntries: 64,
		Flags:      unix.BPF_F_NO_PREALLOC,
	})
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("BPF privileges unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer m.Close()

	prevCache := getFailedQuicDcidCache()
	prevMark := soMarkFromDae.Load()
	defer func() {
		SetFailedQuicDcidCache(prevCache)
		SetAnyfromSoMark(prevMark)
	}()

	activeV4 := netip.MustParsePrefix("198.18.0.0/24")
	candidateV4 := netip.MustParsePrefix("198.19.0.0/24")
	store := NewFakeIPStore(t.TempDir(), 16)
	if err := store.Open(activeV4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	objects := &bpfObjects{}
	objects.FakeipLpmMap = m
	liveCore := &controlPlaneCore{}
	liveCore.bpf.Store(objects)

	liveCache := newFailedQuicDcidCache(64)
	SetFailedQuicDcidCache(liveCache)
	SetAnyfromSoMark(0x4444)

	livePlane := &ControlPlane{
		core: liveCore,
	}
	livePlane.fakeIPPolicy = NewFakeIPPolicy(config.FakeIP{Enable: true}, store, nil, nil, 1)
	if err := livePlane.syncFakeIPKernelPrefixes(); err != nil {
		t.Fatalf("live syncFakeIPKernelPrefixes: %v", err)
	}

	// Build a shared-BPF prepared candidate that disables FakeIP (or switches range)
	// and fails before CommitPreparedDatapath.
	ctx := WithFakeIPStore(context.Background(), store)
	candCtx, candCancel := context.WithCancel(ctx)
	cand := &ControlPlane{
		ctx:                       candCtx,
		cancel:                    candCancel,
		core:                      liveCore,
		log:                       logrus.New(),
		preparedDatapathCommit:    true,
		sharedBpfReload:           true,
		pendingGlobalRuntimeApply: true,
		pendingFakeIPKernelSync:   true,
		soMarkFromDae:             0x5555,
		controlPlaneUDPRuntime: controlPlaneUDPRuntime{
			failedQuicDcidCache: newFailedQuicDcidCache(64),
		},
	}
	if err := cand.initFakeIP(candCtx, cand.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: candidateV4.String(),
		},
	}, nil, nil); err != nil {
		t.Fatalf("cand.initFakeIP: %v", err)
	}
	cand.cancel()
	if err := cand.closeTail(); err != nil {
		t.Fatalf("cand.closeTail: %v", err)
	}

	// Kernel FakeipLpmMap must still trap activeV4 and must NOT contain candidateV4.
	var val uint32
	if err := m.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.18.0.7/32")), &val); err != nil {
		t.Fatalf("live FakeipLpmMap lost active prefix after candidate rollback: %v", err)
	}
	if err := m.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.19.0.7/32")), &val); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("candidate prefix leaked into live FakeipLpmMap before commit: err=%v", err)
	}
	if got := getFailedQuicDcidCache(); got != liveCache {
		t.Fatalf("live failedQuicDcidCache polluted: got=%p want=%p", got, liveCache)
	}
	if got := soMarkFromDae.Load(); got != 0x4444 {
		t.Fatalf("live soMarkFromDae polluted: got=0x%x want=0x4444", got)
	}

	// Now commit a valid candidate sharing the same BPF map and confirm LPM updates.
	cand2Ctx, cand2Cancel := context.WithCancel(ctx)
	defer cand2Cancel()
	cand2Cache := newFailedQuicDcidCache(64)
	cand2 := &ControlPlane{
		ctx:                       cand2Ctx,
		cancel:                    cand2Cancel,
		core:                      liveCore,
		log:                       logrus.New(),
		preparedDatapathCommit:    true,
		sharedBpfReload:           true,
		pendingGlobalRuntimeApply: true,
		pendingFakeIPKernelSync:   true,
		soMarkFromDae:             0x6666,
		controlPlaneUDPRuntime: controlPlaneUDPRuntime{
			failedQuicDcidCache: cand2Cache,
		},
	}
	if err := cand2.initFakeIP(cand2Ctx, cand2.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: candidateV4.String(),
		},
	}, nil, nil); err != nil {
		t.Fatalf("cand2.initFakeIP: %v", err)
	}
	if err := cand2.CommitPreparedDatapath(); err != nil {
		t.Fatalf("cand2.CommitPreparedDatapath: %v", err)
	}
	if err := m.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.19.0.7/32")), &val); err != nil {
		t.Fatalf("committed candidate prefix missing from FakeipLpmMap: %v", err)
	}
	if got := getFailedQuicDcidCache(); got != cand2Cache {
		t.Fatalf("committed failedQuicDcidCache = %p, want %p", got, cand2Cache)
	}
	if got := soMarkFromDae.Load(); got != 0x6666 {
		t.Fatalf("committed soMarkFromDae = 0x%x, want 0x6666", got)
	}

	// Post-commit rollback (e.g. TC hook flip or listener publish failed after
	// CommitPreparedDatapath): RebuildReloadDatapath on livePlane must restore
	// FakeIPStore active range, FakeipLpmMap, MacAssocEnabled, and globals.
	livePlane.fakeIPConfiguredEnable = true
	livePlane.fakeIPConfiguredInet4 = activeV4
	livePlane.fakeIPSharedStore = store
	livePlane.soMarkFromDae = 0x4444
	livePlane.failedQuicDcidCache = liveCache
	if err := livePlane.RebuildReloadDatapath(); err != nil {
		t.Fatalf("livePlane.RebuildReloadDatapath: %v", err)
	}
	if err := m.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.18.0.7/32")), &val); err != nil {
		t.Fatalf("after post-commit rollback FakeipLpmMap missing active prefix: %v", err)
	}
	if err := m.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.19.0.7/32")), &val); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("after post-commit rollback candidate prefix still in FakeipLpmMap: err=%v", err)
	}
	if store.Contains(netip.MustParseAddr("198.19.0.7")) {
		t.Error("after post-commit rollback candidate prefix still claimed by FakeIPStore")
	}
	if got := getFailedQuicDcidCache(); got != liveCache {
		t.Fatalf("after post-commit rollback failedQuicDcidCache = %p, want %p", got, liveCache)
	}
	if got := soMarkFromDae.Load(); got != 0x4444 {
		t.Fatalf("after post-commit rollback soMarkFromDae = 0x%x, want 0x4444", got)
	}

	// Fresh-BPF reload (DelayDatapathCommit=true, sharedBpfReload=false) changing
	// FakeIP range: pendingFakeIPRangeApply defers store.ApplyRanges, so LPM sync
	// on the candidate's fresh map must also run at CommitPreparedDatapath.
	freshMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    20,
		ValueSize:  4,
		MaxEntries: 64,
		Flags:      unix.BPF_F_NO_PREALLOC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer freshMap.Close()
	freshObjects := &bpfObjects{}
	freshObjects.FakeipLpmMap = freshMap
	freshCore := &controlPlaneCore{}
	freshCore.bpf.Store(freshObjects)

	freshCtx, freshCancel := context.WithCancel(ctx)
	defer freshCancel()
	freshCand := &ControlPlane{
		ctx:                    freshCtx,
		cancel:                 freshCancel,
		core:                   freshCore,
		log:                    logrus.New(),
		preparedDatapathCommit: true,
		sharedBpfReload:        false,
	}
	if err := freshCand.initFakeIP(freshCtx, freshCand.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: candidateV4.String(),
		},
	}, nil, nil); err != nil {
		t.Fatalf("freshCand.initFakeIP: %v", err)
	}
	if freshCand.pendingFakeIPRangeApply == nil {
		t.Fatal("freshCand.pendingFakeIPRangeApply = nil, want deferred range apply")
	}
	freshCand.pendingFakeIPKernelSync = true
	if err := freshCand.CommitPreparedDatapath(); err != nil {
		t.Fatalf("freshCand.CommitPreparedDatapath: %v", err)
	}
	if err := freshMap.Lookup(cidrToBpfLpmKey(netip.MustParsePrefix("198.19.0.7/32")), &val); err != nil {
		t.Fatalf("fresh-BPF candidate FakeipLpmMap missing new range after commit: %v", err)
	}

	// DNS-only FakeIP LPM Update failure during CommitPreparedDatapath must
	// return an error (never swallow it) and roll back the shared FakeIPStore.
	closedMap, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    20,
		ValueSize:  4,
		MaxEntries: 4,
		Flags:      unix.BPF_F_NO_PREALLOC,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = closedMap.Close() // closed fd forces FakeipLpmMap.Update to fail
	failObjects := &bpfObjects{}
	failObjects.FakeipLpmMap = closedMap
	failCore := &controlPlaneCore{}
	failCore.bpf.Store(failObjects)

	failV4 := netip.MustParsePrefix("198.20.0.0/24")
	failCtx, failCancel := context.WithCancel(ctx)
	defer failCancel()
	failCand := &ControlPlane{
		ctx:                     failCtx,
		cancel:                  failCancel,
		core:                    failCore,
		log:                     logrus.New(),
		preparedDatapathCommit:  true,
		sharedBpfReload:         true,
		pendingFakeIPKernelSync: true,
	}
	if err := failCand.initFakeIP(failCtx, failCand.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: failV4.String(),
		},
	}, nil, nil); err != nil {
		t.Fatalf("failCand.initFakeIP: %v", err)
	}
	if err := failCand.CommitPreparedDatapath(); err == nil {
		t.Fatal("CommitPreparedDatapath succeeded despite DNS FakeIP LPM Update failure")
	}
	activeAfterFail, _ := store.Prefixes()
	if store.Contains(netip.MustParseAddr("198.20.0.10")) {
		t.Errorf("failed candidate range still treated as FakeIP")
	}
	if len(activeAfterFail) == 0 || activeAfterFail[0] != candidateV4 {
		t.Fatalf("FakeIPStore was not rolled back after LPM Update failure: got %v, want %s", activeAfterFail, candidateV4)
	}
}
