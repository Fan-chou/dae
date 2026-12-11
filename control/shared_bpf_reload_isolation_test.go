/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
)

func TestPreparedSharedBpfReloadRollbackDoesNotPolluteLiveGlobalsOrFakeIP(t *testing.T) {
	prevCache := getFailedQuicDcidCache()
	prevMark := soMarkFromDae.Load()
	defer func() {
		SetFailedQuicDcidCache(prevCache)
		SetAnyfromSoMark(prevMark)
	}()

	dir := t.TempDir()
	activeV4 := netip.MustParsePrefix("198.18.0.0/24")
	candidateV4 := netip.MustParsePrefix("198.19.0.0/24")

	store := NewFakeIPStore(dir, 16)
	if err := store.Open(activeV4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	liveCache := newFailedQuicDcidCache(64)
	SetFailedQuicDcidCache(liveCache)
	SetAnyfromSoMark(0x1111)

	ctx := WithFakeIPStore(context.Background(), store)

	// Candidate 1: prepared shared-BPF reload changes FakeIP range and globals,
	// then aborts and closes before CommitPreparedDatapath.
	candCtx, candCancel := context.WithCancel(ctx)
	cand1 := &ControlPlane{
		ctx:                       candCtx,
		cancel:                    candCancel,
		log:                       logrus.New(),
		preparedDatapathCommit:    true,
		sharedBpfReload:           true,
		pendingGlobalRuntimeApply: true,
		pendingFakeIPKernelSync:   true,
		soMarkFromDae:             0x2222,
		controlPlaneUDPRuntime: controlPlaneUDPRuntime{
			failedQuicDcidCache: newFailedQuicDcidCache(64),
		},
	}
	if err := cand1.initFakeIP(candCtx, cand1.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: candidateV4.String(),
		},
	}, nil, nil); err != nil {
		t.Fatalf("cand1.initFakeIP: %v", err)
	}

	// Simulate rollback / failure before cutover: close cand1 without committing.
	cand1.cancel()
	if err := cand1.closeTail(); err != nil {
		t.Fatalf("cand1.closeTail: %v", err)
	}

	// Live globals and active FakeIP pool must be completely untouched.
	if got := getFailedQuicDcidCache(); got != liveCache {
		t.Fatalf("live failedQuicDcidCache mutated/cleared after aborted candidate: got=%p want=%p", got, liveCache)
	}
	if got := soMarkFromDae.Load(); got != 0x1111 {
		t.Fatalf("live soMarkFromDae = 0x%x, want 0x1111", got)
	}
	active, _ := store.Prefixes()
	if len(active) == 0 || active[0] != activeV4 {
		t.Fatalf("live FakeIP active prefixes = %v, want %s untouched", active, activeV4)
	}

	// Candidate 2: same preparation, now committing via CommitPreparedDatapath.
	cand2Ctx, cand2Cancel := context.WithCancel(ctx)
	defer cand2Cancel()
	cand2Cache := newFailedQuicDcidCache(64)
	cand2 := &ControlPlane{
		ctx:                       cand2Ctx,
		cancel:                    cand2Cancel,
		log:                       logrus.New(),
		preparedDatapathCommit:    true,
		sharedBpfReload:           true,
		pendingGlobalRuntimeApply: true,
		pendingFakeIPKernelSync:   true,
		soMarkFromDae:             0x3333,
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

	if got := getFailedQuicDcidCache(); got != cand2Cache {
		t.Fatalf("after commit failedQuicDcidCache = %p, want %p", got, cand2Cache)
	}
	if got := soMarkFromDae.Load(); got != 0x3333 {
		t.Fatalf("after commit soMarkFromDae = 0x%x, want 0x3333", got)
	}
	active, _ = store.Prefixes()
	if len(active) == 0 || active[0] != candidateV4 {
		t.Fatalf("after commit FakeIP active prefixes = %v, want %s", active, candidateV4)
	}

	// Simulate post-commit rollback (e.g. listener publish or TC hook flip failed):
	// restoring the previous generation must roll back FakeIP ranges and globals.
	livePlane := &ControlPlane{
		log:                    logrus.New(),
		soMarkFromDae:          0x1111,
		fakeIPConfiguredEnable: true,
		fakeIPConfiguredInet4:  activeV4,
		fakeIPSharedStore:      store,
		controlPlaneUDPRuntime: controlPlaneUDPRuntime{
			failedQuicDcidCache: liveCache,
		},
	}
	if err := livePlane.RestoreSharedRuntimeStateForReloadRollback(); err != nil {
		t.Fatalf("RestoreSharedRuntimeStateForReloadRollback: %v", err)
	}
	if got := getFailedQuicDcidCache(); got != liveCache {
		t.Fatalf("after rollback failedQuicDcidCache = %p, want %p", got, liveCache)
	}
	if got := soMarkFromDae.Load(); got != 0x1111 {
		t.Fatalf("after rollback soMarkFromDae = 0x%x, want 0x1111", got)
	}
	active, _ = store.Prefixes()
	if len(active) == 0 || active[0] != activeV4 {
		t.Fatalf("after rollback FakeIP active prefixes = %v, want %s", active, activeV4)
	}
}
