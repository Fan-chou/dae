/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
)

type syntheticEncapLink struct {
	netlink.LinkAttrs
}

func (l *syntheticEncapLink) Attrs() *netlink.LinkAttrs { return &l.LinkAttrs }
func (l *syntheticEncapLink) Type() string            { return "synthetic" }

func TestLinkHdrLenCellularEncapTypes(t *testing.T) {
	core := &controlPlaneCore{log: logrus.New()}
	for _, tc := range []struct {
		encap string
		want  uint32
	}{
		{"none", consts.LinkHdrLen_None},
		{"ipip", consts.LinkHdrLen_None},
		{"ppp", consts.LinkHdrLen_None},
		{"tun", consts.LinkHdrLen_None},
		{"rawip", consts.LinkHdrLen_None},
		{"unknown519", consts.LinkHdrLen_None},
		{"ether", consts.LinkHdrLen_Ethernet},
	} {
		got := core.linkHdrLen(&syntheticEncapLink{LinkAttrs: netlink.LinkAttrs{EncapType: tc.encap}})
		if got != tc.want {
			t.Fatalf("linkHdrLen(%q) = %d, want %d", tc.encap, got, tc.want)
		}
	}
}

func TestTxChecksumFeaturesToDisable(t *testing.T) {
	features := map[string]bool{
		"tx-checksumming":        true,
		"tx-checksum-ip-generic": true,
		"tx-checksum-ipv4":       false,
		"tx-checksum-ipv6":       true,
		"tx-checksum-sctp":       false,
		"rx-checksumming":        true,
		"tx-scatter-gather":      true,
	}
	got := txChecksumFeaturesToDisable(features)
	if len(got) != 3 {
		t.Fatalf("expected 3 features to disable, got %v", got)
	}
	for _, k := range []string{"tx-checksumming", "tx-checksum-ip-generic", "tx-checksum-ipv6"} {
		v, ok := got[k]
		if !ok || v {
			t.Fatalf("expected %q=false in %v", k, got)
		}
	}
}

type testResponseConnSlot struct {
	ptr atomic.Pointer[Anyfrom]
}

func (s *testResponseConnSlot) Load() *Anyfrom                          { return s.ptr.Load() }
func (s *testResponseConnSlot) Swap(next *Anyfrom)                      { s.ptr.Swap(next) }
func (s *testResponseConnSlot) CompareAndSwap(old, next *Anyfrom) bool  { return s.ptr.CompareAndSwap(old, next) }

func TestSendPktDiscardsSymmetricSlotOnBindAddrMismatch(t *testing.T) {
	prevPool := DefaultAnyfromPool
	pool := NewAnyfromPool()
	mismatchAddr := netip.MustParseAddrPort("2.2.2.2:443")
	failed := &Anyfrom{ttl: time.Minute, soMark: 0x100, bindAddr: mismatchAddr}
	failed.failed.Store(true)
	failed.expiresAtNano.Store(time.Now().Add(time.Minute).UnixNano())
	k := anyfromPoolKey{lAddr: mismatchAddr, soMark: 0x100}
	s := pool.shardForKey(k)
	s.mu.Lock()
	s.pool[k] = failed
	s.mu.Unlock()
	DefaultAnyfromPool = pool
	t.Cleanup(func() { DefaultAnyfromPool = prevPool })

	var slot testResponseConnSlot
	cached := &Anyfrom{
		soMark:   0x100,
		bindAddr: netip.MustParseAddrPort("1.1.1.1:443"),
	}
	slot.Swap(cached)
	// Mismatched bind address (2.2.2.2:443) must discard the cached socket.
	_ = sendPktWithReplyObservation(
		logrus.New(),
		[]byte("x"),
		mismatchAddr,
		netip.MustParseAddrPort("192.0.2.1:5000"),
		0x100,
		&slot,
		nil,
		nil,
	)
	if slot.Load() != nil {
		t.Fatal("expected symmetric response slot to be cleared on bindAddr mismatch")
	}
}

func TestBPFSpecCacheWeakDropAndIdleFlush(t *testing.T) {
	var loads atomic.Int32
	var flushes atomic.Int32
	cache := newBPFSpecCache(40*time.Millisecond, func() (*ebpf.CollectionSpec, error) {
		loads.Add(1)
		return &ebpf.CollectionSpec{}, nil
	}, func() {
		flushes.Add(1)
	})
	spec, err := cache.load()
	if err != nil || spec == nil {
		t.Fatalf("load failed: %v", err)
	}
	spec2, err := cache.load()
	if err != nil || spec2 != spec {
		t.Fatalf("expected cached spec reuse while strongly referenced")
	}
	if loads.Load() != 1 {
		t.Fatalf("loads = %d, want 1", loads.Load())
	}
	// Release strong references and wait for idle flush.
	spec = nil
	spec2 = nil
	runtime.GC()
	time.Sleep(80 * time.Millisecond)
	if flushes.Load() != 1 {
		t.Fatalf("flushes = %d, want 1", flushes.Load())
	}
	cache.flushNow()
	if flushes.Load() != 2 {
		t.Fatalf("expected flushNow to invoke flushFn, got %d", flushes.Load())
	}
}

func TestCrashFailsafeCloserDisarmsBeforeClose(t *testing.T) {
	var order []string
	var hooks sharedBPFHooks
	bpf := &bpfObjects{}
	attach := func() (io.Closer, error) {
		return &crashFailsafeCloser{
			disarm: func() error {
				order = append(order, "disarm")
				return nil
			},
			closeFn: func() error {
				order = append(order, "close")
				return nil
			},
		}, nil
	}
	if err := hooks.acquire(bpf, attach); err != nil {
		t.Fatal(err)
	}
	if err := hooks.acquire(bpf, attach); err != nil {
		t.Fatal(err)
	}
	if err := hooks.release(bpf); err != nil {
		t.Fatal(err)
	}
	if len(order) != 0 {
		t.Fatalf("expected refcounted hook to stay armed while still referenced, got %v", order)
	}
	if err := hooks.release(bpf); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "disarm" || order[1] != "close" {
		t.Fatalf("unexpected close order: %v", order)
	}
}

func TestDomainRegistryPersistenceRoundTripAndValidation(t *testing.T) {
	if _, err := resolveDomainRegistryPath("/etc/dae", "/tmp/evil.json"); err == nil {
		t.Fatal("expected absolute path to be rejected")
	}
	if _, err := resolveDomainRegistryPath("/etc/dae", "../escape.json"); err == nil {
		t.Fatal("expected traversal path to be rejected")
	}
	ctx := WithDomainRegistryBaseDir(context.Background(), "/etc/dae")
	gotDir := domainRegistryBaseDirFromContext(ctx)
	if gotDir != "/etc/dae" {
		t.Fatalf("domainRegistryBaseDirFromContext = %q, want /etc/dae", gotDir)
	}
	if resolved, err := resolveDomainRegistryPath(gotDir, "persist.d/domains.json"); err != nil || resolved != "/etc/dae/persist.d/domains.json" {
		t.Fatalf("resolveDomainRegistryPath = (%q, %v), want (/etc/dae/persist.d/domains.json, nil)", resolved, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "persist.d", "domains.json")
	now := time.Now()
	caches := map[string]*DnsCache{
		"example.com.:1": {
			Answer: []dnsmessage.RR{
				&dnsmessage.A{
					Hdr: dnsmessage.RR_Header{Name: "example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 300},
					A:   net.ParseIP("93.184.216.34").To4(),
				},
			},
			OriginalDeadline: now.Add(5 * time.Minute),
			Deadline:         now.Add(5 * time.Minute),
		},
		"old.example.:1": {
			Answer: []dnsmessage.RR{
				&dnsmessage.A{
					Hdr: dnsmessage.RR_Header{Name: "old.example.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.1").To4(),
				},
			},
			OriginalDeadline: now.Add(-time.Minute),
			Deadline:         now.Add(-time.Minute),
		},
		"route.example.:1": {
			RouteOnly: true,
			Answer: []dnsmessage.RR{
				&dnsmessage.A{
					Hdr: dnsmessage.RR_Header{Name: "route.example.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 300},
					A:   net.ParseIP("192.0.2.2").To4(),
				},
			},
			OriginalDeadline: now.Add(5 * time.Minute),
		},
	}
	snap := collectDomainRegistrySnapshot(caches, now)
	if len(snap.Entries) != 1 || snap.Entries[0].FQDN != "example.com." {
		t.Fatalf("unexpected snapshot entries: %+v", snap.Entries)
	}
	if err := writeDomainRegistryFile(path, snap); err != nil {
		t.Fatal(err)
	}
	entries, err := readDomainRegistryFile(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].IPs[0] != "93.184.216.34" {
		t.Fatalf("unexpected loaded entries: %+v", entries)
	}
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readDomainRegistryFile(path, now); err == nil {
		t.Fatal("expected error for corrupt snapshot")
	}
	// Restore into a live controller.
	if err := writeDomainRegistryFile(path, snap); err != nil {
		t.Fatal(err)
	}
	ctrl := &DnsController{dnsControllerStore: newDnsControllerStore()}
	ctrl.runtimeState.Store(&dnsControllerRuntimeState{
		newCache: func(fqdn string, ans, ns, extra []dnsmessage.RR, dl, orig time.Time) (*DnsCache, error) {
			return &DnsCache{Answer: ans, Deadline: dl, OriginalDeadline: orig}, nil
		},
	})
	p := newDomainRegistryPersister(path, logrus.New())
	restored, err := p.restoreIntoController(ctrl, nil)
	if err != nil || restored != 1 {
		t.Fatalf("restoreIntoController = (%d, %v), want (1, nil)", restored, err)
	}
}

func TestRetireFallbackDirectSessionsAndEndpoints(t *testing.T) {
	sm := NewSessionManager(context.Background())
	defer sm.Close()

	degradedCtx, degradedCancel := context.WithCancel(context.Background())
	directCtx, directCancel := context.WithCancel(context.Background())
	defer degradedCancel()
	defer directCancel()

	c1, c2 := net.Pipe()
	c3, c4 := net.Pipe()
	defer c2.Close()
	defer c4.Close()

	degradedFlow := &FlowRuntime{manager: sm, ingress: c1, ctx: degradedCtx, cancel: degradedCancel}
	degradedFlow.setFallbackDirectLease("proxy", 1)
	directFlow := &FlowRuntime{manager: sm, ingress: c3, ctx: directCtx, cancel: directCancel}

	sm.flows.Store(c1, degradedFlow)
	sm.flows.Store(c3, directFlow)

	retired := sm.RetireFallbackDirectSessions("proxy", 2)
	if retired != 1 {
		t.Fatalf("retired TCP sessions = %d, want 1", retired)
	}
	if degradedCtx.Err() == nil {
		t.Fatal("expected degraded fallback-direct session to be aborted")
	}
	if directCtx.Err() != nil {
		t.Fatal("expected genuine direct session to remain open")
	}

	pool := NewUdpEndpointPool()
	keyDeg := UdpEndpointKey{Src: netip.MustParseAddrPort("10.0.0.1:1000"), Dst: netip.MustParseAddrPort("8.8.8.8:53")}
	keyDir := UdpEndpointKey{Src: netip.MustParseAddrPort("10.0.0.2:1000"), Dst: netip.MustParseAddrPort("8.8.8.8:53")}
	ueDeg := &UdpEndpoint{poolRef: pool, poolKey: keyDeg}
	ueDir := &UdpEndpoint{poolRef: pool, poolKey: keyDir}
	pool.setFallbackDirectLease(ueDeg, "proxy", 1)
	pool.registerEndpoint(ueDeg)
	pool.registerEndpoint(ueDir)
	sDeg := pool.shardFor(keyDeg)
	sDeg.mu.Lock()
	pool.setShardEntryLocked(sDeg, keyDeg, ueDeg)
	sDeg.mu.Unlock()
	sDir := pool.shardFor(keyDir)
	sDir.mu.Lock()
	pool.setShardEntryLocked(sDir, keyDir, ueDir)
	sDir.mu.Unlock()

	if n := pool.RetireFallbackDirectEndpoints("proxy", 2); n != 1 {
		t.Fatalf("retired UDP endpoints = %d, want 1", n)
	}
	if _, ok := pool.Get(keyDeg); ok {
		t.Fatal("expected degraded fallback-direct UDP endpoint to be removed")
	}
	if _, ok := pool.Get(keyDir); !ok {
		t.Fatal("expected genuine direct UDP endpoint to remain")
	}
}

func TestUdpEndpointPoolConcurrentRegisterUnregister(t *testing.T) {
	pool := NewUdpEndpointPool()
	d := &dialer.Dialer{}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				key := UdpEndpointKey{
					Src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(id), byte(j)}), uint16(1000+j)),
					Dst: netip.MustParseAddrPort("1.1.1.1:53"),
				}
				ue := &UdpEndpoint{poolRef: pool, poolKey: key, Dialer: d}
				pool.registerEndpoint(ue)
				shard := pool.shardFor(key)
				shard.mu.Lock()
				pool.setShardEntryLocked(shard, key, ue)
				shard.mu.Unlock()
				pool.unregisterEndpoint(ue)
			}
		}(i)
	}
	wg.Wait()
}
