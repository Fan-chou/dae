/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
)

type sizedPacketConnStub struct {
	netproxy.PacketConn
	maxPayload int
	writes     atomic.Int32
}

func (s *sizedPacketConnStub) MaxUnfragmentedPayload(string) int {
	return s.maxPayload
}

func (s *sizedPacketConnStub) WriteTo(b []byte, _ string) (int, error) {
	s.writes.Add(1)
	return len(b), nil
}

func (s *sizedPacketConnStub) SetWriteDeadline(time.Time) error { return nil }

func (s *sizedPacketConnStub) Close() error { return nil }

func TestBuildICMPPacketTooBigPackets(t *testing.T) {
	client4 := netip.MustParseAddrPort("192.168.124.10:51000")
	dest4 := netip.MustParseAddrPort("1.1.1.1:443")
	payload := make([]byte, 1452)
	msg4 := buildIPv4ICMPFragNeeded(client4, dest4, payload, 1380)
	if msg4[0] != icmp4DestUnreach || msg4[1] != icmp4FragNeededCode {
		t.Fatalf("icmp4 type/code = %d/%d, want %d/%d", msg4[0], msg4[1], icmp4DestUnreach, icmp4FragNeededCode)
	}
	if mtu := binary.BigEndian.Uint16(msg4[6:8]); mtu != 1380 {
		t.Fatalf("icmp4 next-hop mtu = %d, want 1380", mtu)
	}
	if sum := internetChecksum16(msg4); sum != 0 {
		t.Fatalf("icmp4 checksum verification = %#x, want 0", sum)
	}

	client6 := netip.MustParseAddrPort("[2001:db8::10]:51000")
	dest6 := netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
	msg6 := buildIPv6ICMPPacketTooBig(client6, dest6, payload, 1380)
	if msg6[0] != icmp6PacketTooBig || msg6[1] != 0 {
		t.Fatalf("icmp6 type/code = %d/%d, want %d/0", msg6[0], msg6[1], icmp6PacketTooBig)
	}
	if mtu := binary.BigEndian.Uint32(msg6[4:8]); mtu != 1380 {
		t.Fatalf("icmp6 mtu = %d, want 1380", mtu)
	}
	if sum := icmp6Checksum(dest6.Addr(), client6.Addr(), msg6); sum != 0 {
		t.Fatalf("icmp6 checksum verification = %#x, want 0", sum)
	}
}

func TestEffectiveUDPTunnelMTUClamping(t *testing.T) {
	v4 := netip.MustParseAddr("192.168.124.10")
	if got := effectiveUDPTunnelMTU(v4, 1350); got != 1378 {
		t.Fatalf("v4 mtu = %d, want 1378", got)
	}
	if got := effectiveUDPTunnelMTU(v4, 1252); got != udpPmtudMinSafeMTU {
		t.Fatalf("v4 exact boundary mtu = %d, want %d", got, udpPmtudMinSafeMTU)
	}
	if got := effectiveUDPTunnelMTU(v4, 1251); got != 0 {
		t.Fatalf("v4 below boundary mtu = %d, want 0", got)
	}
	if got := effectiveUDPTunnelMTU(v4, 1144); got != 0 {
		t.Fatalf("v4 cold-start Hysteria2 mtu = %d, want 0", got)
	}
	if got := effectiveUDPTunnelMTU(v4, 200); got != 0 {
		t.Fatalf("v4 narrow mtu = %d, want 0", got)
	}
	v6 := netip.MustParseAddr("2001:db8::10")
	if got := effectiveUDPTunnelMTU(v6, 1232); got != udpPmtudMinSafeMTU {
		t.Fatalf("v6 exact boundary mtu = %d, want %d", got, udpPmtudMinSafeMTU)
	}
	if got := effectiveUDPTunnelMTU(v6, 1231); got != 0 {
		t.Fatalf("v6 below boundary mtu = %d, want 0", got)
	}
	if got := effectiveUDPTunnelMTU(v6, 1000); got != 0 {
		t.Fatalf("v6 narrow mtu = %d, want 0", got)
	}
	if got := effectiveUDPTunnelMTU(v6, 1350); got != 1398 {
		t.Fatalf("v6 mtu = %d, want 1398", got)
	}
}

func TestUdpEndpointPoolPerKeyInflightAvoidsSameShardHeadOfLineBlocking(t *testing.T) {
	pool := NewUdpEndpointPool()
	defer pool.Close()

	// Find two distinct keys that map to the exact same shard index.
	keyA := UdpEndpointKey{
		Src: netip.MustParseAddrPort("192.0.2.1:10000"),
		Dst: netip.MustParseAddrPort("198.51.100.1:443"),
	}
	targetShard := pool.shardFor(keyA)
	var keyB UdpEndpointKey
	found := false
	for port := uint16(10001); port < 20000; port++ {
		cand := UdpEndpointKey{
			Src: netip.MustParseAddrPort("192.0.2.2:10000"),
			Dst: netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), port),
		}
		if pool.shardFor(cand) == targetShard {
			keyB = cand
			found = true
			break
		}
	}
	if !found {
		t.Fatal("failed to find colliding shard keys")
	}

	d := newTestEndpointDialer()
	group := newTestFixedOutboundGroup(d)
	blockA := make(chan struct{})
	startedA := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _ = pool.GetOrCreate(keyA, &UdpEndpointOptions{
			Ctx:     context.Background(),
			Handler: func(*UdpEndpoint, []byte, netip.AddrPort) error { return nil },
			GetDialOption: func(ctx context.Context) (*DialOption, error) {
				close(startedA)
				<-blockA
				return nil, context.Canceled
			},
		})
	}()

	<-startedA

	fastStart := time.Now()
	_, _, errB := pool.GetOrCreate(keyB, &UdpEndpointOptions{
		Ctx:     context.Background(),
		Handler: func(*UdpEndpoint, []byte, netip.AddrPort) error { return nil },
		GetDialOption: func(ctx context.Context) (*DialOption, error) {
			return &DialOption{
				Target:   keyB.Dst.String(),
				Dialer:   d,
				Outbound: group,
				Network:  "udp",
			}, nil
		},
	})
	elapsedB := time.Since(fastStart)
	close(blockA)
	wg.Wait()

	// keyB may fail dial on stub dialer, or succeed; either way it must not block behind keyA.
	_ = errB
	if elapsedB > 100*time.Millisecond {
		t.Fatalf("same-shard unrelated key blocked for %v behind slow keyA", elapsedB)
	}
}

func TestUdpEndpointPoolPerKeyInflightDeduplicatesConcurrentSameKey(t *testing.T) {
	pool := NewUdpEndpointPool()
	defer pool.Close()

	key := UdpEndpointKey{
		Src: netip.MustParseAddrPort("192.0.2.10:20000"),
		Dst: netip.MustParseAddrPort("198.51.100.10:443"),
	}
	var dialCalls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, errs[idx] = pool.GetOrCreate(key, &UdpEndpointOptions{
				Ctx:     context.Background(),
				Handler: func(*UdpEndpoint, []byte, netip.AddrPort) error { return nil },
				GetDialOption: func(ctx context.Context) (*DialOption, error) {
					if dialCalls.Add(1) == 1 {
						close(started)
						<-release
					}
					return nil, errUdpBlocked
				},
			})
		}(i)
	}
	<-started
	time.Sleep(10 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := dialCalls.Load(); got != 1 {
		t.Fatalf("GetDialOption calls = %d, want 1", got)
	}
	for i, err := range errs {
		if err != errUdpBlocked {
			t.Fatalf("caller %d err = %v, want errUdpBlocked", i, err)
		}
	}
	if _, ok := pool.Get(key); ok {
		t.Fatal("blocked endpoint must not populate pool or negative cache")
	}
}

func TestIsBuiltinBlockUdpSelection(t *testing.T) {
	if !isBuiltinBlockUdpSelection(&proxyDialResult{OutboundIndex: consts.OutboundBlock}) {
		t.Fatal("OutboundBlock index must be detected as builtin block")
	}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	opt := &dialer.GlobalOption{Log: logger}
	blockInner, prop := dialer.NewBlockDialer(opt, func() {})
	d := dialer.NewDialerContext(context.Background(), blockInner, opt, dialer.InstanceOption{DisableCheck: true}, prop)
	t.Cleanup(func() { _ = d.Close() })
	if !isBuiltinBlockUdpSelection(&proxyDialResult{OutboundIndex: consts.OutboundUserDefinedMin, Dialer: d}) {
		t.Fatal("builtin block dialer inside user group must be detected")
	}
	if shouldCacheUdpEndpointCreateFailure(errUdpBlocked) {
		t.Fatal("errUdpBlocked must not be cached as negative endpoint failure")
	}
	_ = outbound.ErrNoAliveDialer
	_ = net.ErrClosed
}

func TestResolveDNSSpeculativeCooldownAndHotRenewal(t *testing.T) {
	var cache proxyResolveDNSPinCache
	now := time.Unix(1_700_000_000, 0)
	key := "node\x008.8.8.8:53\x00tcp-only.example\x004"

	if cache.shouldSkipSpeculativePrefetch(key, now) {
		t.Fatal("first speculative prefetch should be allowed")
	}
	cache.storeCandidate(key, netip.MustParseAddr("198.51.100.1"), now, 60*time.Second, true)
	if !cache.shouldSkipSpeculativePrefetch(key, now.Add(10*time.Second)) {
		t.Fatal("fresh cached speculative entry should skip duplicate prefetch")
	}
	// After TTL expires unconsumed, speculative entry triggers cooldown.
	if !cache.shouldSkipSpeculativePrefetch(key, now.Add(65*time.Second)) {
		t.Fatal("expired unconsumed speculative entry should trigger cooldown skip")
	}
	if !cache.shouldSkipSpeculativePrefetch(key, now.Add(10*time.Minute)) {
		t.Fatal("domain within 30m cooldown must skip speculative prefetch")
	}
	// Real UDP demand clears cooldown immediately.
	cache.clearSpeculativeCooldown(key)
	if cache.shouldSkipSpeculativePrefetch(key, now.Add(10*time.Minute)) {
		t.Fatal("real UDP demand must clear speculative cooldown")
	}

	// Consumed hot entry should request renewal near TTL expiry.
	hotKey := "node\x008.8.8.8:53\x00quic-hot.example\x004"
	cache.storeCandidate(hotKey, netip.MustParseAddr("198.51.100.2"), now, 100*time.Second, false)
	if cache.needsHotRenewal(hotKey, now.Add(50*time.Second)) {
		t.Fatal("entry at 50% TTL must not renew yet")
	}
	if !cache.needsHotRenewal(hotKey, now.Add(85*time.Second)) {
		t.Fatal("consumed hot entry within last 20% TTL should trigger renewal")
	}
}

func TestUDPPmtudFullConeBudgets(t *testing.T) {
	original := sendUDPPmtudHint
	defer func() { sendUDPPmtudHint = original }()
	calls := 0
	sendUDPPmtudHint = func([]byte, netip.AddrPort, netip.AddrPort, uint32, uint32) error {
		calls++
		if calls == 1 {
			return io.ErrClosedPipe
		}
		return nil
	}
	ue := &UdpEndpoint{conn: &sizedPacketConnStub{maxPayload: 1280}}
	cp := &ControlPlane{}
	src := netip.MustParseAddrPort("192.0.2.1:51234")
	hint := func(i int, dst string) {
		cp.maybeSendUDPPmtudHint(ue, make([]byte, 1400), src, netip.MustParseAddrPort(dst), "", int64(i)*int64(udpPmtudHintInterval))
	}
	for i := 1; i <= udpPmtudMaxHintsFlow+2; i++ {
		hint(i, "192.0.2.2:443")
	}
	hint(udpPmtudMaxHintsFlow+2, "192.0.2.3:443")
	if calls != udpPmtudMaxHintsFlow+2 || ue.pmtudHintsSent.Load() != udpPmtudMaxHintsFlow+1 {
		t.Fatalf("attempts=%d sent=%d", calls, ue.pmtudHintsSent.Load())
	}
}

func TestUDPPmtudHintRunsOnFastPathAndRetainedEndpoint(t *testing.T) {
	original := sendUDPPmtudHint
	defer func() { sendUDPPmtudHint = original }()
	sendUDPPmtudHint = func([]byte, netip.AddrPort, netip.AddrPort, uint32, uint32) error { return nil }
	d := newTestEndpointDialer()
	group := newTestFixedOutboundGroup(d)
	cp := testDialControlPlane(group)
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	cp.log = logger

	src := netip.MustParseAddrPort("192.168.124.50:51234")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	smallPkt := make([]byte, 1000)
	oversizedPkt := make([]byte, 1400)

	t.Run("fast path sniffed endpoint", func(t *testing.T) {
		conn := &sizedPacketConnStub{maxPayload: 1280}
		key := UdpEndpointKey{Src: src, Dst: dst}
		ue := &UdpEndpoint{
			conn:          conn,
			Dialer:        d,
			Outbound:      group,
			SniffedDomain: "pmtud-fast.example",
			DialTarget:    "pmtud-fast.example:443",
			NatTimeout:    time.Minute,
			poolRef:       DefaultUdpEndpointPool,
			poolKey:       key,
		}
		ue.RefreshTtl()
		shard := DefaultUdpEndpointPool.shardFor(key)
		shard.mu.Lock()
		DefaultUdpEndpointPool.setShardEntryLocked(shard, key, ue)
		shard.mu.Unlock()
		t.Cleanup(func() {
			shard := DefaultUdpEndpointPool.shardFor(key)
			shard.mu.Lock()
			DefaultUdpEndpointPool.deleteShardEntryLocked(shard, key)
			shard.mu.Unlock()
		})

		rr := &bpfRoutingResult{Outbound: uint8(consts.OutboundUserDefinedMin)}
		flowSmall := ClassifyUdpFlow(src, dst, smallPkt)
		if err := cp.handlePktOwned(nil, smallPkt, src, dst, rr, flowSmall, true, ue, key, true); err != nil {
			t.Fatalf("small fast-path packet failed: %v", err)
		}
		if got := ue.pmtudHintsSent.Load(); got != 0 {
			t.Fatalf("small fast-path packet sent %d PMTUD hints, want 0", got)
		}

		flowLarge := ClassifyUdpFlow(src, dst, oversizedPkt)
		if err := cp.handlePktOwned(nil, oversizedPkt, src, dst, rr, flowLarge, true, ue, key, true); err != nil {
			t.Fatalf("oversized fast-path packet failed: %v", err)
		}
		if got := ue.pmtudHintsSent.Load(); got != 1 {
			t.Fatalf("oversized fast-path packet sent %d PMTUD hints, want 1", got)
		}
		if got := conn.writes.Load(); got != 2 {
			t.Fatalf("fast-path conn writes = %d, want 2", got)
		}
	})

	t.Run("retained reload endpoint", func(t *testing.T) {
		m := NewSessionManager(context.Background())
		t.Cleanup(func() { _ = m.Close() })
		cp.sessionManager = m

		conn := &sizedPacketConnStub{maxPayload: 1280}
		ue := &UdpEndpoint{
			conn:          conn,
			Dialer:        d,
			Outbound:      group,
			SniffedDomain: "pmtud-retained.example",
			DialTarget:    "pmtud-retained.example:443",
			NatTimeout:    time.Minute,
			poolKey:       UdpEndpointKey{Src: src, Dst: dst},
		}
		ue.RefreshTtl()
		staleFlow := &UDPFlowRuntime{
			manager:  m,
			endpoint: ue,
			binding:  UdpFlowBinding{Route: UdpRouteBinding{PolicyEpoch: routing.PolicyEpoch(1)}},
		}
		m.generationsMu.Lock()
		m.appendUDPFlowSourceLocked(src, staleFlow)
		m.generationsMu.Unlock()

		rr := &bpfRoutingResult{Outbound: uint8(consts.OutboundUserDefinedMin)}
		handled, err := cp.handleRetainedUDPEndpoint(smallPkt, src, dst, rr, ClassifyUdpFlow(src, dst, smallPkt))
		if !handled || err != nil {
			t.Fatalf("small retained packet handled=%v err=%v", handled, err)
		}
		if got := ue.pmtudHintsSent.Load(); got != 0 {
			t.Fatalf("small retained packet sent %d PMTUD hints, want 0", got)
		}

		handled, err = cp.handleRetainedUDPEndpoint(oversizedPkt, src, dst, rr, ClassifyUdpFlow(src, dst, oversizedPkt))
		if !handled || err != nil {
			t.Fatalf("oversized retained packet handled=%v err=%v", handled, err)
		}
		if got := ue.pmtudHintsSent.Load(); got != 1 {
			t.Fatalf("oversized retained packet sent %d PMTUD hints, want 1", got)
		}
		if got := conn.writes.Load(); got != 2 {
			t.Fatalf("retained conn writes = %d, want 2", got)
		}
	})
}

func TestUDPPmtudSuppressesBelowSafeFloor(t *testing.T) {
	original := sendUDPPmtudHint
	defer func() { sendUDPPmtudHint = original }()
	calls := 0
	sendUDPPmtudHint = func([]byte, netip.AddrPort, netip.AddrPort, uint32, uint32) error {
		calls++
		return nil
	}
	cp := &ControlPlane{}
	for _, tc := range []struct {
		name       string
		maxPayload int
		client     string
		dest       string
	}{
		{"ipv4_below_safe_mtu", 1144, "192.0.2.10:51234", "198.51.100.10:443"},
		{"ipv6_below_safe_mtu", 1180, "[2001:db8::10]:51234", "[2001:db8::20]:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := &UdpEndpoint{conn: &sizedPacketConnStub{maxPayload: tc.maxPayload}}
			cp.maybeSendUDPPmtudHint(ue, make([]byte, 1400), netip.MustParseAddrPort(tc.client), netip.MustParseAddrPort(tc.dest), "", time.Now().UnixNano())
			if got := ue.pmtudHintsSent.Load(); got != 0 {
				t.Fatalf("pmtudHintsSent = %d, want 0", got)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("sendUDPPmtudHint calls = %d, want 0", calls)
	}
}
