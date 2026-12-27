/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/obfs"
	"go.uber.org/goleak"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fakeRouteResolver struct {
	srcIP netip.Addr
}

func (r fakeRouteResolver) ResolveSrcIP(_ context.Context, _ string, _ netip.Addr, _ uint16, _ uint32) (netip.Addr, error) {
	return r.srcIP, nil
}

type fakeProber struct {
	fn func(key TargetKey, cand Candidate) (time.Duration, error)
}

func (p fakeProber) Probe(_ context.Context, key TargetKey, cand Candidate, _ ProbeSpec, _ time.Duration, _ uint32) (time.Duration, error) {
	return p.fn(key, cand)
}

type stubConn struct {
	net.Conn
	closed      atomic.Bool
	closeWrites atomic.Int32
	readBufSet  atomic.Int32
	writeBufSet atomic.Int32
}

func (c *stubConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *stubConn) CloseWrite() error {
	c.closeWrites.Add(1)
	return nil
}

func (c *stubConn) SetReadBuffer(n int) error {
	c.readBufSet.Store(int32(n))
	return nil
}

func (c *stubConn) SetWriteBuffer(n int) error {
	c.writeBufSet.Store(int32(n))
	return nil
}

type stubPacketConn struct {
	stubConn
	local  net.Addr
	remote net.Addr
}

func (c *stubPacketConn) ReadFrom([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, nil
}
func (c *stubPacketConn) WriteTo(p []byte, _ string) (int, error) {
	return len(p), nil
}
func (c *stubPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *stubPacketConn) RemoteAddr() net.Addr             { return c.remote }
func (c *stubPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *stubPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubPacketConn) SetWriteDeadline(time.Time) error { return nil }

type stubBaseDialer struct {
	dial func(ctx context.Context, network, addr string) (netproxy.Conn, error)
}

func (d stubBaseDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	return d.dial(ctx, network, addr)
}

func TestIsEligibleDestination(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"91.110.231.224", true},
		{"2407:cdc0:d002::1961", true},
		{"10.8.1.4", false},
		{"192.168.124.223", false},
		{"172.16.150.15", false},
		{"100.64.0.1", false},
		{"127.0.0.1", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"2001:db8::1", false},
		{"fd00::1", false},
		{"::ffff:91.110.231.224", true},
	}
	for _, tc := range cases {
		if got := IsEligibleDestination(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("IsEligibleDestination(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestAdmissionBimodalActivatesAndFlatDeactivates(t *testing.T) {
	defer goleak.VerifyNone(t)

	clock := newFakeClock()
	src := netip.MustParseAddr("172.16.150.15")
	dstBimodal := netip.MustParseAddr("91.110.231.224")
	dstFlat := netip.MustParseAddr("91.110.231.225")

	prober := fakeProber{fn: func(key TargetKey, cand Candidate) (time.Duration, error) {
		if key.DstIP == dstFlat {
			return 15 * time.Millisecond, nil
		}
		if cand.Port%2 == 0 {
			return 12 * time.Millisecond, nil
		}
		return 21 * time.Millisecond, nil
	}}

	mgr := NewManager(context.Background(), Options{
		Enabled:            true,
		PortMin:            20000,
		PortMax:            21000,
		ScanCount:          24,
		ConfirmCount:       3,
		ConfirmRepeats:     2,
		ConfirmDelay:       -1,
		ProbeSpacing:       -1,
		RevalidateInterval: 10 * time.Minute,
		Now:                clock.Now,
		Prober:             prober,
		RouteResolver:      fakeRouteResolver{srcIP: src},
	})
	defer mgr.Close()

	keyBimodal := TargetKey{SrcIP: src, DstIP: dstBimodal, DstPort: 50000, Proto: "tcp4"}
	keyFlat := TargetKey{SrcIP: src, DstIP: dstFlat, DstPort: 50000, Proto: "tcp4"}

	_, _, acquired := mgr.Acquire(keyBimodal, "hk-bimodal", ProbeSpec{Mode: ProbeModeTCP})
	if acquired {
		t.Fatal("cold target must miss before admission finishes")
	}
	_, _, acquired = mgr.Acquire(keyFlat, "hk-flat", ProbeSpec{Mode: ProbeModeTCP})
	if acquired {
		t.Fatal("cold flat target must miss")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := mgr.Snapshot()
		if snap.ActivePools == 1 && snap.InactivePools == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := mgr.Snapshot()
	if snap.ActivePools != 1 || snap.InactivePools != 1 {
		t.Fatalf("unexpected pool states: %+v", snap)
	}

	cand, lease, ok := mgr.Acquire(keyBimodal, "hk-bimodal", ProbeSpec{Mode: ProbeModeTCP})
	if !ok {
		t.Fatal("expected active bimodal pool to serve candidate")
	}
	if cand.Port%2 != 0 {
		t.Fatalf("expected fast even port, got %d", cand.Port)
	}
	mgr.Release(lease)
}

func TestLeaseLRURotationCooldownConflictFallbackAndEviction(t *testing.T) {
	defer goleak.VerifyNone(t)

	clock := newFakeClock()
	src := netip.MustParseAddr("172.16.150.15")
	dst := netip.MustParseAddr("91.110.231.224")
	key := TargetKey{SrcIP: src, DstIP: dst, DstPort: 45676, Proto: "tcp4"}

	mgr := NewManager(context.Background(), Options{
		Enabled:            true,
		PortMin:            20000,
		PortMax:            21000,
		TCPCooldown:        105 * time.Second,
		ConflictCooldown:   30 * time.Second,
		ScanCount:          20,
		ConfirmCount:       3,
		ConfirmRepeats:     2,
		ConfirmDelay:       -1,
		ProbeSpacing:       -1,
		RevalidateInterval: 10 * time.Minute,
		Now:                clock.Now,
		Prober: fakeProber{fn: func(_ TargetKey, cand Candidate) (time.Duration, error) {
			if cand.Port%2 == 0 {
				return 12 * time.Millisecond, nil
			}
			return 20 * time.Millisecond, nil
		}},
		RouteResolver: fakeRouteResolver{srcIP: src},
	})
	defer mgr.Close()

	var usedPorts []uint16
	failConflictOnce := atomic.Bool{}
	base := stubBaseDialer{dial: func(ctx context.Context, _, _ string) (netproxy.Conn, error) {
		if hint, ok := direct.LocalDialHintFromContext(ctx); ok {
			usedPorts = append(usedPorts, hint.LocalAddrPort.Port())
			if failConflictOnce.CompareAndSwap(true, false) {
				return nil, syscall.EADDRINUSE
			}
			return &stubConn{}, nil
		}
		usedPorts = append(usedPorts, 0)
		return &stubConn{}, nil
	}}

	wrapped := WrapNodeDialer(base, mgr, NodeMeta{Name: "hk", Protocol: "anytls"})
	// Trigger lazy admission.
	c0, err := wrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("cold dial: %v", err)
	}
	_ = c0.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Snapshot().ActivePools == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if mgr.Snapshot().ActivePools != 1 {
		t.Fatal("pool did not activate")
	}

	usedPorts = nil
	c1, err := wrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	firstPort := usedPorts[len(usedPorts)-1]
	if firstPort == 0 {
		t.Fatal("expected optimized non-zero source port")
	}
	if err := netproxy.ForwardCloseWrite(c1); err != nil {
		t.Fatalf("ForwardCloseWrite: %v", err)
	}
	if _, ok := netproxy.UnwrapIntrinsicConn(c1).(*stubConn); !ok {
		t.Fatal("UnwrapIntrinsicConn did not unwrap to *stubConn")
	}
	if _, ok := c1.(net.Conn); !ok {
		t.Fatal("wrapped TCP conn must satisfy net.Conn for protocol layers such as anytls")
	}
	_ = c1.Close()

	// Next dial must pick a different port because firstPort is in cooldown.
	c2, err := wrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	secondPort := usedPorts[len(usedPorts)-1]
	if secondPort == 0 || secondPort == firstPort {
		t.Fatalf("expected distinct second port during cooldown, got %d (first=%d)", secondPort, firstPort)
	}
	_ = c2.Close()

	// Bind conflict falls back to port=0 transparently.
	usedPorts = nil
	failConflictOnce.Store(true)
	c3, err := wrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("dial with bind conflict fallback failed: %v", err)
	}
	_ = c3.Close()
	if len(usedPorts) != 2 || usedPorts[0] == 0 || usedPorts[1] != 0 {
		t.Fatalf("expected [leasedPort, 0] on EADDRINUSE fallback, got %v", usedPorts)
	}
	if snap := mgr.Snapshot(); snap.TotalBindConflicts != 1 || snap.TotalFallbacks != 1 {
		t.Fatalf("expected 1 bind conflict & fallback, got %+v", snap)
	}

	// ResetTransport demotes active lease so it is evicted on close.
	c4, err := wrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("dial 4: %v", err)
	}
	evBefore := mgr.Snapshot().TotalEvictions
	if !netproxy.ResetTransport(wrapped) {
		t.Fatal("expected ResetTransport to invoke nodeDialer")
	}
	_ = c4.Close()
	if mgr.Snapshot().TotalEvictions != evBefore+1 {
		t.Fatalf("expected eviction after ResetTransport+Close, before=%d after=%d", evBefore, mgr.Snapshot().TotalEvictions)
	}

	// OnGlobalAddrChange clears all pools.
	mgr.OnGlobalAddrChange()
	if len(mgr.Snapshot().Pools) != 0 {
		t.Fatalf("expected pools cleared after OnGlobalAddrChange, got %+v", mgr.Snapshot().Pools)
	}
	_ = key
}

func TestLeasedPacketConnPreservesPacketAndBufferInterfaces(t *testing.T) {
	defer goleak.VerifyNone(t)
	mgr := NewManager(context.Background(), Options{Enabled: true})
	defer mgr.Close()

	key := TargetKey{SrcIP: netip.MustParseAddr("2409:8a55::1"), DstIP: netip.MustParseAddr("2407:cdc0:d002::1961"), DstPort: 58526, Proto: "udp6"}
	pool := newTargetPool(key, "sg", ProbeSpec{Mode: ProbeModeQUIC}, mgr.opts, 20000, 29999)
	pool.state = StateActive
	pool.entries = []*poolEntry{{cand: Candidate{Port: 22000, FlowLabel: 0x1234}, rtt: 48 * time.Millisecond, state: entryReady}}
	_, lease, ok := pool.acquire(mgr.opts.Now())
	if !ok {
		t.Fatal("expected lease")
	}
	inner := &stubPacketConn{
		local:  &net.UDPAddr{IP: net.ParseIP("2409:8a55::1"), Port: 22000},
		remote: &net.UDPAddr{IP: net.ParseIP("2407:cdc0:d002::1961"), Port: 58526},
	}
	wrapped := wrapLeasedConn(inner, mgr, lease, true)
	if _, ok := wrapped.(netproxy.PacketConn); !ok {
		t.Fatal("wrapped UDP conn must implement netproxy.PacketConn")
	}
	_ = wrapped.(interface{ SetReadBuffer(int) error }).SetReadBuffer(4 << 20)
	_ = wrapped.(interface{ SetWriteBuffer(int) error }).SetWriteBuffer(4 << 20)
	if inner.readBufSet.Load() != 4<<20 || inner.writeBufSet.Load() != 4<<20 {
		t.Fatalf("buffer setters not forwarded: read=%d write=%d", inner.readBufSet.Load(), inner.writeBufSet.Load())
	}
	_ = wrapped.Close()
	if !inner.closed.Load() {
		t.Fatal("expected inner conn closed")
	}
}

func TestStaleRTTAndConsecutiveSlowEviction(t *testing.T) {
	defer goleak.VerifyNone(t)
	clock := newFakeClock()
	mgr := NewManager(context.Background(), Options{Enabled: true, Now: clock.Now})
	defer mgr.Close()

	key := TargetKey{SrcIP: netip.MustParseAddr("172.16.150.15"), DstIP: netip.MustParseAddr("91.110.231.224"), DstPort: 50000, Proto: "tcp4"}
	pool := newTargetPool(key, "hk", ProbeSpec{Mode: ProbeModeTCP}, mgr.opts, 20000, 29999)
	pool.state = StateActive
	pool.entries = []*poolEntry{
		{cand: Candidate{Port: 20002}, rtt: 12 * time.Millisecond, state: entryReady},
		{cand: Candidate{Port: 20004}, rtt: 12 * time.Millisecond, state: entryReady},
	}

	// Stale RTT (>500ms) evicts immediately.
	_, l1, _ := pool.acquire(clock.Now())
	pool.reportConnectSuccess(l1, 900*time.Millisecond, clock.Now())
	pool.release(l1, clock.Now(), false)
	if len(pool.entries) != 1 {
		t.Fatalf("expected stale RTT entry evicted immediately, remaining=%d", len(pool.entries))
	}

	// Consecutive slow RTT evicts on second strike.
	_, l2, _ := pool.acquire(clock.Now())
	pool.reportConnectSuccess(l2, 40*time.Millisecond, clock.Now())
	pool.release(l2, clock.Now(), false)
	if len(pool.entries) != 1 {
		t.Fatalf("expected first slow sample not to evict yet, remaining=%d", len(pool.entries))
	}
	clock.Advance(2 * time.Minute)
	_, l3, _ := pool.acquire(clock.Now())
	pool.reportConnectSuccess(l3, 40*time.Millisecond, clock.Now())
	pool.release(l3, clock.Now(), false)
	if len(pool.entries) != 0 {
		t.Fatalf("expected second consecutive slow sample to evict, remaining=%d", len(pool.entries))
	}
}

func TestProbeQUICSalamanderRoundTrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	psk := []byte("test-salamander-psk")
	rawSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	srv, err := obfs.WrapPacketConnSalamander(rawSrv, psk)
	if err != nil {
		_ = rawSrv.Close()
		t.Fatalf("wrap salamander: %v", err)
	}
	defer func() { _ = srv.Close() }()

	srvErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := srv.ReadFrom(buf)
		if err != nil {
			srvErr <- err
			return
		}
		if n != 1200 || buf[0] != 0xc0 {
			srvErr <- errors.New("unexpected deobfuscated QUIC VN trigger")
			return
		}
		_, err = srv.WriteTo([]byte{0x80, 0, 0, 0, 0}, addr)
		srvErr <- err
	}()

	ap := netip.MustParseAddrPort(rawSrv.LocalAddr().String())
	key := TargetKey{SrcIP: netip.MustParseAddr("127.0.0.1"), DstIP: ap.Addr(), DstPort: ap.Port(), Proto: "udp4"}
	rtt, err := (defaultProber{}).Probe(context.Background(), key, Candidate{Port: 0}, ProbeSpec{Mode: ProbeModeQUIC, ObfsPSK: psk}, 2*time.Second, 0)
	if err != nil {
		t.Fatalf("probeQUIC salamander failed: %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("expected positive RTT, got %v", rtt)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

func TestHighRTTBimodalAdmissionAndNodeNameBackfill(t *testing.T) {
	defer goleak.VerifyNone(t)

	clock := newFakeClock()
	src := netip.MustParseAddr("2409:8a55::1")

	mgr := NewManager(context.Background(), Options{
		Enabled:            true,
		PortMin:            20000,
		PortMax:            21000,
		ScanCount:          24,
		ConfirmCount:       3,
		ConfirmRepeats:     2,
		ConfirmDelay:       -1,
		ProbeSpacing:       -1,
		RevalidateInterval: 10 * time.Minute,
		Now:                clock.Now,
		Prober: fakeProber{fn: func(_ TargetKey, cand Candidate) (time.Duration, error) {
			if cand.Port%2 == 0 {
				return 160 * time.Millisecond, nil
			}
			return 166 * time.Millisecond, nil
		}},
		RouteResolver: fakeRouteResolver{srcIP: src},
	})
	defer mgr.Close()

	base := stubBaseDialer{dial: func(context.Context, string, string) (netproxy.Conn, error) {
		return &stubConn{}, nil
	}}
	wrapped := WrapNodeDialer(base, mgr, NodeMeta{Name: "", Protocol: "hysteria2"})
	c0, err := wrapped.DialContext(context.Background(), "udp", "[2605:52c0:2:13c0::1]:58523")
	if err != nil {
		t.Fatalf("cold dial: %v", err)
	}
	_ = c0.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Snapshot().ActivePools == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := mgr.Snapshot()
	if snap.ActivePools != 1 {
		t.Fatalf("expected high-RTT 160vs166ms pool active, got %+v", snap)
	}
	// Verify only fast-cluster entries (<= 163ms) were admitted.
	if snap.Pools[0].PoolMedMs > 163 {
		t.Fatalf("expected pool median in fast cluster (<=163ms), got %v", snap.Pools[0].PoolMedMs)
	}

	SetNodeName(wrapped, "US_Dmit_LAX_Hysteria")
	snap = mgr.Snapshot()
	if len(snap.Pools) != 1 || snap.Pools[0].NodeName != "US_Dmit_LAX_Hysteria" {
		t.Fatalf("expected SetNodeName to backfill pool NodeName, got %+v", snap.Pools)
	}
}

func TestUDPActivationCallbackTriggersOnceWithoutDemoting(t *testing.T) {
	defer goleak.VerifyNone(t)

	clock := newFakeClock()
	src := netip.MustParseAddr("2409:8a55::1")
	mgr := NewManager(context.Background(), Options{
		Enabled:            true,
		PortMin:            20000,
		PortMax:            21000,
		ScanCount:          24,
		ConfirmCount:       3,
		ConfirmRepeats:     2,
		ConfirmDelay:       -1,
		ProbeSpacing:       -1,
		RevalidateInterval: 10 * time.Minute,
		Now:                clock.Now,
		Prober: fakeProber{fn: func(_ TargetKey, cand Candidate) (time.Duration, error) {
			if cand.Port%2 == 0 {
				return 160 * time.Millisecond, nil
			}
			return 166 * time.Millisecond, nil
		}},
		RouteResolver: fakeRouteResolver{srcIP: src},
	})
	defer mgr.Close()

	base := stubBaseDialer{dial: func(context.Context, string, string) (netproxy.Conn, error) {
		return &stubConn{}, nil
	}}
	wrapped := WrapNodeDialer(base, mgr, NodeMeta{Name: "hy2", Protocol: "hysteria2"})
	var activations atomic.Int32
	SetOnUDPActivated(wrapped, func() {
		activations.Add(1)
	})

	c0, err := wrapped.DialContext(context.Background(), "udp", "[2605:52c0:2:13c0::1]:58523")
	if err != nil {
		t.Fatalf("cold dial: %v", err)
	}
	_ = c0.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Snapshot().ActivePools == 1 && activations.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := activations.Load(); got != 1 {
		t.Fatalf("activations = %d, want 1", got)
	}

	c1, err := wrapped.DialContext(context.Background(), "udp", "[2605:52c0:2:13c0::1]:58523")
	if err != nil {
		t.Fatalf("warm dial: %v", err)
	}
	snap := mgr.Snapshot()
	if snap.TotalHits != 1 || snap.Pools[0].Leased != 1 || snap.TotalEvictions != 0 {
		t.Fatalf("expected hit=1 leased=1 evictions=0 after migration, got %+v", snap)
	}
	_ = c1.Close()

	// TCP pool must never fire onUDPActivated.
	tcpWrapped := WrapNodeDialer(base, mgr, NodeMeta{Name: "anytls", Protocol: "anytls"})
	var tcpActivations atomic.Int32
	SetOnUDPActivated(tcpWrapped, func() {
		tcpActivations.Add(1)
	})
	tc, err := tcpWrapped.DialContext(context.Background(), "tcp", "91.110.231.224:45676")
	if err != nil {
		t.Fatalf("tcp cold dial: %v", err)
	}
	_ = tc.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Snapshot().ActivePools == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := tcpActivations.Load(); got != 0 {
		t.Fatalf("tcp activations = %d, want 0", got)
	}
}
