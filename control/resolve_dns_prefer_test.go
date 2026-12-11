/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	dnsmessage "github.com/miekg/dns"
)

func TestResolveDNSIPPreferenceOverridesFakeIPv4(t *testing.T) {
	old := resolveIPViaDialer
	defer func() { resolveIPViaDialer = old }()

	v4Ans := netip.MustParseAddr("142.251.154.4")
	v6Ans := netip.MustParseAddr("2001:4860:4826:400::")
	fakeV4Dest := netip.MustParseAddrPort("28.0.0.42:443")

	t.Run("prefer_ipv6 queries AAAA first even for IPv4 FakeIP", func(t *testing.T) {
		d := newTestEndpointDialer()
		d.SetResolveDNS(netip.MustParseAddrPort("127.0.0.2:53"))
		d.SetResolveDNSPrefer(dialer.ResolveDNSPreferIPv6)
		cp := testDialControlPlane(newTestFixedOutboundGroup(d))

		var mu sync.Mutex
		var qtypes []uint16
		resolveIPViaDialer = func(_ context.Context, _ netproxy.Dialer, _ netip.AddrPort, _ string, typ uint16, _ string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			qtypes = append(qtypes, typ)
			mu.Unlock()
			if typ == dnsmessage.TypeAAAA {
				return []netip.Addr{v6Ans}, time.Minute, nil
			}
			return []netip.Addr{v4Ans}, time.Minute, nil
		}

		res := &proxyDialResult{Dialer: d, SniffedDomain: "www.youtube.com"}
		err := cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    fakeV4Dest,
		}, res)
		if err != nil {
			t.Fatalf("applyProxyResolveDNS: %v", err)
		}
		if res.DialTarget != netip.AddrPortFrom(v6Ans, 443).String() {
			t.Fatalf("DialTarget = %q, want IPv6 %q", res.DialTarget, netip.AddrPortFrom(v6Ans, 443).String())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(qtypes) == 0 || qtypes[0] != dnsmessage.TypeAAAA {
			t.Fatalf("first qtype = %v, want TypeAAAA (%d)", qtypes, dnsmessage.TypeAAAA)
		}
	})

	t.Run("ipv6_only never falls back to TypeA", func(t *testing.T) {
		d := newTestEndpointDialer()
		d.SetResolveDNS(netip.MustParseAddrPort("127.0.0.2:53"))
		d.SetResolveDNSPrefer(dialer.ResolveDNSIPv6Only)
		cp := testDialControlPlane(newTestFixedOutboundGroup(d))

		var mu sync.Mutex
		var qtypes []uint16
		resolveIPViaDialer = func(_ context.Context, _ netproxy.Dialer, _ netip.AddrPort, _ string, typ uint16, _ string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			qtypes = append(qtypes, typ)
			mu.Unlock()
			if typ == dnsmessage.TypeAAAA {
				return nil, 0, errors.New("no AAAA record")
			}
			return []netip.Addr{v4Ans}, time.Minute, nil
		}

		res := &proxyDialResult{Dialer: d, SniffedDomain: "ipv4-only.example.com"}
		err := cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    fakeV4Dest,
		}, res)
		if err == nil {
			t.Fatalf("expected ipv6_only to fail when no AAAA exists, got DialTarget=%q", res.DialTarget)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, qt := range qtypes {
			if qt == dnsmessage.TypeA {
				t.Fatalf("ipv6_only must not query TypeA, saw %v", qtypes)
			}
		}
	})

	t.Run("ipv4_only never falls back to TypeAAAA", func(t *testing.T) {
		d := newTestEndpointDialer()
		d.SetResolveDNS(netip.MustParseAddrPort("127.0.0.2:53"))
		d.SetResolveDNSPrefer(dialer.ResolveDNSIPv4Only)
		cp := testDialControlPlane(newTestFixedOutboundGroup(d))

		var mu sync.Mutex
		var qtypes []uint16
		resolveIPViaDialer = func(_ context.Context, _ netproxy.Dialer, _ netip.AddrPort, _ string, typ uint16, _ string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			qtypes = append(qtypes, typ)
			mu.Unlock()
			if typ == dnsmessage.TypeA {
				return nil, 0, errors.New("no A record")
			}
			return []netip.Addr{v6Ans}, time.Minute, nil
		}

		res := &proxyDialResult{Dialer: d, SniffedDomain: "ipv6-only.example.com"}
		err := cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    netip.MustParseAddrPort("[fc00::42]:443"),
		}, res)
		if err == nil {
			t.Fatalf("expected ipv4_only to fail when no A exists, got DialTarget=%q", res.DialTarget)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, qt := range qtypes {
			if qt == dnsmessage.TypeAAAA {
				t.Fatalf("ipv4_only must not query TypeAAAA, saw %v", qtypes)
			}
		}
	})

	t.Run("TCP 443 prefetch warms the same prefer_ipv6 cache entry used by UDP 443", func(t *testing.T) {
		d := newTestEndpointDialer()
		d.SetResolveDNS(netip.MustParseAddrPort("127.0.0.2:53"))
		d.SetResolveDNSPrefer(dialer.ResolveDNSPreferIPv6)
		cp := testDialControlPlane(newTestFixedOutboundGroup(d))

		var lookups int
		var mu sync.Mutex
		done := make(chan struct{}, 1)
		resolveIPViaDialer = func(_ context.Context, _ netproxy.Dialer, _ netip.AddrPort, _ string, typ uint16, _ string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			lookups++
			mu.Unlock()
			defer func() {
				select {
				case done <- struct{}{}:
				default:
				}
			}()
			if typ == dnsmessage.TypeAAAA {
				return []netip.Addr{v6Ans}, time.Minute, nil
			}
			return []netip.Addr{v4Ans}, time.Minute, nil
		}

		tcpRes := &proxyDialResult{
			OutboundIndex: consts.OutboundUserDefinedMin,
			Dialer:        d,
			Outbound:      cp.outbounds[consts.OutboundUserDefinedMin],
			Mark:          cp.soMarkFromDae,
			SniffedDomain: "prefetch-v6.example.com",
		}
		cp.prefetchProxyResolveDNSForResult(tcpRes, "prefetch-v6.example.com", resolveDNSPreferV6(d, fakeV4Dest.Addr()))
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("prefetch did not complete")
		}
		// Wait briefly for storePrefetch to commit the entry.
		deadline := time.Now().Add(time.Second)
		key := resolveDNSResultKey(tcpRes, "prefetch-v6.example.com", true)
		for time.Now().Before(deadline) {
			if _, _, hit, _ := cp.resolveDNSPins.lookupPin(key, time.Now()); hit {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}

		udpRes := &proxyDialResult{
			OutboundIndex: consts.OutboundUserDefinedMin,
			Dialer:        d,
			Outbound:      cp.outbounds[consts.OutboundUserDefinedMin],
			Mark:          cp.soMarkFromDae,
			SniffedDomain: "prefetch-v6.example.com",
		}
		if err := cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    fakeV4Dest,
		}, udpRes); err != nil {
			t.Fatalf("applyProxyResolveDNS after prefetch: %v", err)
		}
		if udpRes.DialTarget != netip.AddrPortFrom(v6Ans, 443).String() {
			t.Fatalf("DialTarget = %q, want prefetched IPv6 %q", udpRes.DialTarget, netip.AddrPortFrom(v6Ans, 443).String())
		}
		mu.Lock()
		gotLookups := lookups
		mu.Unlock()
		if gotLookups != 1 {
			t.Fatalf("expected UDP to hit prefetched IPv6 cache (lookups=1), got lookups=%d", gotLookups)
		}
	})

	t.Run("strict mode refuses fail-open when circuit is open or half-open probe fails", func(t *testing.T) {
		d := newTestEndpointDialer()
		d.SetResolveDNS(netip.MustParseAddrPort("127.0.0.2:53"))
		d.SetResolveDNSPrefer(dialer.ResolveDNSIPv6Only)
		cp := testDialControlPlane(newTestFixedOutboundGroup(d))

		resolveIPViaDialer = func(_ context.Context, _ netproxy.Dialer, _ netip.AddrPort, _ string, _ uint16, _ string) ([]netip.Addr, time.Duration, error) {
			return nil, 0, errors.New("resolver unreachable")
		}

		// Trip the circuit breaker using non-negative failures.
		now := time.Now()
		for range consts.ResolveDNSCircuitFailureThreshold {
			d.RecordResolveDNSFailure(errors.New("resolver unreachable"), now)
		}

		// Circuit open: strict ipv6_only must return an error, NOT fail open to domain:port.
		resOpen := &proxyDialResult{Dialer: d, SniffedDomain: "strict-open.example.com"}
		err := cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    fakeV4Dest,
		}, resOpen)
		if err == nil {
			t.Fatalf("strict ipv6_only failed open while circuit open: DialTarget=%q", resOpen.DialTarget)
		}
		if resOpen.DialTarget != "" {
			t.Fatalf("strict ipv6_only mutated DialTarget=%q on circuit-open error", resOpen.DialTarget)
		}
		if got := cp.resolveDNSPins.metrics.failOpen.Load(); got != 0 {
			t.Fatalf("strict ipv6_only recorded failOpen=%d, want 0", got)
		}

		// Half-open probe failure: strict ipv6_only must also return error, NOT fail open.
		// Backdate failure timestamp past cooldown so AllowResolveDNS yields halfOpen=true.
		past := time.Now().Add(-consts.ResolveDNSCircuitOpenDuration - time.Second)
		for range consts.ResolveDNSCircuitFailureThreshold {
			d.RecordResolveDNSFailure(errors.New("resolver unreachable"), past)
		}
		resHalf := &proxyDialResult{Dialer: d, SniffedDomain: "strict-halfopen.example.com"}
		err = cp.applyProxyResolveDNS(context.Background(), &proxyDialParam{
			Network: "udp",
			Dest:    fakeV4Dest,
		}, resHalf)
		if err == nil {
			t.Fatalf("strict ipv6_only failed open on half-open probe failure: DialTarget=%q", resHalf.DialTarget)
		}
		if got := cp.resolveDNSPins.metrics.failOpen.Load(); got != 0 {
			t.Fatalf("strict ipv6_only recorded failOpen=%d on half-open failure, want 0", got)
		}
	})
}
