// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	dnsmessage "github.com/miekg/dns"
)

func TestFakeIPStandaloneDIPRealAndCached(t *testing.T) {
	store, _ := newTestFakeIPStore(t, "other.example")
	m := testFakeIPMatcher(t, "dip(203.0.113.0/24, '2001:db8::/32') -> direct\nfallback: proxy", []string{"proxy"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)
	for _, tc := range []struct {
		rr   string
		fake bool
	}{
		{"A 203.0.113.10", false}, {"AAAA 2001:db8::10", false}, {"A 192.0.2.1", true}, {"AAAA 2001:db9::10", true},
	} {
		rr, err := dnsmessage.NewRR("dip.example. 60 IN " + tc.rr)
		if err != nil {
			t.Fatal(err)
		}
		msg := new(dnsmessage.Msg)
		msg.SetQuestion("dip.example.", rr.Header().Rrtype)
		msg.Response = true
		msg.Answer = []dnsmessage.RR{rr}
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		cached, err := p.PackedOrReal("dip.example.", rr.Header().Rrtype, wire, netip.Addr{}, [6]byte{})
		if err != nil {
			t.Fatal(err)
		}
		fromCache := new(dnsmessage.Msg)
		if err = fromCache.Unpack(cached); err != nil {
			t.Fatal(err)
		}
		if err = p.RewriteMsg(msg, netip.Addr{}, [6]byte{}); err != nil {
			t.Fatal(err)
		}
		for _, got := range []*dnsmessage.Msg{msg, fromCache} {
			if changed := len(got.Answer) != 1 || got.Answer[0].String() != rr.String(); changed != tc.fake {
				t.Fatalf("%s got %v", tc.rr, got.Answer)
			}
		}
	}
	if !p.ShouldFake("dip.example.", dnsmessage.TypeA, netip.Addr{}, [6]byte{}, []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("192.0.2.1")}) {
		t.Fatal("mixed answers require proxy")
	}
}

func TestFakeIPDIPDialRefreshesMissingRealAddressOnce(t *testing.T) {
	store, fake := newTestFakeIPStore(t, "dip.example")
	cp := testDialControlPlane(newTestFixedOutboundGroup(newTestEndpointDialer()))
	attachFakeIPStore(cp, store)
	attachTestDirectOutbound(cp)
	cp.routingMatcher = testFakeIPMatcher(t, "dip(203.0.113.0/24) -> direct\nfallback: proxy", []string{"proxy"})
	cp.controlPlaneDNSRuntime = controlPlaneDNSRuntime{dnsController: newEnsureRealTestController(t, store)}
	var calls atomic.Int32
	withStubDnsForwarder(t, func(context.Context, []byte) (*dnsmessage.Msg, error) {
		calls.Add(1)
		return dnsAResponseMsg("dip.example.", "203.0.113.10"), nil
	})
	for range 2 {
		res, err := cp.chooseProxyDialer(t.Context(), &proxyDialParam{Outbound: consts.OutboundControlPlaneRouting, Src: netip.MustParseAddrPort("192.0.2.10:40000"), Dest: netip.AddrPortFrom(fake, 443), Network: "tcp"})
		if err != nil {
			t.Fatal(err)
		}
		if res.OutboundIndex != consts.OutboundDirect || res.DialTarget != "203.0.113.10:443" {
			t.Fatalf("out=%d target=%s", res.OutboundIndex, res.DialTarget)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls %d", calls.Load())
	}
}
