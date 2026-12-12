/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/config"
	dnsmessage "github.com/miekg/dns"
)

func TestRewriteMsgNoInet6AAAAIsNODATA(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	if err := store.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	aaaa := new(dnsmessage.Msg)
	aaaa.SetQuestion("chatgpt.com.", dnsmessage.TypeAAAA)
	aaaa.Response = true
	aaaa.Rcode = dnsmessage.RcodeSuccess
	aaaa.Answer = []dnsmessage.RR{&dnsmessage.AAAA{
		Hdr:  dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: 60},
		AAAA: net.ParseIP("2001:db8::1"),
	}}
	if err := p.RewriteMsg(aaaa, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	if len(aaaa.Answer) != 0 {
		t.Fatalf("AAAA answers = %v, want NODATA", aaaa.Answer)
	}
	if _, _, ok := store.Lookup("chatgpt.com."); ok || store.seq != 0 {
		t.Fatal("AAAA NODATA allocated an IPv4 mapping")
	}
	for _, name := range []string{"one.chatgpt.com.", "two.chatgpt.com.", "three.chatgpt.com."} {
		wire, err := dnsAAAAResponseMsg(name, "2001:db8::1").Pack()
		if err != nil {
			t.Fatal(err)
		}
		out, err := p.PackedOrReal(name, dnsmessage.TypeAAAA, wire, netip.Addr{}, [6]byte{})
		if err != nil {
			t.Fatal(err)
		}
		var msg dnsmessage.Msg
		if err := msg.Unpack(out); err != nil || len(msg.Answer) != 0 || store.seq != 0 {
			t.Fatalf("AAAA %s: answers %v, WAL seq %d, err %v", name, msg.Answer, store.seq, err)
		}
	}

	a := new(dnsmessage.Msg)
	a.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	a.Response = true
	a.Rcode = dnsmessage.RcodeSuccess
	a.Answer = []dnsmessage.RR{&dnsmessage.A{
		Hdr: dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.1.1.1").To4(),
	}}
	if err := p.RewriteMsg(a, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	mustFakeA(t, a, v4)

	aaaaOnlyA := new(dnsmessage.Msg)
	aaaaOnlyA.SetQuestion("ipv6only.chatgpt.com.", dnsmessage.TypeA)
	aaaaOnlyA.Response = true
	aaaaOnlyA.Rcode = dnsmessage.RcodeSuccess
	if err := p.RewriteMsg(aaaaOnlyA, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	if len(aaaaOnlyA.Answer) != 0 {
		t.Fatal("A NODATA must not invent a FakeIP without real address evidence")
	}
}

func TestRewriteMsgInet6StillFakesAAAA(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	v6 := netip.MustParsePrefix("fd00:daee::/112")
	if err := store.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	aaaa := new(dnsmessage.Msg)
	aaaa.SetQuestion("chatgpt.com.", dnsmessage.TypeAAAA)
	aaaa.Response = true
	aaaa.Rcode = dnsmessage.RcodeSuccess
	aaaa.Answer = []dnsmessage.RR{&dnsmessage.AAAA{
		Hdr:  dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: 60},
		AAAA: net.ParseIP("2001:db8::1"),
	}}
	if err := p.RewriteMsg(aaaa, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	if len(aaaa.Answer) != 1 {
		t.Fatalf("AAAA answers = %v, want one FakeIP", aaaa.Answer)
	}
	ip, ok := dnsAnswerIP(aaaa.Answer[0])
	if !ok || !v6.Contains(ip) {
		t.Fatalf("AAAA answer = %v, want FakeIP in %s", aaaa.Answer[0], v6)
	}
}

func mustFakeA(t *testing.T, msg *dnsmessage.Msg, v4 netip.Prefix) {
	t.Helper()
	if msg == nil || len(msg.Answer) != 1 {
		t.Fatalf("A answers = %v, want one FakeIP", msg)
	}
	ip, ok := dnsAnswerIP(msg.Answer[0])
	if !ok || !v4.Contains(ip) {
		t.Fatalf("A answer = %v, want FakeIP in %s", msg.Answer[0], v4)
	}
}

func TestPackedAnswerDoesNotAliasCachedBytes(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	if err := store.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	first, err := p.packedAnswer("chatgpt.com.", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) < 2 {
		t.Fatalf("packed too short: %d", len(first))
	}
	first[0], first[1] = 0x12, 0x34

	second, err := p.packedAnswer("chatgpt.com.", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if second[0] == 0x12 && second[1] == 0x34 {
		t.Fatal("cached packed bytes were mutated by the caller")
	}
	if &first[0] == &second[0] {
		t.Fatal("packedAnswer returned the same backing array twice")
	}
}

func TestPackedOrRealDoesNotFakeInvalidRealAnswers(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	if err := store.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)
	src := netip.Addr{}
	var mac [6]byte

	nx := new(dnsmessage.Msg)
	nx.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	nx.SetRcode(nx, dnsmessage.RcodeNameError)
	nxPacked, err := nx.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.PackedOrReal("chatgpt.com.", dnsmessage.TypeA, nxPacked, src, mac)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(nxPacked) {
		t.Fatal("NXDOMAIN must not be rewritten to FakeIP")
	}

	mustPackedFakeA := func(t *testing.T, packed []byte) {
		t.Helper()
		out := new(dnsmessage.Msg)
		if err := out.Unpack(packed); err != nil {
			t.Fatal(err)
		}
		mustFakeA(t, out, v4)
	}

	nodata := new(dnsmessage.Msg)
	nodata.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	nodata.SetReply(nodata)
	nodataPacked, err := nodata.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err = p.PackedOrReal("chatgpt.com.", dnsmessage.TypeA, nodataPacked, src, mac)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(nodataPacked) {
		t.Fatal("NODATA must not acquire a FakeIP")
	}

	aaaaOnly := new(dnsmessage.Msg)
	aaaaOnly.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	aaaaOnly.SetReply(aaaaOnly)
	aaaaOnly.Answer = []dnsmessage.RR{&dnsmessage.AAAA{
		Hdr:  dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: 60},
		AAAA: net.ParseIP("2001:db8::1"),
	}}
	aaaaOnlyPacked, err := aaaaOnly.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err = p.PackedOrReal("chatgpt.com.", dnsmessage.TypeA, aaaaOnlyPacked, src, mac)
	if err != nil {
		t.Fatal(err)
	}
	mustPackedFakeA(t, got)

	okA := new(dnsmessage.Msg)
	okA.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	okA.SetReply(okA)
	okA.Answer = []dnsmessage.RR{&dnsmessage.A{
		Hdr: dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.1.1.1").To4(),
	}}
	okPacked, err := okA.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err = p.PackedOrReal("chatgpt.com.", dnsmessage.TypeA, okPacked, src, mac)
	if err != nil {
		t.Fatal(err)
	}
	mustPackedFakeA(t, got)
}

func TestPackedOrRealInet6OnDoesNotFakeNODATAA(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	v6 := netip.MustParsePrefix("fd00:daee::/112")
	if err := store.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	nodata := new(dnsmessage.Msg)
	nodata.SetQuestion("chatgpt.com.", dnsmessage.TypeA)
	nodata.SetReply(nodata)
	nodataPacked, err := nodata.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.PackedOrReal("chatgpt.com.", dnsmessage.TypeA, nodataPacked, netip.Addr{}, [6]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(nodataPacked) {
		t.Fatal("with inet6 on, NODATA A must not be rewritten to Fake A")
	}
}

func TestAssignAfterInet6PoolSwitchGetsAAAA(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	v6a := netip.MustParsePrefix("fd00:daee::/112")
	v6b := netip.MustParsePrefix("fd00:daef::/112")
	if err := store.Open(v4, v6a); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	old4, old6, err := p.assign("chatgpt.com")
	if err != nil {
		t.Fatal(err)
	}
	if !v6a.Contains(old6) {
		t.Fatalf("initial AAAA = %v, want %s", old6, v6a)
	}
	if _, err := p.packedAnswer("chatgpt.com.", dnsmessage.TypeAAAA); err != nil {
		t.Fatal(err)
	}

	store.ApplyRanges(v4, v6b)
	got4, got6, err := p.assign("chatgpt.com")
	if err != nil {
		t.Fatal(err)
	}
	if got4 != old4 {
		t.Fatalf("IPv4 changed %v -> %v", old4, got4)
	}
	if !got6.IsValid() || !v6b.Contains(got6) {
		t.Fatalf("after pool switch AAAA = %v, want new address in %s", got6, v6b)
	}
	if got6 == old6 {
		t.Fatal("after pool switch AAAA stayed on the parked prefix")
	}

	packed, err := p.packedAnswer("chatgpt.com.", dnsmessage.TypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dnsmessage.Msg)
	if err := msg.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("packed AAAA = %v, want one FakeIP", msg.Answer)
	}
	ip, ok := dnsAnswerIP(msg.Answer[0])
	if !ok || ip != got6 {
		t.Fatalf("packed AAAA = %v, want %v", msg.Answer, got6)
	}
}

func TestRewriteMsgSkipsFakeWhenDestCIDRIsDirect(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	if err := store.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, `
domain(suffix: example.com) && ip(203.0.113.0/24) -> CN_CN
domain(suffix: example.com) -> AI
fallback: direct
`, []string{"CN_CN", "AI"})
	m.fakeIPLeafIsProxy = func(idx consts.OutboundIndex) bool {
		return idx != consts.OutboundUserDefinedMin
	}
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)

	real := net.ParseIP("203.0.113.1").To4()
	a := new(dnsmessage.Msg)
	a.SetQuestion("www.example.com.", dnsmessage.TypeA)
	a.Response = true
	a.Rcode = dnsmessage.RcodeSuccess
	a.Answer = []dnsmessage.RR{&dnsmessage.A{
		Hdr: dnsmessage.RR_Header{Name: "www.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
		A:   real,
	}}
	if err := p.RewriteMsg(a, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	if len(a.Answer) != 1 {
		t.Fatalf("answers = %v, want real A kept", a.Answer)
	}
	ip, ok := dnsAnswerIP(a.Answer[0])
	if !ok || ip.String() != "203.0.113.1" {
		t.Fatalf("got %v, want real 203.0.113.1 (CN dest must not FakeIP)", a.Answer)
	}

	proxy := new(dnsmessage.Msg)
	proxy.SetQuestion("www.example.com.", dnsmessage.TypeA)
	proxy.Response = true
	proxy.Rcode = dnsmessage.RcodeSuccess
	proxy.Answer = []dnsmessage.RR{&dnsmessage.A{
		Hdr: dnsmessage.RR_Header{Name: "www.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
		A:   net.ParseIP("198.51.100.1").To4(),
	}}
	if err := p.RewriteMsg(proxy, netip.Addr{}, [6]byte{}); err != nil {
		t.Fatal(err)
	}
	mustFakeA(t, proxy, v4)
}

func TestFakeIPPreservesEmptyAuthorityAndReject(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	if err := store.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	m := testFakeIPMatcher(t, "domain(suffix: chatgpt.com) -> AI\nfallback: direct", []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)
	for _, typ := range []uint16{dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS} {
		msg := new(dnsmessage.Msg)
		msg.SetQuestion("chatgpt.com.", typ)
		msg.Response = true
		msg.Ns = []dnsmessage.RR{&dnsmessage.SOA{Hdr: dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, Ttl: 30}, Ns: "ns.chatgpt.com.", Mbox: "hostmaster.chatgpt.com.", Minttl: 30}}
		before := msg.String()
		if err := p.RewriteMsg(msg, netip.Addr{}, [6]byte{}); err != nil {
			t.Fatal(err)
		}
		if msg.String() != before {
			t.Fatalf("type %d changed empty answer/authority", typ)
		}
		msg.Ns = nil // The response reject path clears Answer, without inventing an address.
		if err := p.RewriteMsg(msg, netip.Addr{}, [6]byte{}); err != nil {
			t.Fatal(err)
		}
		if len(msg.Answer) != 0 {
			t.Fatalf("type %d revived rejection", typ)
		}
	}
}

func TestFakeIPPackedFollowsIPv4PoolChange(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 8)
	first := netip.MustParsePrefix("198.18.0.0/24")
	next := netip.MustParsePrefix("198.19.0.0/24")
	if err := store.Open(first, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, nil, nil, 1)
	before, err := p.packedAnswer("example.com.", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	var old dnsmessage.Msg
	if err := old.Unpack(before); err != nil {
		t.Fatal(err)
	}
	mustFakeA(t, &old, first)
	store.ApplyRanges(next, netip.Prefix{})
	after, err := p.packedAnswer("example.com.", dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	var got dnsmessage.Msg
	if err := got.Unpack(after); err != nil {
		t.Fatal(err)
	}
	mustFakeA(t, &got, next)
}

func TestFakeIPPreservesNonAddressRecordsAndRewritesCNAMEChains(t *testing.T) {
	store := NewFakeIPStore(t.TempDir(), 16)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	v6 := netip.MustParsePrefix("fd00:daee::/112")
	if err := store.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	m := testFakeIPMatcher(t, `
domain(suffix: chatgpt.com) -> AI
fallback: direct
`, []string{"AI"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, m, nil, 1)
	src := netip.Addr{}
	var mac [6]byte

	// Non-address records (TXT, MX, SRV, NS, CAA, SOA, explicit CNAME) must pass
	// through untouched on both RewriteMsg and PackedOrReal.
	passthroughCases := []struct {
		name  string
		qtype uint16
		rr    dnsmessage.RR
	}{
		{
			name:  "TXT",
			qtype: dnsmessage.TypeTXT,
			rr: &dnsmessage.TXT{
				Hdr: dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, Ttl: 60},
				Txt: []string{"v=spf1 include:_spf.chatgpt.com ~all"},
			},
		},
		{
			name:  "MX",
			qtype: dnsmessage.TypeMX,
			rr: &dnsmessage.MX{
				Hdr:        dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, Ttl: 60},
				Preference: 10,
				Mx:         "mail.chatgpt.com.",
			},
		},
		{
			name:  "SRV",
			qtype: dnsmessage.TypeSRV,
			rr: &dnsmessage.SRV{
				Hdr:      dnsmessage.RR_Header{Name: "_https._tcp.chatgpt.com.", Rrtype: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET, Ttl: 60},
				Priority: 10,
				Weight:   5,
				Port:     443,
				Target:   "edge.chatgpt.com.",
			},
		},
		{
			name:  "NS",
			qtype: dnsmessage.TypeNS,
			rr: &dnsmessage.NS{
				Hdr: dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, Ttl: 60},
				Ns:  "ns1.chatgpt.com.",
			},
		},
		{
			name:  "CAA",
			qtype: dnsmessage.TypeCAA,
			rr: &dnsmessage.CAA{
				Hdr:   dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeCAA, Class: dnsmessage.ClassINET, Ttl: 60},
				Tag:   "issue",
				Value: "letsencrypt.org",
			},
		},
		{
			name:  "SOA",
			qtype: dnsmessage.TypeSOA,
			rr: &dnsmessage.SOA{
				Hdr:    dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, Ttl: 60},
				Ns:     "ns1.chatgpt.com.",
				Mbox:   "hostmaster.chatgpt.com.",
				Serial: 1,
			},
		},
		{
			name:  "CNAME",
			qtype: dnsmessage.TypeCNAME,
			rr: &dnsmessage.CNAME{
				Hdr:    dnsmessage.RR_Header{Name: "api.chatgpt.com.", Rrtype: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, Ttl: 60},
				Target: "cdn.chatgpt.com.",
			},
		},
	}

	for _, tc := range passthroughCases {
		qname := tc.rr.Header().Name
		msg := new(dnsmessage.Msg)
		msg.SetQuestion(qname, tc.qtype)
		msg.SetReply(msg)
		msg.Answer = []dnsmessage.RR{tc.rr}
		packed, err := msg.Pack()
		if err != nil {
			t.Fatalf("%s Pack: %v", tc.name, err)
		}
		gotPacked, err := p.PackedOrReal(qname, tc.qtype, packed, src, mac)
		if err != nil {
			t.Fatalf("%s PackedOrReal: %v", tc.name, err)
		}
		if string(gotPacked) != string(packed) {
			t.Fatalf("%s PackedOrReal unexpectedly rewrote non-address record", tc.name)
		}

		before := msg.String()
		if err := p.RewriteMsg(msg, src, mac); err != nil {
			t.Fatalf("%s RewriteMsg: %v", tc.name, err)
		}
		if msg.String() != before || len(msg.Answer) != 1 {
			t.Fatalf("%s RewriteMsg altered response:\ngot:\n%s\nwant:\n%s", tc.name, msg.String(), before)
		}
	}

	// HTTPS and SVCB must still rewrite to NODATA so clients fall back to A/AAAA.
	for _, rr := range []dnsmessage.RR{
		&dnsmessage.HTTPS{
			SVCB: dnsmessage.SVCB{
				Hdr:      dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET, Ttl: 60},
				Priority: 1,
				Target:   ".",
			},
		},
		&dnsmessage.SVCB{
			Hdr:      dnsmessage.RR_Header{Name: "chatgpt.com.", Rrtype: dnsmessage.TypeSVCB, Class: dnsmessage.ClassINET, Ttl: 60},
			Priority: 1,
			Target:   ".",
		},
	} {
		msg := new(dnsmessage.Msg)
		msg.SetQuestion("chatgpt.com.", rr.Header().Rrtype)
		msg.SetReply(msg)
		msg.Answer = []dnsmessage.RR{rr}
		if err := p.RewriteMsg(msg, src, mac); err != nil {
			t.Fatalf("type %d RewriteMsg: %v", rr.Header().Rrtype, err)
		}
		if len(msg.Answer) != 0 {
			t.Fatalf("type %d Answer = %v, want NODATA", rr.Header().Rrtype, msg.Answer)
		}
	}

	// A and AAAA responses containing a CNAME chain must still rewrite to FakeIP.
	aCNAME := new(dnsmessage.Msg)
	aCNAME.SetQuestion("api.chatgpt.com.", dnsmessage.TypeA)
	aCNAME.SetReply(aCNAME)
	aCNAME.Answer = []dnsmessage.RR{
		&dnsmessage.CNAME{
			Hdr:    dnsmessage.RR_Header{Name: "api.chatgpt.com.", Rrtype: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, Ttl: 60},
			Target: "edge.cdn.example.",
		},
		&dnsmessage.A{
			Hdr: dnsmessage.RR_Header{Name: "edge.cdn.example.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
			A:   net.ParseIP("104.18.32.47").To4(),
		},
	}
	if err := p.RewriteMsg(aCNAME, src, mac); err != nil {
		t.Fatalf("A with CNAME chain RewriteMsg: %v", err)
	}
	mustFakeA(t, aCNAME, v4)

	aaaaCNAME := new(dnsmessage.Msg)
	aaaaCNAME.SetQuestion("api.chatgpt.com.", dnsmessage.TypeAAAA)
	aaaaCNAME.SetReply(aaaaCNAME)
	aaaaCNAME.Answer = []dnsmessage.RR{
		&dnsmessage.CNAME{
			Hdr:    dnsmessage.RR_Header{Name: "api.chatgpt.com.", Rrtype: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, Ttl: 60},
			Target: "edge.cdn.example.",
		},
		&dnsmessage.AAAA{
			Hdr:  dnsmessage.RR_Header{Name: "edge.cdn.example.", Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: 60},
			AAAA: net.ParseIP("2606:4700::1"),
		},
	}
	if err := p.RewriteMsg(aaaaCNAME, src, mac); err != nil {
		t.Fatalf("AAAA with CNAME chain RewriteMsg: %v", err)
	}
	if len(aaaaCNAME.Answer) != 1 {
		t.Fatalf("AAAA with CNAME chain answers = %v, want one FakeIP", aaaaCNAME.Answer)
	}
	ip6, ok := dnsAnswerIP(aaaaCNAME.Answer[0])
	if !ok || !v6.Contains(ip6) {
		t.Fatalf("AAAA with CNAME chain answer = %v, want FakeIP in %s", aaaaCNAME.Answer[0], v6)
	}
}

func BenchmarkFakeIPPackedMappingHit(b *testing.B) {
	store := NewFakeIPStore(b.TempDir(), 8)
	if err := store.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	policy := NewFakeIPPolicy(config.FakeIP{Enable: true, Ttl: 60}, store, nil, nil, 1)
	if _, err := policy.packedAnswer("example.com.", dnsmessage.TypeA); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := policy.packedAnswer("example.com.", dnsmessage.TypeA); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFakeIPServiceBindingDestinations(t *testing.T) {
	s := NewFakeIPStore(t.TempDir(), 1)
	if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := testFakeIPMatcher(t, `
dip(203.0.113.0/24) -> proxy
ipversion(6) && dip('2001:db8:1::/48') -> proxy
fallback: direct
`, []string{"proxy"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true}, s, m, nil, 1)
	for _, typ := range []string{"HTTPS", "SVCB"} {
		for _, tc := range []struct {
			record   string
			suppress bool
		}{
			{"1 . ipv4hint=203.0.113.10", true},
			{"1 . ipv4hint=192.0.2.1 ipv6hint=2001:db8:1::2", true},
			{"1 . ipv4hint=192.0.2.1,203.0.113.10", true},
			{"1 . ipv4hint=192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,203.0.113.10", true},
			{"1 . ipv4hint=192.0.2.1 ipv6hint=2001:db8:2::2", false},
			{"1 . alpn=h2", false},
			{"0 alt.example.", false},
		} {
			rr, err := dnsmessage.NewRR("svc.example. 60 IN " + typ + " " + tc.record)
			if err != nil {
				t.Fatal(err)
			}
			msg := new(dnsmessage.Msg)
			msg.SetQuestion("svc.example.", rr.Header().Rrtype)
			msg.Response = true
			msg.Answer = []dnsmessage.RR{rr}
			wire, err := msg.Pack()
			if err != nil {
				t.Fatal(err)
			}
			out, err := p.PackedOrReal("svc.example.", rr.Header().Rrtype, wire, netip.Addr{}, [6]byte{})
			if err != nil {
				t.Fatal(err)
			}
			var packed dnsmessage.Msg
			if err := packed.Unpack(out); err != nil {
				t.Fatal(err)
			}
			if err := p.RewriteMsg(msg, netip.Addr{}, [6]byte{}); err != nil {
				t.Fatal(err)
			}
			for _, got := range []*dnsmessage.Msg{msg, &packed} {
				if (len(got.Answer) == 0) != tc.suppress || got.Rcode != dnsmessage.RcodeSuccess {
					t.Errorf("%s %s: got %v, want NODATA=%t", typ, tc.record, got.Answer, tc.suppress)
				}
			}
		}
	}
	if s.seq != 0 {
		t.Fatal("service bindings allocated a mapping")
	}
}

func BenchmarkFakeIPDirectResponse(b *testing.B) {
	s := NewFakeIPStore(b.TempDir(), 8)
	if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	m := testFakeIPMatcher(b, "dip(203.0.113.0/24) -> proxy\nfallback: direct", []string{"proxy"})
	p := NewFakeIPPolicy(config.FakeIP{Enable: true}, s, m, nil, 1)
	for _, record := range []string{"A 192.0.2.1", "HTTPS 1 . ipv4hint=192.0.2.1 ipv6hint=2001:db8::1"} {
		rr, err := dnsmessage.NewRR("svc.example. 60 IN " + record)
		if err != nil {
			b.Fatal(err)
		}
		msg := new(dnsmessage.Msg)
		msg.SetQuestion("svc.example.", rr.Header().Rrtype)
		msg.Response = true
		msg.Answer = []dnsmessage.RR{rr}
		b.Run(dnsmessage.TypeToString[rr.Header().Rrtype], func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := p.RewriteMsg(msg, netip.Addr{}, [6]byte{}); err != nil {
					b.Fatal(err)
				}
			}
			if len(msg.Answer) != 1 {
				b.Fatal("direct answer changed")
			}
		})
	}
}
