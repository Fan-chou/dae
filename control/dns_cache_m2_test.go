/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"
)

func makeTestPackedAResponse(t testing.TB, qname string, ttl uint32) (*DnsCache, []byte) {
	t.Helper()
	now := time.Now()
	rr := &dnsmessage.A{
		Hdr: dnsmessage.RR_Header{
			Name:   dnsmessage.CanonicalName(qname),
			Rrtype: dnsmessage.TypeA,
			Class:  dnsmessage.ClassINET,
			Ttl:    ttl,
		},
		A: net.ParseIP("93.184.216.34").To4(),
	}
	cache := &DnsCache{
		Rcode:            dnsmessage.RcodeSuccess,
		Answer:           []dnsmessage.RR{rr},
		Deadline:         now.Add(time.Duration(ttl) * time.Second),
		OriginalDeadline: now.Add(time.Duration(ttl) * time.Second),
		ReceivedAt:       now,
	}
	if err := cache.prepackResponseBeforeStore(dnsmessage.CanonicalName(qname), dnsmessage.TypeA, ttl, now); err != nil {
		t.Fatalf("prepackResponseBeforeStore: %v", err)
	}
	wire := cache.GetPackedResponseWithApproximateTTL(dnsmessage.CanonicalName(qname), dnsmessage.TypeA, now)
	if wire == nil {
		t.Fatal("GetPackedResponseWithApproximateTTL returned nil")
	}
	return cache, wire
}

func TestCanSpliceEDNS0WireAdmissionAndTTL(t *testing.T) {
	cache, wire := makeTestPackedAResponse(t, "edns-fast.example.com.", 60)

	// 1. Plain EDNS0 (DO=0, no options, sufficient UDP size) must be admitted.
	plainReq := new(dnsmessage.Msg)
	plainReq.SetQuestion("edns-fast.example.com.", dnsmessage.TypeA)
	plainReq.SetEdns0(1232, false)
	if !canSpliceEDNS0Wire(plainReq, wire, nil) {
		t.Fatal("plain EDNS0 query should be admitted to wire splice fast path")
	}

	// Verify spliced wire with aged TTL unpacks cleanly and decrements TTL.
	agedTime := cache.ReceivedAt.Add(15 * time.Second)
	agedWire := cache.GetPackedResponseWithApproximateTTL("edns-fast.example.com.", dnsmessage.TypeA, agedTime)
	spliced := make([]byte, len(agedWire)+len(dnsPlainEDNS0OPT))
	copy(spliced, agedWire)
	copy(spliced[len(agedWire):], dnsPlainEDNS0OPT[:])
	binary.BigEndian.PutUint16(spliced[0:2], 0x4242)
	binary.BigEndian.PutUint16(spliced[10:12], 1)

	var unpacked dnsmessage.Msg
	if err := unpacked.Unpack(spliced); err != nil {
		t.Fatalf("unpack spliced EDNS0 wire: %v", err)
	}
	if unpacked.Id != 0x4242 {
		t.Fatalf("unpacked ID = 0x%x, want 0x4242", unpacked.Id)
	}
	opt := unpacked.IsEdns0()
	if opt == nil || opt.UDPSize() != dnsmessage.MaxMsgSize || opt.Do() || len(opt.Option) != 0 {
		t.Fatalf("unexpected spliced OPT: %+v", opt)
	}
	if len(unpacked.Answer) != 1 || unpacked.Answer[0].Header().Ttl != 45 {
		t.Fatalf("aged TTL = %v, want 45s", unpacked.Answer)
	}

	// 2. DO=1 must NOT take the wire fast path.
	doReq := new(dnsmessage.Msg)
	doReq.SetQuestion("edns-fast.example.com.", dnsmessage.TypeA)
	doReq.SetEdns0(1232, true)
	if canSpliceEDNS0Wire(doReq, wire, nil) {
		t.Fatal("DO=1 query must not enter plain EDNS0 wire splice fast path")
	}

	// 3. EDNS0 with ECS option must NOT take the wire fast path.
	ecsReq := new(dnsmessage.Msg)
	ecsReq.SetQuestion("edns-fast.example.com.", dnsmessage.TypeA)
	ecsReq.SetEdns0(1232, false)
	ecsReq.IsEdns0().Option = append(ecsReq.IsEdns0().Option, &dnsmessage.EDNS0_SUBNET{
		Code:          dnsmessage.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("1.2.3.0").To4(),
	})
	if canSpliceEDNS0Wire(ecsReq, wire, nil) {
		t.Fatal("ECS query must not enter plain EDNS0 wire splice fast path")
	}

	// 4. EDNS0 with Cookie option must NOT take the wire fast path.
	cookieReq := new(dnsmessage.Msg)
	cookieReq.SetQuestion("edns-fast.example.com.", dnsmessage.TypeA)
	cookieReq.SetEdns0(1232, false)
	cookieReq.IsEdns0().Option = append(cookieReq.IsEdns0().Option, &dnsmessage.EDNS0_COOKIE{
		Code:   dnsmessage.EDNS0COOKIE,
		Cookie: "0102030405060708",
	})
	if canSpliceEDNS0Wire(cookieReq, wire, nil) {
		t.Fatal("Cookie query must not enter plain EDNS0 wire splice fast path")
	}

	// 5. Response that would exceed client's declared UDP payload size (+11B OPT)
	// must fall back to Unpack/Pack + TC truncation.
	bigWire := make([]byte, 505)
	copy(bigWire, wire)
	smallUDPReq := new(dnsmessage.Msg)
	smallUDPReq.SetQuestion("edns-fast.example.com.", dnsmessage.TypeA)
	smallUDPReq.SetEdns0(512, false)
	if canSpliceEDNS0Wire(smallUDPReq, bigWire, nil) {
		t.Fatal("response exceeding UDP payload size with 11B OPT must fall back to truncation path")
	}

	// 6. Response with ARCOUNT != 0 must fall back to Unpack/Pack.
	nonZeroAR := append([]byte(nil), wire...)
	binary.BigEndian.PutUint16(nonZeroAR[10:12], 1)
	if canSpliceEDNS0Wire(plainReq, nonZeroAR, nil) {
		t.Fatal("response with non-zero ARCOUNT must not splice OPT blindly")
	}
}

func TestRefreshExistingDnsCacheTTLRestoresNonZeroDecreasingTTL(t *testing.T) {
	ctrl := newEnsureRealTestController(t, nil)
	qname := "renew-ttl.example.com."
	key := ctrl.cacheKey(qname, dnsmessage.TypeA)

	// Simulate an entry packed 35s ago with TTL=30s (so old packedResponse aged to 0).
	past := time.Now().Add(-35 * time.Second)
	rr := &dnsmessage.A{
		Hdr: dnsmessage.RR_Header{
			Name:   qname,
			Rrtype: dnsmessage.TypeA,
			Class:  dnsmessage.ClassINET,
			Ttl:    30,
		},
		A: net.ParseIP("198.51.100.25").To4(),
	}
	old := &DnsCache{
		Rcode:            dnsmessage.RcodeSuccess,
		Answer:           []dnsmessage.RR{rr},
		Deadline:         past.Add(30 * time.Second),
		OriginalDeadline: past.Add(30 * time.Second),
		ReceivedAt:       past,
	}
	if err := old.prepackResponseBeforeStore(qname, dnsmessage.TypeA, 30, past); err != nil {
		t.Fatal(err)
	}
	ctrl.storeDnsCache(key, old)

	// Refresh TTL to 60s without changing IP.
	ctrl.refreshExistingDnsCacheTTL(key, old, qname, dnsmessage.TypeA, 60)

	q := new(dnsmessage.Msg)
	q.SetQuestion(qname, dnsmessage.TypeA)
	respWire, _ := ctrl.LookupDnsRespCache_(q, key, false)
	if respWire == nil {
		t.Fatal("LookupDnsRespCache_ returned nil after refreshExistingDnsCacheTTL")
	}
	var got dnsmessage.Msg
	if err := got.Unpack(respWire); err != nil {
		t.Fatalf("unpack refreshed response: %v", err)
	}
	if len(got.Answer) != 1 || got.Answer[0].Header().Ttl < 55 {
		t.Fatalf("refreshed TTL = %v, want >= 55 (not 0)", got.Answer)
	}

	// Verify TTL decreases properly over time on the renewed packed snapshot.
	val, ok := ctrl.dnsCache.Load(key)
	if !ok {
		t.Fatal("refreshed cache missing")
	}
	renewed := val.(*DnsCache)
	laterWire := renewed.GetPackedResponseWithApproximateTTL(qname, dnsmessage.TypeA, renewed.ReceivedAt.Add(12*time.Second))
	var later dnsmessage.Msg
	if err := later.Unpack(laterWire); err != nil {
		t.Fatalf("unpack later response: %v", err)
	}
	if len(later.Answer) != 1 || later.Answer[0].Header().Ttl != 48 {
		t.Fatalf("aged renewed TTL = %v, want 48s", later.Answer)
	}
}

func TestDnsCacheSecondaryIndexSynchronizationAndRemoveFamily(t *testing.T) {
	ctrl := newEnsureRealTestController(t, nil)
	qname := "indexed.example.com."
	baseKey := ctrl.cacheKey(qname, dnsmessage.TypeA)
	scoped1 := baseKey + "|upstream@udp://1.1.1.1:53"
	scoped2 := baseKey + "|asis@8.8.8.8:53"
	routeOnly := dnsRouteOnlyPrefix + baseKey + "|upstream@udp://9.9.9.9:53"

	makeEntry := func(ip string, ro bool) *DnsCache {
		now := time.Now()
		c := &DnsCache{
			RouteOnly: ro,
			Answer: []dnsmessage.RR{&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: qname, Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip).To4(),
			}},
			Deadline:         now.Add(60 * time.Second),
			OriginalDeadline: now.Add(60 * time.Second),
		}
		c.deadlineNano.Store(c.Deadline.UnixNano())
		return c
	}

	ctrl.storeDnsCache(baseKey, makeEntry("198.51.100.1", false))
	ctrl.storeDnsCache(scoped1, makeEntry("198.51.100.2", false))
	ctrl.storeDnsCache(scoped2, makeEntry("198.51.100.3", false))
	ctrl.storeDnsCache(routeOnly, makeEntry("198.51.100.4", true))

	entries := ctrl.lookupDnsCacheEntries(qname, dnsmessage.TypeA)
	if len(entries) != 3 {
		t.Fatalf("lookupDnsCacheEntries len = %d, want 3 non-route-only entries", len(entries))
	}

	ctrl.RemoveDnsRespCacheFamily(baseKey)
	if got := ctrl.lookupDnsCacheEntries(qname, dnsmessage.TypeA); len(got) != 0 {
		t.Fatalf("after RemoveDnsRespCacheFamily len = %d, want 0", len(got))
	}
	// Route-only entry remains until evicted, then index bucket must disappear completely.
	if _, ok := ctrl.dnsCache.Load(routeOnly); !ok {
		t.Fatal("RemoveDnsRespCacheFamily unexpectedly deleted route-only entry")
	}
	ctrl.loadAndDeleteDnsCache(routeOnly)

	ctrl.dnsBaseIndexMu.RLock()
	_, deadBucket := ctrl.dnsBaseIndex[baseKey]
	ctrl.dnsBaseIndexMu.RUnlock()
	if deadBucket {
		t.Fatal("dnsBaseIndex retained empty/dead bucket after all keys were removed")
	}
}

func TestDnsBaseIndexCompactLifecycleAndPromotion(t *testing.T) {
	ctrl := newEnsureRealTestController(t, nil)
	k1 := "compact.example.com.1|upstream@a"
	k2 := "compact.example.com.1|upstream@b"
	k3 := dnsRouteOnlyPrefix + "compact.example.com.1|upstream@c"
	baseKey := dnsKnowledgeBaseKey(k1)

	ctrl.indexDnsCacheKey(k1)
	ctrl.indexDnsCacheKey(k1) // duplicate must be idempotent
	ctrl.indexDnsCacheKey(k2)
	ctrl.indexDnsCacheKey(k3)

	if got := ctrl.indexedDnsCacheKeys(baseKey, false); len(got) != 2 {
		t.Fatalf("indexedDnsCacheKeys(includeRouteOnly=false) = %v, want 2 keys", got)
	}
	if got := ctrl.indexedDnsCacheKeys(baseKey, true); len(got) != 3 {
		t.Fatalf("indexedDnsCacheKeys(includeRouteOnly=true) = %v, want 3 keys", got)
	}

	// Remove single key (k1) -> promotes from extra.
	ctrl.unindexDnsCacheKey(k1)
	if got := ctrl.indexedDnsCacheKeys(baseKey, true); len(got) != 2 {
		t.Fatalf("after removing single key = %v, want 2 keys", got)
	}
	// Remove extra key (k2) -> preserves remaining key (k3).
	ctrl.unindexDnsCacheKey(k2)
	if got := ctrl.indexedDnsCacheKeys(baseKey, true); len(got) != 1 || got[0] != k3 {
		t.Fatalf("after removing extra key = %v, want [%s]", got, k3)
	}
	// Remove last key (k3) -> deletes baseKey entry entirely.
	ctrl.unindexDnsCacheKey(k3)
	ctrl.dnsBaseIndexMu.RLock()
	_, stillPresent := ctrl.dnsBaseIndex[baseKey]
	ctrl.dnsBaseIndexMu.RUnlock()
	if stillPresent {
		t.Fatal("dnsBaseIndex retained empty entry after removing last key")
	}
}

func TestEnsureRealMissEvictsExpiredAndEnforcesCap(t *testing.T) {
	ctrl := newEnsureRealTestController(t, nil)
	sampleErr := errors.New("upstream timeout")

	// Expired entries are swept by evictExpiredEnsureRealMiss.
	ctrl.ensureRealMiss.Swap("expired.example.com.1", ensureRealMissEntry{
		until: time.Now().Add(-time.Second),
		err:   sampleErr,
	})
	ctrl.ensureRealMissSize.Add(1)
	ctrl.evictExpiredEnsureRealMiss(time.Now())
	if _, ok := ctrl.ensureRealMiss.Load("expired.example.com.1"); ok {
		t.Fatal("expired ensureRealMiss entry was not swept")
	}
	if got := ctrl.ensureRealMissSize.Load(); got != 0 {
		t.Fatalf("ensureRealMissSize after sweep = %d, want 0", got)
	}

	// Bursting past ensureRealMissMaxEntries must stay strictly bounded.
	for i := range ensureRealMissMaxEntries + 256 {
		ctrl.storeEnsureRealMiss(fmt.Sprintf("miss-%d.example.com.1", i), sampleErr)
	}
	if got := ctrl.ensureRealMissSize.Load(); got > ensureRealMissMaxEntries {
		t.Fatalf("ensureRealMissSize = %d, exceeds cap %d", got, ensureRealMissMaxEntries)
	}
}

func TestDnsRenewalUsesEffectiveMinTTLAndPreservesZeroTTL(t *testing.T) {
	// CNAME TTL=600 + A TTL=30 must compute effective TTL=30 (not Answer[0]=600).
	msg := &dnsmessage.Msg{
		MsgHdr:   dnsmessage.MsgHdr{Response: true, Rcode: dnsmessage.RcodeSuccess},
		Question: []dnsmessage.Question{{Name: "alias.example.com.", Qtype: dnsmessage.TypeA, Qclass: dnsmessage.ClassINET}},
		Answer: []dnsmessage.RR{
			&dnsmessage.CNAME{
				Hdr:    dnsmessage.RR_Header{Name: "alias.example.com.", Rrtype: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, Ttl: 600},
				Target: "target.example.com.",
			},
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: "target.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 30},
				A:   net.ParseIP("198.51.100.42").To4(),
			},
		},
	}
	if got := dnsResponseEffectiveTTL(msg); got != 30 {
		t.Fatalf("dnsResponseEffectiveTTL(CNAME 600 + A 30) = %d, want 30", got)
	}

	// Zero TTL on A record must return 0 (never inflated to minFirefoxCacheTtl).
	zeroMsg := &dnsmessage.Msg{
		MsgHdr:   dnsmessage.MsgHdr{Response: true, Rcode: dnsmessage.RcodeSuccess},
		Question: []dnsmessage.Question{{Name: "zero.example.com.", Qtype: dnsmessage.TypeA, Qclass: dnsmessage.ClassINET}},
		Answer: []dnsmessage.RR{
			&dnsmessage.CNAME{
				Hdr:    dnsmessage.RR_Header{Name: "zero.example.com.", Rrtype: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, Ttl: 300},
				Target: "zero-target.example.com.",
			},
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: "zero-target.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 0},
				A:   net.ParseIP("198.51.100.99").To4(),
			},
		},
	}
	if got := dnsResponseEffectiveTTL(zeroMsg); got != 0 {
		t.Fatalf("dnsResponseEffectiveTTL(CNAME 300 + A 0) = %d, want 0", got)
	}
	if got := dnsMessageAnswerTTL(zeroMsg); got != 0 {
		t.Fatalf("dnsMessageAnswerTTL(zero) = %d, want 0", got)
	}
}

func TestDnsRenewalPreservesAuthorityAndAdditionalTTLCaps(t *testing.T) {
	now := time.Now()
	qname := "extra-cap.example.com."
	entry := &DnsCache{
		Rcode: dnsmessage.RcodeSuccess,
		Answer: []dnsmessage.RR{
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: qname, Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 30},
				A:   net.ParseIP("198.51.100.77").To4(),
			},
		},
		NS: []dnsmessage.RR{
			&dnsmessage.NS{
				Hdr: dnsmessage.RR_Header{Name: "example.com.", Rrtype: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, Ttl: 10},
				Ns:  "ns1.example.com.",
			},
		},
		Extra: []dnsmessage.RR{
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: "ns1.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 10},
				A:   net.ParseIP("198.51.100.2").To4(),
			},
		},
		ReceivedAt:       now,
		Deadline:         now.Add(30 * time.Second),
		OriginalDeadline: now.Add(30 * time.Second),
	}
	if err := entry.PrepackResponse(qname, dnsmessage.TypeA); err != nil {
		t.Fatalf("PrepackResponse: %v", err)
	}

	renewAt := now.Add(2 * time.Second)
	renewed := entry.cloneWithRefreshedTTL(qname, dnsmessage.TypeA, renewAt.Add(600*time.Second), renewAt.Add(600*time.Second), renewAt)
	wire := renewed.GetPackedResponseWithApproximateTTL(qname, dnsmessage.TypeA, renewAt)
	if len(wire) == 0 {
		t.Fatal("expected non-empty packed response after renewal")
	}
	var msg dnsmessage.Msg
	if err := msg.Unpack(wire); err != nil {
		t.Fatalf("Unpack renewed wire: %v", err)
	}
	if len(msg.Answer) != 1 || msg.Answer[0].Header().Ttl < 590 {
		t.Fatalf("renewed Answer TTL = %v, want ~600", msg.Answer)
	}
	if len(msg.Ns) != 1 || msg.Ns[0].Header().Ttl > 10 {
		t.Fatalf("renewed NS TTL inflated: got %d, want <= 10", msg.Ns[0].Header().Ttl)
	}
	if len(msg.Extra) != 1 || msg.Extra[0].Header().Ttl > 10 {
		t.Fatalf("renewed Extra TTL inflated: got %d, want <= 10", msg.Extra[0].Header().Ttl)
	}
}

func TestDnsConsecutiveRenewalsNeverReviveExpiredAuxRecords(t *testing.T) {
	t0 := time.Now()
	qname := "multi-renew.example.com."
	entry := &DnsCache{
		Rcode: dnsmessage.RcodeSuccess,
		Answer: []dnsmessage.RR{
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: qname, Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 30},
				A:   net.ParseIP("198.51.100.88").To4(),
			},
		},
		NS: []dnsmessage.RR{
			&dnsmessage.NS{
				Hdr: dnsmessage.RR_Header{Name: "example.com.", Rrtype: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, Ttl: 10},
				Ns:  "ns1.example.com.",
			},
		},
		Extra: []dnsmessage.RR{
			&dnsmessage.A{
				Hdr: dnsmessage.RR_Header{Name: "ns1.example.com.", Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: 10},
				A:   net.ParseIP("198.51.100.3").To4(),
			},
		},
		ReceivedAt:       t0,
		Deadline:         t0.Add(30 * time.Second),
		OriginalDeadline: t0.Add(30 * time.Second),
	}
	if err := entry.PrepackResponse(qname, dnsmessage.TypeA); err != nil {
		t.Fatalf("PrepackResponse: %v", err)
	}

	assertAuxTTL := func(label string, cache *DnsCache, at time.Time, maxAuxTTL uint32) {
		t.Helper()
		// Check packed fast path.
		wire := cache.GetPackedResponseWithApproximateTTL(qname, dnsmessage.TypeA, at)
		if len(wire) == 0 {
			t.Fatalf("%s: empty packed response", label)
		}
		var packedMsg dnsmessage.Msg
		if err := packedMsg.Unpack(wire); err != nil {
			t.Fatalf("%s: Unpack packed: %v", label, err)
		}
		if len(packedMsg.Ns) != 1 || packedMsg.Ns[0].Header().Ttl > maxAuxTTL {
			t.Fatalf("%s (packed): NS TTL = %d, want <= %d", label, packedMsg.Ns[0].Header().Ttl, maxAuxTTL)
		}
		if len(packedMsg.Extra) != 1 || packedMsg.Extra[0].Header().Ttl > maxAuxTTL {
			t.Fatalf("%s (packed): Extra TTL = %d, want <= %d", label, packedMsg.Extra[0].Header().Ttl, maxAuxTTL)
		}

		// Check non-packed FillIntoWithTTL path.
		req := new(dnsmessage.Msg)
		req.SetQuestion(qname, dnsmessage.TypeA)
		slowWire := cache.FillIntoWithTTL(req, at)
		var slowMsg dnsmessage.Msg
		if err := slowMsg.Unpack(slowWire); err != nil {
			t.Fatalf("%s: Unpack slow: %v", label, err)
		}
		if len(slowMsg.Ns) != 1 || slowMsg.Ns[0].Header().Ttl > maxAuxTTL {
			t.Fatalf("%s (slow): NS TTL = %d, want <= %d", label, slowMsg.Ns[0].Header().Ttl, maxAuxTTL)
		}
		if len(slowMsg.Extra) != 1 || slowMsg.Extra[0].Header().Ttl > maxAuxTTL {
			t.Fatalf("%s (slow): Extra TTL = %d, want <= %d", label, slowMsg.Extra[0].Header().Ttl, maxAuxTTL)
		}
	}

	// Renewal 1 at t0+12s: 10s NS/Extra are already expired -> must be 0.
	t1 := t0.Add(12 * time.Second)
	renew1 := entry.cloneWithRefreshedTTL(qname, dnsmessage.TypeA, t1.Add(600*time.Second), t1.Add(600*time.Second), t1)
	assertAuxTTL("renewal1@t+12s", renew1, t1, 0)

	// Renewal 2 at t0+14s: consecutive renewal must NOT revive NS/Extra from 0 to 8s.
	t2 := t0.Add(14 * time.Second)
	renew2 := renew1.cloneWithRefreshedTTL(qname, dnsmessage.TypeA, t2.Add(600*time.Second), t2.Add(600*time.Second), t2)
	assertAuxTTL("renewal2@t+14s", renew2, t2, 0)

	// Pre-expiry consecutive renewals must keep aging monotonically from t0.
	tMid1 := t0.Add(3 * time.Second)
	mid1 := entry.cloneWithRefreshedTTL(qname, dnsmessage.TypeA, tMid1.Add(600*time.Second), tMid1.Add(600*time.Second), tMid1)
	assertAuxTTL("mid1@t+3s", mid1, tMid1, 7)

	tMid2 := t0.Add(7 * time.Second)
	mid2 := mid1.cloneWithRefreshedTTL(qname, dnsmessage.TypeA, tMid2.Add(600*time.Second), tMid2.Add(600*time.Second), tMid2)
	assertAuxTTL("mid2@t+7s", mid2, tMid2, 3)
}
