/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/outbound/quality"
)

func TestStickyRecoverySingleTrialAndCommit(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Now()
	g.nowFn = func() time.Time { return now }
	g.PinSite("api.cursor.sh", ds[1], false)
	e := g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "cursor.sh"}]
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	// Regular successful traffic must not push the recovery deadline forward
	// or clobber an in-flight trial.
	g.PinSite("api.cursor.sh", ds[1], false)

	var trials atomic.Int32
	var token SelectPath
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, _, _, p, err := g.SelectWithPath(TestNetworkType, true, nil, "api.cursor.sh")
			if err != nil {
				t.Error(err)
				return
			}
			if d == ds[0] {
				trials.Add(1)
				mu.Lock()
				token = p
				mu.Unlock()
			} else if d != ds[1] {
				t.Error("unexpected stable leaf")
			}
		}()
	}
	wg.Wait()
	if trials.Load() != 1 || token.trial == nil {
		t.Fatalf("trials=%d", trials.Load())
	}
	// Concurrent normal pin on the stable leaf must NOT clobber the in-flight trial.
	g.PinSite("api.cursor.sh", ds[1], false)
	if e.trial != token.trial {
		t.Fatal("concurrent pin on stable leaf clobbered in-flight trial")
	}
	if e.leaf != ds[1] {
		t.Fatal("selection prematurely changed stable pin")
	}
	if token.WithoutRecovery().trial != nil {
		t.Fatal("trial leaked into snapshot key")
	}
	if token.WithoutRecovery().network != stickyNetTCP4 {
		t.Fatal("WithoutRecovery dropped sticky network tag")
	}
	// First byte commits even if marked slow (origin TTFB must never reject recovery).
	if !token.RecoveryFirstByte(true) {
		t.Fatal("RecoveryFirstByte did not handle active trial")
	}
	if e.leaf != ds[0] || e.trialFailures != 0 {
		t.Fatalf("verified recovery did not commit/reset: leaf=%p failures=%d", e.leaf, e.trialFailures)
	}
	// Late fail callback must not revert a committed recovery.
	token.RecoveryFail("late_error")
	if e.leaf != ds[0] {
		t.Fatal("late close reverted successful recovery")
	}
}

func TestStickyRecoveryBackoffExpiryAndStaleCallbacks(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Now()
	g.nowFn = func() time.Time { return now }
	g.PinSite("chatgpt.com", ds[1], false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	table := g.siteSticky
	e := table.entries[stickyKey{net: stickyNetTCP4, site: "chatgpt.com"}]
	r := table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType)
	if r == nil {
		t.Fatal("no first trial")
	}
	r.fail(now, "dial_failed")
	if e.leaf != ds[1] || e.nextTrialAt != now.Add(time.Minute) {
		t.Fatalf("first failure backoff = %v, want %v", e.nextTrialAt, now.Add(time.Minute))
	}
	if table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now.Add(30*time.Second), TestNetworkType) != nil {
		t.Fatal("premature retry")
	}
	now = e.nextTrialAt
	newer := table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType)
	if newer == nil {
		t.Fatal("no retry")
	}
	// Stale token must not commit over newer trial.
	r.commit(now)
	if e.leaf != ds[1] || e.trial != newer {
		t.Fatal("stale success committed")
	}
	now = newer.deadline.Add(time.Second)
	newer.commit(now)
	if e.leaf != ds[1] || e.nextTrialAt != now.Add(2*time.Minute) {
		t.Fatalf("expired success backoff = %v, want %v", e.nextTrialAt, now.Add(2*time.Minute))
	}
	now = e.nextTrialAt
	r = table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType)
	r.fail(now, "dial_failed")
	if e.nextTrialAt != now.Add(5*time.Minute) {
		t.Fatalf("3rd failure backoff must cap at 5m, got %v", e.nextTrialAt.Sub(now))
	}
	now = e.nextTrialAt
	r = table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType)
	r.fail(now, "dial_failed")
	if e.nextTrialAt != now.Add(5*time.Minute) {
		t.Fatalf("4th failure backoff must stay capped at 5m, got %v", e.nextTrialAt.Sub(now))
	}
	now = e.nextTrialAt
	r = table.startTrial(stickyNetTCP4, "chatgpt.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType)
	table.detach()
	r.commit(now)
	if len(table.entries) != 0 {
		t.Fatal("retired table resurrected")
	}
}

func TestStickyRecoveryTargetChangeResetsBackoff(t *testing.T) {
	option := &dialer.GlobalOption{
		Log:               log,
		TcpCheckOptionRaw: dialer.TcpCheckOptionRaw{Raw: []string{testTcpCheckUrl}},
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{testUdpCheckDns}},
		CheckInterval:     15 * time.Second,
	}
	p0 := namedNoopDialer(option, "p0")
	p1 := namedNoopDialer(option, "p1")
	p2 := namedNoopDialer(option, "p2")
	defer p0.Close()
	defer p1.Close()
	defer p2.Close()

	g := NewDialerGroup(option, "fb", []*dialer.Dialer{p0, p1, p2}, newEmptyAnnotations(3), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, func(bool, *dialer.NetworkType, bool) {})
	defer g.Close()
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.PinSite("example.com", p2, false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	// p1 fails and backs off 1m.
	r1 := g.siteSticky.startTrial(stickyNetTCP4, "example.com", p2, p1, trialKindFallbackRecovery, now, TestNetworkType)
	if r1 == nil {
		t.Fatal("expected trial to p1")
	}
	r1.fail(now, "dial_failed")
	// Immediately afterward, higher-priority p0 is eligible without waiting for p1's backoff.
	eligible, backedOff := g.siteSticky.trialEligible(stickyNetTCP4, "example.com", p2, now.Add(siteStickyTrialMinInterval), siteStickyFallbackRecoverAfter)
	if !eligible || backedOff != p1 {
		t.Fatalf("trialEligible = (%v, %p), want (true, p1=%p)", eligible, backedOff, p1)
	}
	r0 := g.siteSticky.startTrial(stickyNetTCP4, "example.com", p2, p0, trialKindFallbackRecovery, now.Add(siteStickyTrialMinInterval), TestNetworkType)
	if r0 == nil {
		t.Fatal("target change to p0 should reset backoff and start immediately")
	}
	r0.commit(now.Add(time.Second))
	e := g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "example.com"}]
	if e.leaf != p0 || e.trialFailures != 0 {
		t.Fatalf("expected p0 committed with zero failures, got leaf=%p failures=%d", e.leaf, e.trialFailures)
	}
}

func TestStickyRecoveryAbandonFlowHasNoBackoffOrHoldDown(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Now()
	g.nowFn = func() time.Time { return now }
	g.PinSite("nvidia.com", ds[1], false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)

	d, _, _, path, err := g.SelectWithPath(TestNetworkType, true, nil, "nvidia.com")
	if err != nil || d != ds[0] || path.trial == nil {
		t.Fatalf("expected trial to ds[0], got d=%p trial=%v err=%v", d, path.trial, err)
	}
	path.RecoveryAbandonFlow()
	e := g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "nvidia.com"}]
	if e.trial != nil || e.trialFailures != 0 || len(e.holdDownUntil) != 0 {
		t.Fatalf("clean close penalized candidate: trial=%v failures=%d holdDown=%v", e.trial, e.trialFailures, e.holdDownUntil)
	}
	if got := e.nextTrialAt.Sub(now); got != siteStickyAbandonFlowCooldown {
		t.Fatalf("abandonFlow cooldown = %v, want %v", got, siteStickyAbandonFlowCooldown)
	}
}

func TestStickyRecoveryMassSitesNoGroupStarvation(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	const siteCount = 50
	for i := 0; i < siteCount; i++ {
		g.PinSite(fmt.Sprintf("site-%d.example", i), ds[1], false)
	}
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)

	// First wave respects concurrency limit of 4 in-flight trials.
	var inflight []SelectPath
	for i := 0; i < siteCount; i++ {
		site := fmt.Sprintf("site-%d.example", i)
		d, _, _, p, err := g.SelectWithPath(TestNetworkType, true, nil, site)
		if err != nil {
			t.Fatal(err)
		}
		if d == ds[0] {
			inflight = append(inflight, p)
		}
		now = now.Add(siteStickyTrialMinInterval)
	}
	if len(inflight) != siteStickyMaxConcurrentTrials {
		t.Fatalf("concurrent in-flight trials = %d, want %d", len(inflight), siteStickyMaxConcurrentTrials)
	}
	for _, p := range inflight {
		p.RecoveryFirstByte(false)
	}

	// All remaining 46 sites must recover cleanly without hitting the old 10/30m cap.
	recovered := len(inflight)
	for round := 0; round < siteCount && recovered < siteCount; round++ {
		var batch []SelectPath
		for i := 0; i < siteCount; i++ {
			site := fmt.Sprintf("site-%d.example", i)
			key := stickyKey{net: stickyNetTCP4, site: SiteKey(site)}
			if g.siteSticky.entries[key].leaf == ds[0] {
				continue
			}
			d, _, _, p, err := g.SelectWithPath(TestNetworkType, true, nil, site)
			if err != nil {
				t.Fatal(err)
			}
			if d == ds[0] {
				batch = append(batch, p)
			}
			now = now.Add(siteStickyTrialMinInterval)
		}
		if len(batch) == 0 {
			break
		}
		for _, p := range batch {
			if p.RecoveryFirstByte(false) {
				recovered++
			}
		}
	}
	if recovered != siteCount {
		t.Fatalf("recovered %d/%d sites; mass recovery starved", recovered, siteCount)
	}
}

func TestStickyRecoveryFallbackReclaimsDegradedPrimary(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	// RTT-only slowdown puts primary in AdmissionDegraded while FallbackAdmission stays Alive.
	for range 4 {
		ds[0].ObserveHandshake(TestNetworkType, 20*time.Millisecond)
	}
	ds[0].ObserveHandshake(TestNetworkType, 200*time.Millisecond)
	if ds[0].FallbackAdmission(TestNetworkType) != dialer.AdmissionAlive {
		t.Fatalf("fixture FallbackAdmission = %v, want Alive", ds[0].FallbackAdmission(TestNetworkType))
	}

	g.PinSite("microsoft.com", ds[1], false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	d, _, _, path, err := g.SelectWithPath(TestNetworkType, true, nil, "microsoft.com")
	if err != nil || d != ds[0] || path.trial == nil {
		t.Fatalf("expected fallback recovery trial to RTT-degraded primary, got d=%p trial=%v err=%v", d, path.trial, err)
	}
	if !path.RecoveryFirstByte(true) {
		t.Fatal("RecoveryFirstByte did not commit")
	}
	e := g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "microsoft.com"}]
	if e.leaf != ds[0] {
		t.Fatal("RTT-only degraded primary was not reclaimed")
	}
}

func TestStickyFailoverDoesNotConsumeRecoveryBudget(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Now()
	g.nowFn = func() time.Time { return now }
	table := g.siteSticky
	for i, site := range []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example", "i.example", "j.example", "k.example"} {
		g.PinSite(site, ds[0], false)
		now = now.Add(time.Second)
		g.FailSite(site, ds[0])
		g.PinSite(site, ds[1], false)
		e := table.entries[stickyKey{net: stickyNetTCP4, site: SiteKey(site)}]
		if e == nil || e.leaf != ds[1] {
			t.Fatalf("site %d: failover pin missing", i)
		}
		if len(e.switchTimes) != 0 {
			t.Fatalf("site %d: failover counted as a recovery switch", i)
		}
	}
	if len(table.l4Stats[0].switches) != 0 || !table.l4Stats[0].lastRecoveryAt.IsZero() {
		t.Fatalf("stats polluted by failover: %d", len(table.l4Stats[0].switches))
	}
}

func TestStickyRecoveryAbandonedWhenParentDoesNotAdoptChild(t *testing.T) {
	childA, dsA := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	childB, dsB := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	childA.Name, childB.Name = "child-a", "child-b"
	defer childA.Close()
	defer childB.Close()
	for _, d := range append(append([]*dialer.Dialer(nil), dsA...), dsB...) {
		defer d.Close()
	}
	parent, err := NewNestedDialerGroup(dsA[0].GlobalOption, "parent", []NestedDialerGroupMember{{Group: childA}, {Group: childB}}, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	now := time.Now()
	clock := func() time.Time { return now }
	parent.nowFn, childA.nowFn, childB.nowFn = clock, clock, clock
	const site = "cdn.example.com"
	childA.PinSite(site, dsA[1], false)
	childB.PinSite(site, dsB[1], false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)

	d, _, _, path, err := parent.SelectWithPath(TestNetworkType, true, nil, site)
	if err != nil {
		t.Fatal(err)
	}
	eA := childA.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: SiteKey(site)}]
	eB := childB.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: SiteKey(site)}]
	if d != dsA[0] || path.trial == nil || eA.trial != path.trial {
		t.Fatalf("adopted child A trial missing: d=%p trial=%v", d, path.trial)
	}
	if eB.trial != nil {
		t.Fatal("non-adopted child B kept a trial slot it can never resolve")
	}
	if eB.trialFailures != 0 || eB.leaf != dsB[1] {
		t.Fatalf("abandoned trial recorded as failure: failures=%d", eB.trialFailures)
	}
	if childB.siteSticky.startTrial(stickyNetTCP4, site, dsB[1], dsB[0], trialKindFallbackRecovery, now, TestNetworkType) == nil {
		t.Fatal("abandoned trial left child B in backoff")
	}
	if !path.RecoveryFirstByte(false) || eA.leaf != dsA[0] {
		t.Fatal("adopted trial did not commit")
	}
}

func TestStickyRecoveryReleasedWhenLaterMemberErrors(t *testing.T) {
	childA, dsA := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	childA.Name = "child-a"
	defer childA.Close()
	for _, d := range dsA {
		defer d.Close()
	}
	broken := newDirectDialer(dsA[0].GlobalOption, false)
	defer broken.Close()
	childB, err := NewNestedDialerGroup(dsA[0].GlobalOption, "child-b", []NestedDialerGroupMember{{Dialer: broken}}, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer childB.Close()
	childB.SetSelectionPolicy(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed, FixedIndex: 7})
	parent, err := NewNestedDialerGroup(dsA[0].GlobalOption, "parent", []NestedDialerGroupMember{{Group: childA}, {Group: childB}}, DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_MinLastLatency}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	now := time.Now()
	clock := func() time.Time { return now }
	parent.nowFn, childA.nowFn = clock, clock
	const site = "assets.example.com"
	childA.PinSite(site, dsA[1], false)
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	_, _, _, path, err := parent.SelectWithPath(TestNetworkType, true, nil, site)
	if err == nil || errors.Is(err, ErrNoAliveDialer) {
		t.Fatalf("expected hard error, got %v", err)
	}
	eA := childA.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: SiteKey(site)}]
	if path.trial != nil || eA.trial != nil || eA.trialFailures != 0 {
		t.Fatalf("trial leaked past aborted selection: %+v", eA.trial)
	}
	if childA.siteSticky.startTrial(stickyNetTCP4, site, dsA[1], dsA[0], trialKindFallbackRecovery, now, TestNetworkType) == nil {
		t.Fatal("released trial left backoff behind")
	}
}

func TestStickyRecoverySiteAntiFlapBudget(t *testing.T) {
	table := newSiteStickyTable()
	now := time.Now()
	e := &siteStickyEntry{switchTimes: []time.Time{now.Add(-12 * time.Minute), now.Add(-6 * time.Minute), now.Add(-2 * time.Minute)}}
	if table.siteAntiFlapOKLocked(e, now) {
		t.Fatal("site anti-flap cap ignored")
	}
	if !table.siteAntiFlapOKLocked(e, now.Add(4*time.Minute)) {
		t.Fatal("site anti-flap budget never replenished")
	}
}

func TestStickyRecoveryIPv4IPv6Isolation(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	// ds[0] supports only IPv4; ds[1] supports IPv6.
	tcp4 := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	tcp6 := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6}
	ds[0].ReportUnavailableForced(tcp6, errors.New("ipv6 unavailable"))
	ds[1].MarkAliveForReloadFallback(tcp6)
	g.MustGetAliveDialerSet(tcp6).NotifyLatencyChange(ds[0], false)
	g.MustGetAliveDialerSet(tcp6).NotifyLatencyChange(ds[1], true)

	g.PinSiteForNetwork(tcp4, "dual.example", ds[0])
	// A TCP6 dial must NOT evict the TCP4 pin or put ds[0] into TCP4 hold-down.
	d6, _, _, _, err := g.SelectWithPath(tcp6, true, nil, "dual.example")
	if err != nil || d6 != ds[1] {
		t.Fatalf("tcp6 select = (%p, %v), want ds[1]=%p", d6, err, ds[1])
	}
	d4, _, _, _, err := g.SelectWithPath(tcp4, true, nil, "dual.example")
	if err != nil || d4 != ds[0] {
		t.Fatalf("tcp4 pin evicted by tcp6 dial: got (%p, %v), want ds[0]=%p", d4, err, ds[0])
	}
	if g.siteSticky.holdDownActive(stickyNetTCP4, "dual.example", ds[0], now) {
		t.Fatal("tcp6 dial put healthy tcp4 leaf into hold-down")
	}
}

func TestUDPReclaimUsesCanaryAndLeavesTCPRecoveryIntact(t *testing.T) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	now := time.Now()
	g.nowFn = func() time.Time { return now }
	g.PinSite("example.com", ds[1], false)
	udp := *TestNetworkType
	udp.L4Proto = consts.L4ProtoStr_UDP
	g.PinSiteForNetwork(&udp, "example.com", ds[1])
	now = now.Add(siteStickyFallbackRecoverAfter + time.Second)
	tcp := g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "example.com"}]
	r := g.siteSticky.startTrial(stickyNetTCP4, "example.com", ds[1], ds[0], trialKindFallbackRecovery, now, TestNetworkType, g.nowFn)
	if r == nil {
		t.Fatal("TCP trial missing")
	}
	now = now.Add(siteStickyTrialMinInterval)
	d, _, _, path, err := g.SelectWithPath(&udp, true, nil, "example.com")
	if err != nil || d != ds[0] || path.trial == nil {
		t.Fatalf("UDP canary recovery missing: d=%p trial=%v err=%v", d, path.trial, err)
	}
	// Stable UDP pin must remain ds[1] until first UDP reply commits.
	udpEntry := g.siteSticky.entries[stickyKey{net: stickyNetUDP4, site: "example.com"}]
	if udpEntry.leaf != ds[1] {
		t.Fatal("UDP recovery switched blindly before first reply")
	}
	if !path.RecoveryFirstByte(false) || udpEntry.leaf != ds[0] {
		t.Fatal("UDP first reply did not commit recovery")
	}
	if tcp.leaf != ds[1] || tcp.trial != r || tcp.trialFailures != 0 {
		t.Fatal("UDP changed TCP recovery")
	}
	r.commit(now.Add(time.Second))
	if tcp.leaf != ds[0] {
		t.Fatal("TCP recovery was invalidated")
	}
}

func TestStickyUrlTestRefreshesWithoutPermanentLockIn(t *testing.T) {
	option := &dialer.GlobalOption{
		Log:               log,
		TcpCheckOptionRaw: dialer.TcpCheckOptionRaw{Raw: []string{testTcpCheckUrl}},
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{testUdpCheckDns}},
		CheckInterval:     15 * time.Second,
		CheckTolerance:    30 * time.Millisecond,
	}
	pSlow := namedNoopDialer(option, "slow")
	pFast := namedNoopDialer(option, "fast")
	defer pSlow.Close()
	defer pFast.Close()

	g := NewDialerGroup(option, "ut", []*dialer.Dialer{pSlow, pFast}, newEmptyAnnotations(2), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_UrlTest}, func(bool, *dialer.NetworkType, bool) {})
	defer g.Close()
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	pSlow.MustGetLatencies10(TestNetworkType).AppendLatency(200 * time.Millisecond)
	pFast.MustGetLatencies10(TestNetworkType).AppendLatency(40 * time.Millisecond)
	g.MustGetAliveDialerSet(TestNetworkType).NotifyLatencyChange(pSlow, true)
	g.MustGetAliveDialerSet(TestNetworkType).NotifyLatencyChange(pFast, true)

	g.PinSite("video.example", pSlow, false)
	// Before dwell expires, stay pinned to avoid flapping.
	d, _, _, _, err := g.SelectWithPath(TestNetworkType, true, nil, "video.example")
	if err != nil || d != pSlow {
		t.Fatalf("before dwell: got (%p, %v), want pSlow=%p", d, err, pSlow)
	}

	// After dwell expires, a >max(tolerance,50ms) faster healthy node gets a canary trial.
	now = now.Add(siteStickyUrlTestRefreshAfter + time.Second)
	d, _, _, path, err := g.SelectWithPath(TestNetworkType, true, nil, "video.example")
	if err != nil || d != pFast || path.trial == nil || path.trial.kind != trialKindUrlTestRefresh {
		t.Fatalf("expected url_test_refresh trial to pFast, got d=%p trial=%v err=%v", d, path.trial, err)
	}
	if !path.RecoveryFirstByte(false) {
		t.Fatal("url_test_refresh did not commit")
	}
	if g.siteSticky.entries[stickyKey{net: stickyNetTCP4, site: "video.example"}].leaf != pFast {
		t.Fatal("url_test did not migrate to faster node")
	}
}

func TestStickyQualityEnforceSharesUnifiedTable(t *testing.T) {
	option := &dialer.GlobalOption{
		Log:               log,
		TcpCheckOptionRaw: dialer.TcpCheckOptionRaw{Raw: []string{testTcpCheckUrl}},
		CheckDnsOptionRaw: dialer.CheckDnsOptionRaw{Raw: []string{testUdpCheckDns}},
		CheckInterval:     15 * time.Second,
	}
	p1 := namedNoopDialer(option, "p1")
	p2 := namedNoopDialer(option, "p2")
	defer p1.Close()
	defer p2.Close()

	g := NewDialerGroupWithRuntimeOptions(option, "qe", []*dialer.Dialer{p1, p2}, newEmptyAnnotations(2), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, func(bool, *dialer.NetworkType, bool) {}, DialerGroupRuntimeOptions{
		Quality: QualityOptions{Mode: "enforce", Policy: quality.DefaultPolicy()},
	})
	defer g.Close()

	d, _, _, path, qf, err := g.SelectWithSkipQuality(TestNetworkType, true, nil, nil, "api.example.com")
	if err != nil || d != p1 || qf == nil || !qf.ControlsPin() {
		t.Fatalf("SelectWithSkipQuality = (%p, qf=%v, err=%v)", d, qf, err)
	}
	// Unified table must expose enforce-mode pins.
	entries, total := g.SnapshotSiteSticky("tcp4", "api.example.com", 10)
	if total != 1 || len(entries) != 1 || entries[0].Site != "api.example.com" || entries[0].Leaf != "p1" {
		t.Fatalf("SnapshotSiteSticky missing enforce pin: total=%d entries=%+v", total, entries)
	}
	// FailSitePath must clear both table and quality runtime pin.
	g.FailSitePath("api.example.com", p1, path)
	if got := g.StickyCount(); got != 0 {
		t.Fatalf("StickyCount after FailSitePath = %d, want 0", got)
	}
	// Re-select pins p2; ClearSiteSticky must remove both table and qualityRuntime state.
	d2, _, _, _, qf2, err := g.SelectWithSkipQuality(TestNetworkType, true, nil, nil, "api.example.com")
	if err != nil || d2 != p2 || qf2 == nil {
		t.Fatalf("re-select = (%p, err=%v), want p2=%p", d2, err, p2)
	}
	if cleared := g.ClearSiteSticky("api.example.com", "tcp4"); cleared != 1 {
		t.Fatalf("ClearSiteSticky = %d, want 1", cleared)
	}
	if g.StickyCount() != 0 {
		t.Fatal("StickyCount non-zero after clear")
	}
	qf2.FirstByte(false)
	if len(g.QualityStatus("api.example.com", 10)) != 0 {
		t.Fatal("stale quality flow survived ClearSiteSticky")
	}
}

func BenchmarkDialerGroupSelectStickyHit(b *testing.B) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	g.PinSite("bench.example.com", ds[0], false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, _, err := g.SelectWithPath(TestNetworkType, true, nil, "bench.example.com"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDialerGroupSelectWithSkipQualityOff(b *testing.B) {
	g, ds := newTestGroupForSelection(DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback})
	defer g.Close()
	for _, d := range ds {
		defer d.Close()
	}
	g.PinSite("bench.example.com", ds[0], false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, _, _, err := g.SelectWithSkipQuality(TestNetworkType, true, nil, nil, "bench.example.com"); err != nil {
			b.Fatal(err)
		}
	}
}
