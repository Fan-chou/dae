/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"time"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/sirupsen/logrus"
)

type trialKind uint8

const (
	trialKindFallbackRecovery trialKind = iota + 1
	trialKindUrlTestRefresh
)

func (k trialKind) String() string {
	switch k {
	case trialKindUrlTestRefresh:
		return "url_test_refresh"
	default:
		return "fallback_recovery"
	}
}

// A stickyTrial token belongs to one selection, never to an interned path or
// a cached established-flow snapshot. Late callbacks cannot commit a newer
// trial.
type stickyTrial struct {
	table      *siteStickyTable
	key        stickyKey
	entry      *siteStickyEntry
	kind       trialKind
	stable     *dialer.Dialer
	candidate  *dialer.Dialer
	network    dialer.NetworkType
	startedAt  time.Time
	deadline   time.Time
	nowFn      func() time.Time
	load       dialer.LoadContext
	suppressed int
}

func (r *stickyTrial) now() time.Time {
	if r != nil && r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// WithoutRecovery strips the per-selection trial token while preserving the
// sticky network tag so snapshot caches remain comparable and network-accurate.
func (p SelectPath) WithoutRecovery() SelectPath {
	p.trial = nil
	return p
}

// RecoveryFirstByte consumes a canary trial's first-byte (TCP) or first-reply
// (UDP) callback. The slow argument is intentionally ignored: origin TTFB must
// never reject a healthy proxy node that delivered application data.
func (p SelectPath) RecoveryFirstByte(_ bool) bool {
	if p.trial == nil {
		return false
	}
	p.trial.commit(p.trial.now())
	return true
}

// RecoveryFail records a real transport failure (dial error, early reset, or
// hard UDP error) on a canary trial. It places the candidate into hold-down
// and applies a mild capped backoff (1m → 2m → 5m).
func (p SelectPath) RecoveryFail(reason string) {
	if p.trial == nil {
		return
	}
	if reason == "" {
		reason = "transport_failed"
	}
	p.trial.fail(p.trial.now(), reason)
}

// RecoveryFinish is retained for callers that do not distinguish transport
// errors from clean closes. Prefer RecoveryFail or RecoveryAbandonFlow.
func (p SelectPath) RecoveryFinish() {
	p.RecoveryFail("closed_or_failed")
}

// RecoveryAbandon releases a trial whose connection never ran (nested parent
// non-adoption, later member error, adopt failure, or local cancel). It
// records no failure, no hold-down, and no retry delay.
func (p SelectPath) RecoveryAbandon() {
	if p.trial != nil {
		p.trial.abandonSelection()
	}
}

// RecoveryAbandonFlow releases a trial whose connection closed cleanly before
// receiving a first byte without a transport error (e.g. browser preconnect
// cancel or idle UDP close). It records no failure and no hold-down, only a
// short cooldown to avoid spinning on speculative cancels.
func (p SelectPath) RecoveryAbandonFlow() {
	if p.trial != nil {
		p.trial.abandonFlow(p.trial.now())
	}
}

// abandonRecovery releases a trial started while evaluating a candidate path
// that this selection did not adopt. Nested parents evaluate several children
// and keep one; the rest must not age into "expired" failures.
func (p *selectPathBuilder) abandonRecovery() {
	if p != nil && p.trial != nil {
		p.trial.abandonSelection()
		p.trial = nil
	}
}

func pruneSwitchTimes(v []time.Time, now time.Time, window time.Duration) []time.Time {
	kept := v[:0]
	for _, at := range v {
		if now.Sub(at) < window {
			kept = append(kept, at)
		}
	}
	return kept
}

func trialBackoffDuration(failures int) time.Duration {
	switch {
	case failures <= 1:
		return time.Minute
	case failures == 2:
		return 2 * time.Minute
	default:
		return 5 * time.Minute
	}
}

func (t *siteStickyTable) siteAntiFlapOKLocked(e *siteStickyEntry, now time.Time) bool {
	e.switchTimes = pruneSwitchTimes(e.switchTimes, now, siteStickySiteSwitchWindow)
	if len(e.switchTimes) >= siteStickySiteSwitchCap {
		return false
	}
	if len(e.switchTimes) > 0 && now.Before(e.switchTimes[len(e.switchTimes)-1].Add(siteStickyMinDwell)) {
		return false
	}
	return true
}

func (t *siteStickyTable) recordTrialEventLocked(net stickyNetwork, reason string, key stickyKey, r *stickyTrial, next time.Time) {
	stats := &t.l4Stats[l4StatsIndex(net)]
	stats.diagnosticReasons = countRecoveryReason(stats.diagnosticReasons, reason)
	if t.recoveryLog == nil || r == nil {
		return
	}
	now := time.Now()
	if now.Sub(t.recoveryLogAt) >= time.Minute {
		t.recoveryLogAt = now
		t.recoveryLogCount = 0
	}
	if reason != "recovered" && t.recoveryLogCount >= 20 {
		t.recoveryLogSuppressed++
		return
	}
	t.recoveryLogCount++
	cp := *r
	if r.candidate != nil {
		cp.load = r.candidate.LoadContext(now)
	}
	cp.suppressed = t.recoveryLogSuppressed
	t.recoveryLogSuppressed = 0
	t.recoveryLog(reason, key, &cp, next)
}

func (t *siteStickyTable) failTrialLocked(e *siteStickyEntry, r *stickyTrial, now time.Time, reason string) {
	if e.trialTarget != r.candidate {
		e.trialFailures = 0
		e.trialTarget = r.candidate
	}
	e.trialFailures++
	delay := trialBackoffDuration(e.trialFailures)
	e.nextTrialAt = now.Add(delay)
	e.holdDown(r.candidate, now)
	t.clearTrialLocked(e)
	t.recordTrialEventLocked(r.key.net, reason, r.key, r, e.nextTrialAt)
}

func (t *siteStickyTable) trialEligible(net stickyNetwork, site string, stable *dialer.Dialer, now time.Time, initialDwell time.Duration) (eligible bool, backedOffTarget *dialer.Dialer) {
	if t == nil {
		return false, nil
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return false, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return false, nil
	}
	e := t.lookupLocked(key, now)
	if e == nil || e.leaf != stable {
		return false, nil
	}
	if e.trial != nil {
		return false, nil
	}
	if !t.siteAntiFlapOKLocked(e, now) {
		return false, nil
	}
	if t.activeTrials >= siteStickyMaxConcurrentTrials {
		t.l4Stats[l4StatsIndex(net)].diagnosticReasons = countRecoveryReason(t.l4Stats[l4StatsIndex(net)].diagnosticReasons, "concurrency_deferred")
		return false, nil
	}
	if !t.lastTrialStart.IsZero() && now.Sub(t.lastTrialStart) < siteStickyTrialMinInterval {
		t.l4Stats[l4StatsIndex(net)].diagnosticReasons = countRecoveryReason(t.l4Stats[l4StatsIndex(net)].diagnosticReasons, "pacing_deferred")
		return false, nil
	}
	dwellAt := e.pinnedAt.Add(initialDwell)
	if now.Before(dwellAt) {
		return false, nil
	}
	if !e.nextTrialAt.IsZero() && now.Before(e.nextTrialAt) {
		// If a previous trial target is backing off, allow probing a different
		// higher-priority target (e.g. primary recovered while secondary failed).
		if e.trialFailures > 0 && e.trialTarget != nil {
			return true, e.trialTarget
		}
		return false, nil
	}
	return true, nil
}

func (t *siteStickyTable) deferRefreshCheck(net stickyNetwork, site string, stable *dialer.Dialer, now, next time.Time) {
	if t == nil {
		return
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return
	}
	e := t.lookupLocked(key, now)
	if e == nil || e.leaf != stable || e.trial != nil {
		return
	}
	if next.After(e.nextTrialAt) {
		e.nextTrialAt = next
	}
}

func (t *siteStickyTable) startTrial(net stickyNetwork, site string, stable, candidate *dialer.Dialer, kind trialKind, now time.Time, network *dialer.NetworkType, nowFn ...func() time.Time) *stickyTrial {
	if t == nil || stable == nil || candidate == nil || candidate == stable || network == nil {
		return nil
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return nil
	}
	initialDwell := siteStickyFallbackRecoverAfter
	if kind == trialKindUrlTestRefresh {
		initialDwell = siteStickyUrlTestRefreshAfter
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return nil
	}
	e := t.lookupLocked(key, now)
	if e == nil || e.leaf != stable || e.trial != nil {
		return nil
	}
	if !t.siteAntiFlapOKLocked(e, now) {
		return nil
	}
	if t.activeTrials >= siteStickyMaxConcurrentTrials || (!t.lastTrialStart.IsZero() && now.Sub(t.lastTrialStart) < siteStickyTrialMinInterval) {
		return nil
	}
	if now.Before(e.pinnedAt.Add(initialDwell)) {
		return nil
	}
	if e.trialTarget != candidate {
		// Target changed (e.g. primary recovered while a secondary fallback
		// was backing off): clear old backoff immediately.
		e.trialFailures = 0
		e.trialTarget = candidate
	} else if !e.nextTrialAt.IsZero() && now.Before(e.nextTrialAt) {
		return nil
	}
	r := &stickyTrial{
		table:     t,
		key:       key,
		entry:     e,
		kind:      kind,
		stable:    stable,
		candidate: candidate,
		network:   *network,
		startedAt: now,
		deadline:  now.Add(siteStickyTrialTimeout),
	}
	if len(nowFn) > 0 {
		r.nowFn = nowFn[0]
	}
	e.trial = r
	t.activeTrials++
	t.lastTrialStart = now
	t.l4Stats[l4StatsIndex(net)].lastProbeAt = now
	t.recordTrialEventLocked(net, "probe_started", key, r, e.nextTrialAt)
	return r
}

func (r *stickyTrial) abandonSelection() {
	if r == nil || r.table == nil {
		return
	}
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return
	}
	e := t.entries[r.key]
	if e != r.entry || e.trial != r {
		return
	}
	t.clearTrialLocked(e)
	if t.lastTrialStart.Equal(r.startedAt) {
		t.lastTrialStart = time.Time{}
	}
}

func (r *stickyTrial) abandonFlow(now time.Time) {
	if r == nil || r.table == nil {
		return
	}
	t := r.table
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return
	}
	e := t.entries[r.key]
	if e != r.entry || e.trial != r {
		return
	}
	t.clearTrialLocked(e)
	next := now.Add(siteStickyAbandonFlowCooldown)
	if next.After(e.nextTrialAt) {
		e.nextTrialAt = next
	}
	t.recordTrialEventLocked(r.key.net, "abandoned_flow", r.key, r, e.nextTrialAt)
}

func (r *stickyTrial) fail(now time.Time, reason string) {
	if r == nil || r.table == nil {
		return
	}
	t := r.table
	var notify func()
	t.mu.Lock()
	defer func() {
		t.mu.Unlock()
		if notify != nil {
			notify()
		}
	}()
	if t.detached {
		return
	}
	e := t.entries[r.key]
	if e != r.entry || e.trial != r {
		return
	}
	defer func() {
		t.syncBlockingKeyLocked(r.key, t.entries[r.key], now)
		notify = t.finishMutationLocked()
	}()
	t.failTrialLocked(e, r, now, reason)
}

func (r *stickyTrial) commit(now time.Time) {
	if r == nil || r.table == nil {
		return
	}
	t := r.table
	var notify func()
	t.mu.Lock()
	defer func() {
		t.mu.Unlock()
		if notify != nil {
			notify()
		}
	}()
	if t.detached {
		return
	}
	e := t.entries[r.key]
	if e != r.entry || e.trial != r {
		return
	}
	defer func() {
		t.syncBlockingKeyLocked(r.key, t.entries[r.key], now)
		notify = t.finishMutationLocked()
	}()
	if !now.Before(r.deadline) {
		t.failTrialLocked(e, r, now, "expired")
		return
	}
	if e.leaf != r.stable {
		t.clearTrialLocked(e)
		t.recordTrialEventLocked(r.key.net, "stable_changed", r.key, r, e.nextTrialAt)
		return
	}
	candidateHealthy := r.candidate.FallbackAdmission(&r.network) == dialer.AdmissionAlive
	if r.kind == trialKindUrlTestRefresh {
		candidateHealthy = r.candidate.AdmissionState(&r.network) == dialer.AdmissionAlive
	}
	if !candidateHealthy {
		t.failTrialLocked(e, r, now, "candidate_not_healthy")
		return
	}
	if !t.siteAntiFlapOKLocked(e, now) {
		t.clearTrialLocked(e)
		next := now.Add(siteStickyMinDwell)
		if next.After(e.nextTrialAt) {
			e.nextTrialAt = next
		}
		t.recordTrialEventLocked(r.key.net, "switch_budget", r.key, r, e.nextTrialAt)
		return
	}
	dwell := siteStickyFallbackRecoverAfter
	if r.kind == trialKindUrlTestRefresh {
		dwell = siteStickyUrlTestRefreshAfter
	}
	t.clearTrialLocked(e)
	e.leaf = r.candidate
	e.pinnedAt = now
	e.lastSuccess = now
	e.touchedAt = now
	e.nextTrialAt = now.Add(dwell)
	e.trialFailures = 0
	e.trialTarget = nil
	e.holdDown(r.stable, now)
	e.switchTimes = append(e.switchTimes, now)

	stats := &t.l4Stats[l4StatsIndex(r.key.net)]
	stats.switches = pruneSwitchTimes(stats.switches, now, siteStickyDiagnosticWindow)
	stats.switches = append(stats.switches, now)
	stats.lastRecoveryAt = now
	t.recordTrialEventLocked(r.key.net, "recovered", r.key, r, e.nextTrialAt)
}

func (g *DialerGroup) initStickyRecoveryLog() {
	if g.log == nil || g.siteSticky == nil {
		return
	}
	logger, name := g.log, g.Name
	// Capture only logger and identity, not the owning group and its dialers.
	g.siteSticky.recoveryLog = func(reason string, key stickyKey, r *stickyTrial, next time.Time) {
		entry := logger.WithFields(logrus.Fields{
			"event":         "site_recovery",
			"group":         name,
			"site":          key.site,
			"network":       key.net.String(),
			"kind":          r.kind.String(),
			"reason":        reason,
			"stable_leaf":   dialerName(r.stable),
			"candidate":     dialerName(r.candidate),
			"deadline":      r.deadline,
			"next_probe_at": next,
			"load": map[string]any{
				"class":                      r.load.Class,
				"active_connections":         r.load.Active,
				"upload_bytes_per_second":    r.load.Upload,
				"download_bytes_per_second":  r.load.Download,
				"new_connections_per_second": r.load.StartsPerSecond,
				"upload_reference":           r.load.UploadReference,
				"download_reference":         r.load.DownloadReference,
				"samples":                    r.load.Samples,
			},
			"suppressed_logs": r.suppressed,
		})
		if reason == "probe_started" || reason == "abandoned_flow" {
			entry.Debug("Site recovery")
			return
		}
		entry.Info("Site recovery")
	}
}
