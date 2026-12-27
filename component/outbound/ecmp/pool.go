/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

// PoolState describes the lifecycle state of a single target's candidate pool.
type PoolState string

const (
	StateWarming  PoolState = "warming"
	StateActive   PoolState = "active"
	StateInactive PoolState = "inactive"
)

type entryState uint8

const (
	entryReady entryState = iota
	entryLeased
	entryCooldown
)

type poolEntry struct {
	cand            Candidate
	rtt             time.Duration
	state           entryState
	lastUsedAt      time.Time
	lastVerifiedAt  time.Time
	cooldownUntil   time.Time
	badStreak       int
	demoted         bool
	leaseGeneration uint64
}

// Lease represents one checked-out candidate for a single connection attempt.
type Lease struct {
	key        TargetKey
	cand       Candidate
	generation uint64
	pool       *targetPool
	released   bool
}

type targetPool struct {
	key      TargetKey
	nodeName string
	spec     ProbeSpec
	opts     Options
	portMin  uint16
	portMax  uint16
	useFlow  bool

	mu              sync.Mutex
	state           PoolState
	entries         []*poolEntry
	leaseGenSeq     uint64
	baselineP10     time.Duration
	baselineP50     time.Duration
	baselineP90     time.Duration
	inactiveUntil   time.Time
	nextRevalidate  time.Time
	probing         bool
	hits            uint64
	misses          uint64
	fallbacks       uint64
	evictions       uint64
	bindConflicts   uint64
	updatedAt       time.Time
	onActivated     map[*nodeDialer]func()
}

func newTargetPool(key TargetKey, nodeName string, spec ProbeSpec, opts Options, portMin, portMax uint16) *targetPool {
	return &targetPool{
		key:       key,
		nodeName:  nodeName,
		spec:      cloneProbeSpec(spec),
		opts:      opts,
		portMin:   portMin,
		portMax:   portMax,
		useFlow:   opts.EnableIPv6FlowLabel && key.IsIPv6(),
		state:     StateWarming,
		updatedAt: opts.Now(),
	}
}

func cloneProbeSpec(spec ProbeSpec) ProbeSpec {
	var psk []byte
	if len(spec.ObfsPSK) > 0 {
		psk = append([]byte(nil), spec.ObfsPSK...)
	}
	return ProbeSpec{Mode: spec.Mode, ObfsPSK: psk}
}

func (p *targetPool) poolMax() int {
	if p.key.IsTCP() {
		return p.opts.TCPPoolMax
	}
	return p.opts.UDPPoolMax
}

func (p *targetPool) poolTarget() int {
	if p.key.IsTCP() {
		return p.opts.TCPPoolTarget
	}
	return p.opts.UDPPoolTarget
}

func (p *targetPool) cooldownDuration() time.Duration {
	if p.key.IsTCP() {
		return p.opts.TCPCooldown
	}
	return p.opts.UDPCooldown
}

func (p *targetPool) sweepCooldownsLocked(now time.Time) {
	for _, e := range p.entries {
		if e.state == entryCooldown && !now.Before(e.cooldownUntil) {
			e.state = entryReady
		}
	}
}

func (p *targetPool) bestRTTLocked() time.Duration {
	var best time.Duration
	for _, e := range p.entries {
		if best == 0 || e.rtt < best {
			best = e.rtt
		}
	}
	return best
}

func (p *targetPool) toleranceLimit(best time.Duration) time.Duration {
	abs := p.opts.ToleranceAbs
	rel := time.Duration(float64(best) * p.opts.ToleranceRatio)
	if rel > abs {
		return best + rel
	}
	return best + abs
}

func (p *targetPool) evictLimit(best time.Duration) time.Duration {
	abs := best + p.opts.EvictAbs
	rel := time.Duration(float64(best) * p.opts.EvictRatio)
	if rel > abs {
		return rel
	}
	return abs
}

func (p *targetPool) acquire(now time.Time) (Candidate, *Lease, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.sweepCooldownsLocked(now)
	if p.state != StateActive || len(p.entries) == 0 {
		p.misses++
		return Candidate{}, nil, false
	}

	best := p.bestRTTLocked()
	limit := p.toleranceLimit(best)

	var chosen *poolEntry
	// Prefer LRU entries within the tolerance band to spread load and maximize
	// reuse spacing across four-tuples.
	for _, e := range p.entries {
		if e.state != entryReady || e.demoted || e.rtt > limit {
			continue
		}
		if chosen == nil || e.lastUsedAt.Before(chosen.lastUsedAt) {
			chosen = e
		}
	}
	// If every ready entry sits slightly outside the strict band, still pick
	// the fastest ready entry rather than discarding an active pool.
	if chosen == nil {
		for _, e := range p.entries {
			if e.state != entryReady || e.demoted {
				continue
			}
			if chosen == nil || e.rtt < chosen.rtt || (e.rtt == chosen.rtt && e.lastUsedAt.Before(chosen.lastUsedAt)) {
				chosen = e
			}
		}
	}
	if chosen == nil {
		p.misses++
		return Candidate{}, nil, false
	}

	p.leaseGenSeq++
	chosen.state = entryLeased
	chosen.lastUsedAt = now
	chosen.leaseGeneration = p.leaseGenSeq
	p.hits++

	lease := &Lease{
		key:        p.key,
		cand:       chosen.cand,
		generation: chosen.leaseGeneration,
		pool:       p,
	}
	return chosen.cand, lease, true
}

func (p *targetPool) findByLeaseLocked(lease *Lease) (int, *poolEntry) {
	if lease == nil || lease.generation == 0 {
		return -1, nil
	}
	for i, e := range p.entries {
		if e.cand == lease.cand && e.leaseGeneration == lease.generation {
			return i, e
		}
	}
	return -1, nil
}

func (p *targetPool) removeAtLocked(idx int) {
	p.entries = append(p.entries[:idx], p.entries[idx+1:]...)
}

func (p *targetPool) release(lease *Lease, now time.Time, conflict bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lease == nil || lease.released {
		return
	}
	lease.released = true
	idx, e := p.findByLeaseLocked(lease)
	if e == nil {
		return
	}
	if e.demoted {
		p.removeAtLocked(idx)
		p.evictions++
		p.updatedAt = now
		return
	}
	if e.state != entryLeased {
		return
	}
	e.state = entryCooldown
	if conflict {
		e.cooldownUntil = now.Add(p.opts.ConflictCooldown)
	} else {
		e.cooldownUntil = now.Add(p.cooldownDuration())
	}
}

func (p *targetPool) reportBindConflict(lease *Lease, now time.Time) {
	p.mu.Lock()
	p.bindConflicts++
	p.fallbacks++
	p.mu.Unlock()
	p.release(lease, now, true)
}

func (p *targetPool) reportConnectFailure(lease *Lease, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lease == nil {
		return
	}
	lease.released = true
	idx, e := p.findByLeaseLocked(lease)
	if e != nil {
		p.removeAtLocked(idx)
		p.evictions++
		p.updatedAt = now
	}
}

func (p *targetPool) reportConnectSuccess(lease *Lease, rtt time.Duration, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	idx, e := p.findByLeaseLocked(lease)
	if e == nil {
		return
	}
	e.lastVerifiedAt = now
	if rtt >= p.opts.StaleRTTThreshold {
		e.demoted = true
		p.removeAtLocked(idx)
		p.evictions++
		p.updatedAt = now
		return
	}
	best := p.bestRTTLocked()
	if best > 0 && rtt > p.evictLimit(best) {
		e.badStreak++
		if e.badStreak >= 2 {
			e.demoted = true
			p.removeAtLocked(idx)
			p.evictions++
			p.updatedAt = now
		}
		return
	}
	e.badStreak = 0
	if e.rtt == 0 {
		e.rtt = rtt
	} else {
		e.rtt = time.Duration(0.7*float64(e.rtt) + 0.3*float64(rtt))
	}
}

func (p *targetPool) demoteActiveLeases(now time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, e := range p.entries {
		if e.state == entryLeased && !e.demoted {
			e.demoted = true
			count++
		}
	}
	if count > 0 {
		p.updatedAt = now
	}
	return count
}

func (p *targetPool) sampleCandidates(n int, exclude map[uint16]struct{}) []Candidate {
	span := int(p.portMax) - int(p.portMin) + 1
	if span <= 0 || n <= 0 {
		return nil
	}
	out := make([]Candidate, 0, min(n, span))
	seen := make(map[uint16]struct{}, n)
	maxAttempts := n * 6
	for attempts := 0; len(out) < n && attempts < maxAttempts; attempts++ {
		port := uint16(int(p.portMin) + rand.IntN(span))
		if _, dup := seen[port]; dup {
			continue
		}
		if exclude != nil {
			if _, skip := exclude[port]; skip {
				continue
			}
		}
		seen[port] = struct{}{}
		var fl uint32
		if p.useFlow {
			fl = uint32(1 + rand.IntN(0xfffff))
		}
		out = append(out, Candidate{Port: port, FlowLabel: fl})
	}
	return out
}

type probeSample struct {
	cand Candidate
	rtt  time.Duration
}

func (p *targetPool) runAdmission(ctx context.Context) []func() {
	now := p.opts.Now()
	cands := p.sampleCandidates(p.opts.ScanCount, nil)
	if len(cands) < 4 {
		p.mu.Lock()
		p.state = StateInactive
		p.inactiveUntil = now.Add(p.opts.InactiveBackoff)
		p.updatedAt = now
		p.mu.Unlock()
		return nil
	}

	samples := make([]probeSample, 0, len(cands))
	var lastErr error
	for i, cand := range cands {
		if ctx.Err() != nil {
			return nil
		}
		rtt, err := p.opts.Prober.Probe(ctx, p.key, cand, p.spec, p.opts.ProbeTimeout, p.opts.SoMark)
		if err == nil && rtt > 0 {
			samples = append(samples, probeSample{cand: cand, rtt: rtt})
		} else if err != nil {
			lastErr = err
		}
		if i+1 < len(cands) && p.opts.ProbeSpacing > 0 {
			if !sleepWithContext(ctx, p.opts.ProbeSpacing) {
				return nil
			}
		}
	}

	if len(samples) < max(4, p.opts.ConfirmCount*2) {
		now = p.opts.Now()
		p.mu.Lock()
		p.state = StateInactive
		p.inactiveUntil = now.Add(p.opts.InactiveBackoff)
		p.updatedAt = now
		p.mu.Unlock()
		if p.opts.Log != nil {
			p.opts.Log.WithFields(map[string]any{
				"node":       p.nodeName,
				"proto":      p.key.Proto,
				"dst":        p.key.DstIP.String(),
				"dport":      p.key.DstPort,
				"samples":    len(samples),
				"attempted":  len(cands),
				"last_err":   lastErr,
				"flow_label": p.useFlow,
			}).Info("ECMP source-port pool inactive (insufficient probe samples)")
		}
		return nil
	}

	slices.SortFunc(samples, func(a, b probeSample) int {
		if a.rtt < b.rtt {
			return -1
		}
		if a.rtt > b.rtt {
			return 1
		}
		return 0
	})
	sortedRTTs := make([]time.Duration, len(samples))
	for i, s := range samples {
		sortedRTTs[i] = s.rtt
	}
	p10 := durationPercentile(sortedRTTs, 10)
	p50 := durationPercentile(sortedRTTs, 50)
	p90 := durationPercentile(sortedRTTs, 90)

	k := min(p.opts.ConfirmCount, len(samples)/2)
	fast := samples[:k]
	slow := samples[len(samples)-k:]

	if p.opts.ConfirmDelay > 0 {
		if !sleepWithContext(ctx, p.opts.ConfirmDelay) {
			return nil
		}
	}

	confirmVals := make(map[Candidate][]time.Duration, k*2)
	for rep := 0; rep < p.opts.ConfirmRepeats; rep++ {
		for i := 0; i < k; i++ {
			pair := [2]Candidate{fast[i].cand, slow[i].cand}
			if rep%2 == 1 {
				pair[0], pair[1] = pair[1], pair[0]
			}
			for _, cand := range pair {
				if ctx.Err() != nil {
					return nil
				}
				rtt, err := p.opts.Prober.Probe(ctx, p.key, cand, p.spec, p.opts.ProbeTimeout, p.opts.SoMark)
				if err == nil && rtt > 0 {
					confirmVals[cand] = append(confirmVals[cand], rtt)
				}
				if p.opts.ProbeSpacing > 0 {
					if !sleepWithContext(ctx, p.opts.ProbeSpacing) {
						return nil
					}
				}
			}
		}
	}

	fastMeds := make([]time.Duration, 0, k)
	slowMeds := make([]time.Duration, 0, k)
	for _, f := range fast {
		if vals := confirmVals[f.cand]; len(vals) > 0 {
			fastMeds = append(fastMeds, medianDuration(vals))
		}
	}
	for _, sl := range slow {
		if vals := confirmVals[sl.cand]; len(vals) > 0 {
			slowMeds = append(slowMeds, medianDuration(vals))
		}
	}

	now = p.opts.Now()
	p.mu.Lock()
	p.baselineP10 = p10
	p.baselineP50 = p50
	p.baselineP90 = p90
	p.updatedAt = now

	if len(fastMeds) == 0 || len(slowMeds) == 0 {
		p.state = StateInactive
		p.inactiveUntil = now.Add(p.opts.InactiveBackoff)
		p.entries = nil
		p.mu.Unlock()
		return nil
	}

	fastMed := medianDuration(fastMeds)
	slowMed := medianDuration(slowMeds)
	delta := slowMed - fastMed
	requiredGain := max(p.opts.MinGain, time.Duration(float64(slowMed)*p.opts.MinGainRatio))
	consistent := 0
	for _, m := range fastMeds {
		if m < slowMed {
			consistent++
		}
	}
	neededConsistent := int(math.Ceil(float64(len(fastMeds)) * 2.0 / 3.0))

	if delta < requiredGain || consistent < neededConsistent {
		p.state = StateInactive
		p.inactiveUntil = now.Add(p.opts.InactiveBackoff)
		p.entries = nil
		p.mu.Unlock()
		if p.opts.Log != nil {
			p.opts.Log.WithFields(map[string]any{
				"node":       p.nodeName,
				"proto":      p.key.Proto,
				"dst":        p.key.DstIP.String(),
				"dport":      p.key.DstPort,
				"fast_med":   msFloat(fastMed),
				"slow_med":   msFloat(slowMed),
				"consistent": consistent,
				"needed":     neededConsistent,
				"flow_label": p.useFlow,
			}).Info("ECMP source-port pool inactive (no significant repeatable gain)")
		}
		return nil
	}

	// Replace confirmed candidate RTTs with their confirmation median where available.
	for i := range samples {
		if vals := confirmVals[samples[i].cand]; len(vals) > 0 {
			samples[i].rtt = medianDuration(vals)
		}
	}
	slices.SortFunc(samples, func(a, b probeSample) int {
		if a.rtt < b.rtt {
			return -1
		}
		if a.rtt > b.rtt {
			return 1
		}
		return 0
	})

	best := samples[0].rtt
	limit := min(p.toleranceLimit(best), best+max(time.Millisecond, delta/2))
	maxEntries := p.poolMax()
	minEntries := min(4, len(samples))

	entries := make([]*poolEntry, 0, min(maxEntries, len(samples)))
	for i, s := range samples {
		if len(entries) >= maxEntries {
			break
		}
		if i >= minEntries && s.rtt > limit {
			break
		}
		entries = append(entries, &poolEntry{
			cand:           s.cand,
			rtt:            s.rtt,
			state:          entryReady,
			lastVerifiedAt: now,
		})
	}
	p.entries = entries
	p.state = StateActive
	p.nextRevalidate = now.Add(p.opts.RevalidateInterval)
	p.inactiveUntil = time.Time{}

	var callbacks []func()
	if p.spec.Mode == ProbeModeQUIC && !p.hasLeasedLocked() && len(p.onActivated) > 0 {
		callbacks = make([]func(), 0, len(p.onActivated))
		for _, fn := range p.onActivated {
			callbacks = append(callbacks, fn)
		}
	}
	p.mu.Unlock()

	if p.opts.Log != nil {
		p.opts.Log.WithFields(map[string]any{
			"node":         p.nodeName,
			"proto":        p.key.Proto,
			"dst":          p.key.DstIP.String(),
			"dport":        p.key.DstPort,
			"pool_size":    len(entries),
			"baseline_p50": msFloat(p50),
			"fast_med":     msFloat(fastMed),
			"slow_med":     msFloat(slowMed),
			"flow_label":   p.useFlow,
		}).Info("ECMP source-port pool activated")
	}
	return callbacks
}

func (p *targetPool) hasLeasedLocked() bool {
	for _, e := range p.entries {
		if e.state == entryLeased {
			return true
		}
	}
	return false
}

func (p *targetPool) runRevalidate(ctx context.Context) {
	now := p.opts.Now()
	p.mu.Lock()
	p.sweepCooldownsLocked(now)
	var toRecheck []Candidate
	exclude := make(map[uint16]struct{}, len(p.entries))
	for _, e := range p.entries {
		exclude[e.cand.Port] = struct{}{}
		if e.state == entryReady && !e.demoted && now.Sub(e.lastVerifiedAt) >= p.opts.PassiveFreshWindow {
			toRecheck = append(toRecheck, e.cand)
		}
	}
	needMore := len(p.entries) < p.poolTarget()
	exploreN := p.opts.ExploreCount
	if needMore {
		extra := p.poolTarget() - len(p.entries)
		if extra > exploreN {
			exploreN = min(extra, p.opts.ScanCount/2)
		}
	}
	p.mu.Unlock()

	recheckResults := make(map[Candidate]time.Duration, len(toRecheck))
	recheckFailed := make(map[Candidate]bool)
	for _, cand := range toRecheck {
		if ctx.Err() != nil {
			return
		}
		rtt, err := p.opts.Prober.Probe(ctx, p.key, cand, p.spec, p.opts.ProbeTimeout, p.opts.SoMark)
		if err != nil || rtt <= 0 {
			recheckFailed[cand] = true
		} else {
			recheckResults[cand] = rtt
		}
		if p.opts.ProbeSpacing > 0 {
			if !sleepWithContext(ctx, p.opts.ProbeSpacing) {
				return
			}
		}
	}

	freshCands := p.sampleCandidates(exploreN, exclude)
	freshResults := make([]probeSample, 0, len(freshCands))
	for _, cand := range freshCands {
		if ctx.Err() != nil {
			return
		}
		rtt, err := p.opts.Prober.Probe(ctx, p.key, cand, p.spec, p.opts.ProbeTimeout, p.opts.SoMark)
		if err == nil && rtt > 0 {
			freshResults = append(freshResults, probeSample{cand: cand, rtt: rtt})
		}
		if p.opts.ProbeSpacing > 0 {
			if !sleepWithContext(ctx, p.opts.ProbeSpacing) {
				return
			}
		}
	}

	now = p.opts.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.updatedAt = now

	// Update or evict rechecked ready entries.
	kept := p.entries[:0]
	for _, e := range p.entries {
		if recheckFailed[e.cand] {
			if e.state == entryReady {
				p.evictions++
				continue
			}
		}
		if rtt, ok := recheckResults[e.cand]; ok {
			e.lastVerifiedAt = now
			if rtt >= p.opts.StaleRTTThreshold && e.state == entryReady {
				p.evictions++
				continue
			}
			e.rtt = rtt
		}
		kept = append(kept, e)
	}
	p.entries = kept

	// Merge fresh candidates that compete with the current best.
	best := p.bestRTTLocked()
	for _, s := range freshResults {
		if best == 0 || s.rtt < best {
			best = s.rtt
		}
	}
	if best > 0 {
		limit := p.toleranceLimit(best)
		for _, s := range freshResults {
			if s.rtt <= limit || len(p.entries) < p.poolTarget() {
				p.entries = append(p.entries, &poolEntry{
					cand:           s.cand,
					rtt:            s.rtt,
					state:          entryReady,
					lastVerifiedAt: now,
				})
			}
		}
		evict := p.evictLimit(best)
		pruned := p.entries[:0]
		for _, e := range p.entries {
			if e.state == entryReady && e.rtt > evict {
				p.evictions++
				continue
			}
			pruned = append(pruned, e)
		}
		p.entries = pruned
	}

	// Trim excess ready entries beyond poolMax (drop slowest ready first).
	if len(p.entries) > p.poolMax() {
		slices.SortFunc(p.entries, func(a, b *poolEntry) int {
			if a.rtt < b.rtt {
				return -1
			}
			if a.rtt > b.rtt {
				return 1
			}
			return 0
		})
		trimmed := make([]*poolEntry, 0, len(p.entries))
		for _, e := range p.entries {
			if len(trimmed) >= p.poolMax() && e.state == entryReady {
				continue
			}
			trimmed = append(trimmed, e)
		}
		p.entries = trimmed
	}

	if len(p.entries) == 0 {
		p.state = StateWarming
		p.nextRevalidate = time.Time{}
	} else {
		p.nextRevalidate = now.Add(p.opts.RevalidateInterval)
	}
}

func (p *targetPool) snapshot(now time.Time) PoolSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweepCooldownsLocked(now)

	var ready, leased, cooldown int
	rtts := make([]time.Duration, 0, len(p.entries))
	for _, e := range p.entries {
		switch e.state {
		case entryReady:
			ready++
		case entryLeased:
			leased++
		case entryCooldown:
			cooldown++
		}
		rtts = append(rtts, e.rtt)
	}
	slices.Sort(rtts)
	var poolMed, bestRTT time.Duration
	if len(rtts) > 0 {
		bestRTT = rtts[0]
		poolMed = medianDuration(rtts)
	}
	return PoolSnapshot{
		NodeName:        p.nodeName,
		Proto:           p.key.Proto,
		SrcIP:           p.key.SrcIP.String(),
		DstIP:           p.key.DstIP.String(),
		DstPort:         p.key.DstPort,
		State:           string(p.state),
		Ready:           ready,
		Leased:          leased,
		Cooldown:        cooldown,
		Hits:            p.hits,
		Misses:          p.misses,
		Fallbacks:       p.fallbacks,
		Evictions:       p.evictions,
		BindConflicts:   p.bindConflicts,
		BaselineP50Ms:   msFloat(p.baselineP50),
		PoolMedMs:       msFloat(poolMed),
		BestRTTMs:       msFloat(bestRTT),
		FlowLabelActive: p.useFlow,
		UpdatedAt:       p.updatedAt.UTC().Format(time.RFC3339),
	}
}

func durationPercentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	k := float64(len(sorted)-1) * (p / 100.0)
	lo := int(math.Floor(k))
	hi := int(math.Ceil(k))
	if lo == hi {
		return sorted[lo]
	}
	frac := k - float64(lo)
	return time.Duration(float64(sorted[lo]) + frac*float64(sorted[hi]-sorted[lo]))
}

func medianDuration(vals []time.Duration) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), vals...)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func msFloat(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return math.Round(float64(d)/float64(time.Millisecond)*100) / 100
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
