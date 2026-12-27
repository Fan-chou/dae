/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Snapshot is the read-only, secret-free telemetry view exposed via admin APIs.
type Snapshot struct {
	Enabled            bool           `json:"enabled"`
	PortMin            uint16         `json:"port_min"`
	PortMax            uint16         `json:"port_max"`
	IPv6FlowLabel      bool           `json:"ipv6_flow_label"`
	ActivePools        int            `json:"active_pools"`
	WarmingPools       int            `json:"warming_pools"`
	InactivePools      int            `json:"inactive_pools"`
	TotalHits          uint64         `json:"total_hits"`
	TotalMisses        uint64         `json:"total_misses"`
	TotalFallbacks     uint64         `json:"total_fallbacks"`
	TotalEvictions     uint64         `json:"total_evictions"`
	TotalBindConflicts uint64         `json:"total_bind_conflicts"`
	Pools              []PoolSnapshot `json:"pools,omitempty"`
}

// PoolSnapshot reports one target pool's runtime health and latency metrics.
type PoolSnapshot struct {
	NodeName        string  `json:"node_name,omitempty"`
	Proto           string  `json:"proto"`
	SrcIP           string  `json:"src_ip"`
	DstIP           string  `json:"dst_ip"`
	DstPort         uint16  `json:"dst_port"`
	State           string  `json:"state"`
	Ready           int     `json:"ready"`
	Leased          int     `json:"leased"`
	Cooldown        int     `json:"cooldown"`
	Hits            uint64  `json:"hits"`
	Misses          uint64  `json:"misses"`
	Fallbacks       uint64  `json:"fallbacks"`
	Evictions       uint64  `json:"evictions"`
	BindConflicts   uint64  `json:"bind_conflicts"`
	BaselineP50Ms   float64 `json:"baseline_p50_ms"`
	PoolMedMs       float64 `json:"pool_med_ms"`
	BestRTTMs       float64 `json:"best_rtt_ms"`
	FlowLabelActive bool    `json:"flow_label_active"`
	UpdatedAt       string  `json:"updated_at"`
}

type routeCacheKey struct {
	proto   string
	dstIP   netip.Addr
	dstPort uint16
	mark    uint32
}

type routeCacheEntry struct {
	srcIP     netip.Addr
	expiresAt time.Time
}

// Manager coordinates shared, generation-scoped ECMP candidate pools across all
// proxy dialers (including transport-isolated clones).
type Manager struct {
	opts    Options
	portMin uint16
	portMax uint16

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	probeSem  chan struct{}

	mu         sync.RWMutex
	closed     bool
	pools      map[TargetKey]*targetPool
	routeCache map[routeCacheKey]routeCacheEntry
}

// NewManager creates and starts a generation-scoped Manager bound to parentCtx.
func NewManager(parentCtx context.Context, opts Options) *Manager {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	opts = opts.withDefaults()
	portMin, portMax := ResolveEffectivePortRange(opts.PortMin, opts.PortMax, opts.Log)
	ctx, cancel := context.WithCancel(parentCtx)

	m := &Manager{
		opts:       opts,
		portMin:    portMin,
		portMax:    portMax,
		ctx:        ctx,
		cancel:     cancel,
		probeSem:   make(chan struct{}, opts.MaxConcurrentProbes),
		pools:      make(map[TargetKey]*targetPool),
		routeCache: make(map[routeCacheKey]routeCacheEntry),
	}
	if opts.Enabled {
		m.wg.Add(1)
		go m.maintenanceLoop()
	}
	return m
}

// Enabled reports whether active optimization is turned on.
func (m *Manager) Enabled() bool {
	return m != nil && m.opts.Enabled
}

// Close cancels background probes and waits for all manager goroutines to exit.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		m.cancel()
		m.wg.Wait()
	})
}

// OnGlobalAddrChange clears cached egress source IPs and resets all pools so
// active/inactive decisions re-evaluate against the new host address.
func (m *Manager) OnGlobalAddrChange() {
	if m == nil || !m.opts.Enabled {
		return
	}
	m.mu.Lock()
	clear(m.routeCache)
	clear(m.pools)
	m.mu.Unlock()
}

// ResolveSrcIP queries and caches the egress source IP selected for dst.
func (m *Manager) ResolveSrcIP(ctx context.Context, proto string, dstIP netip.Addr, dstPort uint16, mark uint32) (netip.Addr, error) {
	dstIP = dstIP.Unmap()
	ck := routeCacheKey{proto: proto, dstIP: dstIP, dstPort: dstPort, mark: mark}
	now := m.opts.Now()

	m.mu.RLock()
	entry, ok := m.routeCache[ck]
	m.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.srcIP, nil
	}

	srcIP, err := m.opts.RouteResolver.ResolveSrcIP(ctx, proto, dstIP, dstPort, mark)
	if err != nil {
		return netip.Addr{}, err
	}
	srcIP = srcIP.Unmap()

	m.mu.Lock()
	if !m.closed {
		m.routeCache[ck] = routeCacheEntry{srcIP: srcIP, expiresAt: now.Add(m.opts.RouteCacheTTL)}
	}
	m.mu.Unlock()
	return srcIP, nil
}

// Acquire returns a leased candidate for key if the pool is active and has an
// eligible ready entry. On first observation of key it lazily schedules an
// asynchronous admission scan without blocking the caller.
func (m *Manager) Acquire(key TargetKey, nodeName string, spec ProbeSpec) (Candidate, *Lease, bool) {
	return m.acquireWithOwner(key, nodeName, spec, nil, nil)
}

func (m *Manager) acquireWithOwner(key TargetKey, nodeName string, spec ProbeSpec, owner *nodeDialer, onActivated func()) (Candidate, *Lease, bool) {
	if m == nil || !m.opts.Enabled || spec.Mode == ProbeModeNone {
		return Candidate{}, nil, false
	}
	now := m.opts.Now()
	pool, startAdmission := m.getOrCreatePool(key, nodeName, spec, owner, onActivated, now)
	if pool == nil {
		return Candidate{}, nil, false
	}
	if startAdmission {
		m.launchProbe(pool, true)
	}
	return pool.acquire(now)
}

func (m *Manager) getOrCreatePool(key TargetKey, nodeName string, spec ProbeSpec, owner *nodeDialer, onActivated func(), now time.Time) (*targetPool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, false
	}
	if p, ok := m.pools[key]; ok {
		p.mu.Lock()
		if p.nodeName == "" && nodeName != "" {
			p.nodeName = nodeName
		}
		if len(p.spec.ObfsPSK) == 0 && len(spec.ObfsPSK) > 0 {
			p.spec.ObfsPSK = append([]byte(nil), spec.ObfsPSK...)
		}
		if owner != nil && onActivated != nil {
			if p.onActivated == nil {
				p.onActivated = make(map[*nodeDialer]func())
			}
			p.onActivated[owner] = onActivated
		}
		start := false
		if !p.probing {
			if p.state == StateInactive && !p.inactiveUntil.IsZero() && !now.Before(p.inactiveUntil) {
				p.state = StateWarming
				p.probing = true
				start = true
			} else if p.state == StateWarming && len(p.entries) == 0 && p.updatedAt.IsZero() {
				p.probing = true
				start = true
			}
		}
		p.mu.Unlock()
		return p, start
	}
	p := newTargetPool(key, nodeName, spec, m.opts, m.portMin, m.portMax)
	if owner != nil && onActivated != nil {
		p.onActivated = map[*nodeDialer]func(){owner: onActivated}
	}
	p.probing = true
	m.pools[key] = p
	return p, true
}

func (m *Manager) launchProbe(pool *targetPool, admission bool) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		var callbacks []func()
		func() {
			defer func() {
				pool.mu.Lock()
				pool.probing = false
				pool.mu.Unlock()
			}()

			select {
			case m.probeSem <- struct{}{}:
				defer func() { <-m.probeSem }()
			case <-m.ctx.Done():
				return
			}

			// Re-check pool ownership in case OnGlobalAddrChange flushed it while queued.
			m.mu.RLock()
			current := m.pools[pool.key]
			closed := m.closed
			m.mu.RUnlock()
			if closed || current != pool {
				return
			}

			if admission {
				callbacks = pool.runAdmission(m.ctx)
			} else {
				pool.runRevalidate(m.ctx)
			}
		}()

		if m.ctx.Err() != nil {
			return
		}
		for _, fn := range callbacks {
			fn()
		}
	}()
}

// RegisterOnActivated stores a deduplicated callback invoked when a QUIC/UDP
// target pool transitions into StateActive with zero leased entries.
func (m *Manager) RegisterOnActivated(key TargetKey, owner *nodeDialer, fn func()) {
	if m == nil || owner == nil || fn == nil {
		return
	}
	m.mu.RLock()
	p := m.pools[key]
	m.mu.RUnlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.onActivated == nil {
		p.onActivated = make(map[*nodeDialer]func())
	}
	p.onActivated[owner] = fn
	p.mu.Unlock()
}

// ReportBindConflict cools down the leased candidate and records a fallback.
func (m *Manager) ReportBindConflict(lease *Lease) {
	if m == nil || lease == nil || lease.pool == nil {
		return
	}
	lease.pool.reportBindConflict(lease, m.opts.Now())
}

// ReportConnectFailure immediately evicts a leased candidate whose dial failed.
func (m *Manager) ReportConnectFailure(lease *Lease) {
	if m == nil || lease == nil || lease.pool == nil {
		return
	}
	lease.pool.reportConnectFailure(lease, m.opts.Now())
}

// ReportConnectSuccess feeds an observed TCP handshake RTT back into the pool.
func (m *Manager) ReportConnectSuccess(lease *Lease, rtt time.Duration) {
	if m == nil || lease == nil || lease.pool == nil {
		return
	}
	lease.pool.reportConnectSuccess(lease, rtt, m.opts.Now())
}

// Release returns a leased candidate to cooldown (or evicts it if demoted).
func (m *Manager) Release(lease *Lease) {
	if m == nil || lease == nil || lease.pool == nil {
		return
	}
	lease.pool.release(lease, m.opts.Now(), false)
}

// UpdateNodeName backfills a pool's human-readable node name when empty.
func (m *Manager) UpdateNodeName(key TargetKey, name string) {
	if m == nil || name == "" {
		return
	}
	m.mu.RLock()
	p := m.pools[key]
	m.mu.RUnlock()
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.nodeName == "" {
		p.nodeName = name
	}
	p.mu.Unlock()
}

// DemoteTarget marks active leases on key for eviction so subsequent reconnects
// rotate to another candidate.
func (m *Manager) DemoteTarget(key TargetKey) {
	if m == nil {
		return
	}
	m.mu.RLock()
	p := m.pools[key]
	m.mu.RUnlock()
	if p != nil {
		p.demoteActiveLeases(m.opts.Now())
	}
}

// TriggerMaintenance runs one revalidation/re-admission check immediately.
// Useful for deterministic tests and diagnostics.
func (m *Manager) TriggerMaintenance() {
	if m == nil || !m.opts.Enabled {
		return
	}
	now := m.opts.Now()
	m.mu.RLock()
	if m.closed {
		m.mu.RUnlock()
		return
	}
	pools := make([]*targetPool, 0, len(m.pools))
	for _, p := range m.pools {
		pools = append(pools, p)
	}
	m.mu.RUnlock()

	for _, p := range pools {
		p.mu.Lock()
		if p.probing {
			p.mu.Unlock()
			continue
		}
		if p.state == StateInactive && !p.inactiveUntil.IsZero() && !now.Before(p.inactiveUntil) {
			p.state = StateWarming
			p.probing = true
			p.mu.Unlock()
			m.launchProbe(p, true)
			continue
		}
		if p.state == StateWarming && len(p.entries) == 0 {
			p.probing = true
			p.mu.Unlock()
			m.launchProbe(p, true)
			continue
		}
		if p.state == StateActive && (p.nextRevalidate.IsZero() || !now.Before(p.nextRevalidate)) {
			p.probing = true
			p.mu.Unlock()
			m.launchProbe(p, false)
			continue
		}
		p.mu.Unlock()
	}
}

func (m *Manager) maintenanceLoop() {
	defer m.wg.Done()
	tick := max(m.opts.RevalidateInterval/4, 200*time.Millisecond)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.TriggerMaintenance()
		}
	}
}

// Snapshot returns a secret-free point-in-time snapshot of all tracked pools.
func (m *Manager) Snapshot() Snapshot {
	if m == nil {
		return Snapshot{Enabled: false}
	}
	now := m.opts.Now()
	m.mu.RLock()
	snap := Snapshot{
		Enabled:       m.opts.Enabled,
		PortMin:       m.portMin,
		PortMax:       m.portMax,
		IPv6FlowLabel: m.opts.EnableIPv6FlowLabel,
	}
	pools := make([]*targetPool, 0, len(m.pools))
	for _, p := range m.pools {
		pools = append(pools, p)
	}
	m.mu.RUnlock()

	snap.Pools = make([]PoolSnapshot, 0, len(pools))
	for _, p := range pools {
		ps := p.snapshot(now)
		switch PoolState(ps.State) {
		case StateActive:
			snap.ActivePools++
		case StateWarming:
			snap.WarmingPools++
		case StateInactive:
			snap.InactivePools++
		}
		snap.TotalHits += ps.Hits
		snap.TotalMisses += ps.Misses
		snap.TotalFallbacks += ps.Fallbacks
		snap.TotalEvictions += ps.Evictions
		snap.TotalBindConflicts += ps.BindConflicts
		snap.Pools = append(snap.Pools, ps)
	}
	slices.SortFunc(snap.Pools, func(a, b PoolSnapshot) int {
		if a.NodeName != b.NodeName {
			if a.NodeName < b.NodeName {
				return -1
			}
			return 1
		}
		if a.DstIP != b.DstIP {
			if a.DstIP < b.DstIP {
				return -1
			}
			return 1
		}
		if a.DstPort < b.DstPort {
			return -1
		}
		if a.DstPort > b.DstPort {
			return 1
		}
		if a.Proto < b.Proto {
			return -1
		}
		if a.Proto > b.Proto {
			return 1
		}
		return 0
	})
	return snap
}
