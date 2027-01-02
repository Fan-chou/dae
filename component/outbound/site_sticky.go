/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"container/list"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
)

const (
	siteStickyTTL                   = time.Hour
	siteStickyMaxEntries            = 2048
	siteStickyMinDwell              = 30 * time.Second
	siteStickyHoldDown              = 60 * time.Second
	siteStickyFallbackRecoverAfter  = 90 * time.Second
	siteStickyUrlTestRefreshAfter   = 5 * time.Minute
	siteStickyUrlTestRecheck        = 2 * time.Minute
	siteStickyUrlTestMinMargin      = 50 * time.Millisecond
	siteStickyTrialTimeout          = 30 * time.Second
	siteStickyAbandonFlowCooldown   = 15 * time.Second
	siteStickySiteSwitchCap         = 3
	siteStickySiteSwitchWindow      = 15 * time.Minute
	siteStickyMaxConcurrentTrials   = 4
	siteStickyTrialMinInterval      = 250 * time.Millisecond
	siteStickyDiagnosticWindow      = 30 * time.Minute
)

// stickyNetwork separates IPv4/IPv6 and TCP/UDP inside the single per-group
// siteStickyTable so a TCP6 dial never evicts a TCP4 pin and UDP shares the
// exact same lifecycle, recovery, and snapshot machinery as TCP.
type stickyNetwork uint8

const (
	stickyNetUnset stickyNetwork = iota
	stickyNetTCP4
	stickyNetTCP6
	stickyNetUDP4
	stickyNetUDP6
)

func stickyNetworkFromType(nt *dialer.NetworkType) stickyNetwork {
	if nt == nil {
		return stickyNetTCP4
	}
	if nt.L4Proto == consts.L4ProtoStr_UDP {
		if nt.IpVersion == consts.IpVersionStr_6 {
			return stickyNetUDP6
		}
		return stickyNetUDP4
	}
	if nt.IpVersion == consts.IpVersionStr_6 {
		return stickyNetTCP6
	}
	return stickyNetTCP4
}

func (n stickyNetwork) normalize() stickyNetwork {
	if n < stickyNetTCP4 || n > stickyNetUDP6 {
		return stickyNetTCP4
	}
	return n
}

func (n stickyNetwork) index() int {
	return int(n.normalize()) - 1
}

func (n stickyNetwork) isUDP() bool {
	return n == stickyNetUDP4 || n == stickyNetUDP6
}

func (n stickyNetwork) l4Name() string {
	if n.isUDP() {
		return "udp"
	}
	return "tcp"
}

func (n stickyNetwork) String() string {
	switch n.normalize() {
	case stickyNetTCP6:
		return "tcp6"
	case stickyNetUDP4:
		return "udp4"
	case stickyNetUDP6:
		return "udp6"
	default:
		return "tcp4"
	}
}

func (n stickyNetwork) matchesFilter(filter string) bool {
	switch filter {
	case "":
		return true
	case "tcp":
		return !n.isUDP()
	case "udp":
		return n.isUDP()
	default:
		return n.String() == filter
	}
}

type stickyKey struct {
	net  stickyNetwork
	site string
}

// siteStickyEntry remembers one (L4, IPVersion, site)→leaf pin plus the
// anti-flap bookkeeping for verified canary trials.
type siteStickyEntry struct {
	leaf          *dialer.Dialer
	pinnedAt      time.Time
	lastSuccess   time.Time
	touchedAt     time.Time
	holdDownUntil map[*dialer.Dialer]time.Time

	trial         *stickyTrial
	nextTrialAt   time.Time
	trialFailures int
	trialTarget   *dialer.Dialer
	switchTimes   []time.Time

	lru  *list.Element
	live bool
}

type stickyL4Stats struct {
	diagnosticReasons map[string]uint64
	lastProbeAt       time.Time
	lastRecoveryAt    time.Time
	switches          []time.Time
}

type siteStickyTable struct {
	mu                  sync.Mutex
	detached            bool
	qualityEnforced     atomic.Bool
	entries             map[stickyKey]*siteStickyEntry
	blockingKeys        [4]map[stickyKey]struct{}
	kernelDirectBlocked [4]bool
	onKernelDirect      func()

	activeTrials   int
	lastTrialStart time.Time
	l4Stats        [2]stickyL4Stats // 0 = tcp, 1 = udp

	recoveryLogAt         time.Time
	recoveryLogCount      int
	recoveryLogSuppressed int
	recoveryLog           func(reason string, key stickyKey, r *stickyTrial, next time.Time)

	liveLRU *list.List
	deadLRU *list.List
}

func newSiteStickyTable() *siteStickyTable {
	return &siteStickyTable{
		entries: make(map[stickyKey]*siteStickyEntry),
		liveLRU: list.New(),
		deadLRU: list.New(),
	}
}

func l4StatsIndex(net stickyNetwork) int {
	if net.isUDP() {
		return 1
	}
	return 0
}

func (t *siteStickyTable) setKernelDirectChangeCallback(cb func()) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached {
		return
	}
	t.onKernelDirect = cb
}

func (t *siteStickyTable) detach() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.detached = true
	t.entries = nil
	for i := range t.blockingKeys {
		t.blockingKeys[i] = nil
		t.kernelDirectBlocked[i] = false
	}
	t.activeTrials = 0
	t.onKernelDirect = nil
	t.recoveryLog = nil
	t.liveLRU = nil
	t.deadLRU = nil
}

func usesSiteStickyPolicy(policy consts.DialerSelectionPolicy) bool {
	return policy == consts.DialerSelectionPolicy_Fallback || policy == consts.DialerSelectionPolicy_UrlTest
}

func (g *DialerGroup) usesSiteSticky() bool {
	return g != nil && usesSiteStickyPolicy(g.GetSelectionPolicy())
}

// HasSiteStickyFor reports whether the exclusive selected path to d keeps a
// per-site pin table. Membership is not enough: a first_alive parent can pick
// a fixed DIRECT child while an unused fallback sibling also lists that same
// leaf. Slow-handshake retry must ignore the unused sticky sibling, or it
// would close a successful DIRECT dial and redial a proxy the next connection
// cannot remember.
func (g *DialerGroup) HasSiteStickyFor(d *dialer.Dialer, networkType *dialer.NetworkType) bool {
	return len(g.collectStickyTablesOnSelectedPath(d, networkType)) > 0
}

// internedSelectPath is the unique sticky-table sequence recorded by one
// Select. NestedMember stays on SelectPath: sibling leaves that share the
// same exclusive sticky tables must reuse one interned slice, while still
// comparing as different tokens for admin identity and snapshot caches.
type internedSelectPath struct {
	tables []*siteStickyTable
}

// SelectPath is the recorded nested member plus interned sticky tables for
// one Select. Slow-handshake, PinSite snapshots, and admin identity must use
// this path. The token is comparable (NestedMember plus network plus interned
// pointer) so snapshot caches key on WithoutRecovery(); the table slice lives
// once per unique table sequence on the group, not per flow or per nested
// member, and is not truncated.
type SelectPath struct {
	trial        *stickyTrial
	network      stickyNetwork
	NestedMember string
	p            *internedSelectPath
}

// selectPathInlineCap is the number of sticky tables kept on the Select
// stack. It is not a path limit: deeper chains overflow to extra, and
// internSelectPath still stores the full table list on the interned token.
const selectPathInlineCap = 8

// selectPathBuilder records tables during one Select. Typical paths stay in
// inline so nested Select does not heap-allocate a slice per layer; extra
// holds tables beyond the inline cap without truncating.
type selectPathBuilder struct {
	trial        *stickyTrial
	network      stickyNetwork
	NestedMember string
	n            int
	inline       [selectPathInlineCap]*siteStickyTable
	extra        []*siteStickyTable
	memo         *nestedSelectMemo
}

// nestedSelectMemo reuses one nested group's Select result inside a single
// top-level Select. Shared child groups form a DAG; without this, url_test
// walks every root-to-leaf path as a tree. Hits stay in a slice: unique
// groups in one Select are O(nodes), so a map would cost more than it saves.
type nestedSelectMemo struct {
	hits []nestedSelectMemoHit
}

type nestedSelectMemoHit struct {
	key nestedSelectMemoKey
	val nestedSelectMemoVal
}

type nestedSelectMemoKey struct {
	group           *DialerGroup
	network         dialer.NetworkType
	site            string
	excluded        *dialer.Dialer
	strictIpVersion bool
	activateLazy    bool
	allowLastResort bool
	applyHoldDown   bool
}

type nestedSelectMemoVal struct {
	trial           *stickyTrial
	selectedNetwork stickyNetwork
	d               *dialer.Dialer
	latency         time.Duration
	network         *dialer.NetworkType
	stable          bool
	err             error
	nestedMember    string
	n               int
	inline          [selectPathInlineCap]*siteStickyTable
	extra           []*siteStickyTable
	skip            []*dialer.Dialer
}

func (p SelectPath) HasSiteSticky() bool {
	return p.p != nil && len(p.p.tables) > 0
}

func (p SelectPath) stickyTables() []*siteStickyTable {
	if p.p == nil {
		return nil
	}
	return p.p.tables
}

func internSelectPath(g *DialerGroup, b selectPathBuilder) (result SelectPath) {
	defer func() {
		result.trial = b.trial
		result.network = b.network
	}()
	if b.NestedMember == "" && b.n == 0 {
		return SelectPath{}
	}
	if b.n == 0 {
		return SelectPath{NestedMember: b.NestedMember}
	}
	if g == nil {
		return SelectPath{
			NestedMember: b.NestedMember,
			p:            &internedSelectPath{tables: b.copyTables()},
		}
	}
	if existing := g.lookupInternedSelectPath(b); existing != nil {
		return SelectPath{NestedMember: b.NestedMember, p: existing}
	}
	g.internMu.Lock()
	defer g.internMu.Unlock()
	if existing := g.findInternedSelectPathLocked(b); existing != nil {
		return SelectPath{NestedMember: b.NestedMember, p: existing}
	}
	tok := &internedSelectPath{tables: b.copyTables()}
	g.internedSelectPaths = append(g.internedSelectPaths, tok)
	if g.internedByLastTable == nil {
		g.internedByLastTable = make(map[*siteStickyTable][]*internedSelectPath)
	}
	last := tok.tables[len(tok.tables)-1]
	g.internedByLastTable[last] = append(g.internedByLastTable[last], tok)
	return SelectPath{NestedMember: b.NestedMember, p: tok}
}

func (g *DialerGroup) lookupInternedSelectPath(b selectPathBuilder) *internedSelectPath {
	g.internMu.RLock()
	defer g.internMu.RUnlock()
	return g.findInternedSelectPathLocked(b)
}

func (g *DialerGroup) findInternedSelectPathLocked(b selectPathBuilder) *internedSelectPath {
	if b.n == 0 || g.internedByLastTable == nil {
		return nil
	}
	for _, existing := range g.internedByLastTable[b.tableAt(b.n-1)] {
		if b.sameStickyTables(existing.tables) {
			return existing
		}
	}
	return nil
}

func (p *selectPathBuilder) tableAt(i int) *siteStickyTable {
	if i < selectPathInlineCap {
		return p.inline[i]
	}
	return p.extra[i-selectPathInlineCap]
}

func (p *selectPathBuilder) sameStickyTables(tables []*siteStickyTable) bool {
	if p.n != len(tables) {
		return false
	}
	for i, table := range tables {
		if p.tableAt(i) != table {
			return false
		}
	}
	return true
}

func (p *selectPathBuilder) copyTables() []*siteStickyTable {
	if p.n == 0 {
		return nil
	}
	out := make([]*siteStickyTable, p.n)
	for i := 0; i < p.n; i++ {
		out[i] = p.tableAt(i)
	}
	return out
}

func (p *selectPathBuilder) addTable(t *siteStickyTable) {
	if p == nil || t == nil {
		return
	}
	for i := 0; i < p.n; i++ {
		if p.tableAt(i) == t {
			return
		}
	}
	if p.n < selectPathInlineCap {
		p.inline[p.n] = t
		p.n++
		return
	}
	p.extra = append(p.extra, t)
	p.n++
}

func (p *selectPathBuilder) addSticky(g *DialerGroup, nt *dialer.NetworkType) {
	if p == nil || g == nil || !g.usesSiteSticky() || g.siteSticky == nil {
		return
	}
	p.addTable(g.siteSticky)
}

func (p *selectPathBuilder) setNetwork(nt *dialer.NetworkType) {
	if p == nil {
		return
	}
	p.network = stickyNetworkFromType(nt)
}

func (p *selectPathBuilder) adopt(member dialerGroupMember, sub *selectPathBuilder) {
	if p == nil {
		return
	}
	if p.NestedMember == "" {
		if member.group != nil {
			p.NestedMember = member.group.Name
		} else {
			p.NestedMember = dialerName(member.dialer)
		}
	}
	if sub == nil {
		return
	}
	p.trial = sub.trial
	if sub.network != stickyNetUnset {
		p.network = sub.network
	}
	for i := 0; i < sub.n; i++ {
		p.addTable(sub.tableAt(i))
	}
}

func (p *selectPathBuilder) take(src *selectPathBuilder) {
	if p == nil {
		return
	}
	if src == nil {
		*p = selectPathBuilder{}
		return
	}
	*p = *src
}

func (p *selectPathBuilder) ensureMemo() {
	if p == nil {
		return
	}
	if p.memo == nil {
		p.memo = &nestedSelectMemo{}
	}
}

func childSelectPath(parent *selectPathBuilder) selectPathBuilder {
	var child selectPathBuilder
	if parent != nil {
		child.memo = parent.memo
		child.network = parent.network
	}
	return child
}

func skipCopy(skip map[*dialer.Dialer]struct{}) []*dialer.Dialer {
	if len(skip) == 0 {
		return nil
	}
	members := make([]*dialer.Dialer, 0, len(skip))
	for d := range skip {
		members = append(members, d)
	}
	return members
}

func skipMemoEqual(stored []*dialer.Dialer, skip map[*dialer.Dialer]struct{}) bool {
	if len(stored) != len(skip) {
		return false
	}
	for _, d := range stored {
		if _, ok := skip[d]; !ok {
			return false
		}
	}
	return true
}

func skipSliceEqual(a, b []*dialer.Dialer) bool {
	if len(a) != len(b) {
		return false
	}
	for _, d := range a {
		found := false
		for _, e := range b {
			if d == e {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func nestedMemoKey(g *DialerGroup, networkType *dialer.NetworkType, excluded *dialer.Dialer, site string, strictIpVersion, activateLazy, allowLastResort, applyHoldDown bool) (nestedSelectMemoKey, bool) {
	if g == nil || networkType == nil {
		return nestedSelectMemoKey{}, false
	}
	return nestedSelectMemoKey{
		group:           g,
		network:         *networkType,
		site:            site,
		excluded:        excluded,
		strictIpVersion: strictIpVersion,
		activateLazy:    activateLazy,
		allowLastResort: allowLastResort,
		applyHoldDown:   applyHoldDown,
	}, true
}

func (p *selectPathBuilder) restoreMemoPath(v nestedSelectMemoVal) {
	if p == nil {
		return
	}
	p.trial = v.trial
	p.network = v.selectedNetwork
	p.NestedMember = v.nestedMember
	p.n = v.n
	p.inline = v.inline
	p.extra = v.extra
}

func (p *selectPathBuilder) captureMemo(d *dialer.Dialer, latency time.Duration, network *dialer.NetworkType, stable bool, err error, skip []*dialer.Dialer) nestedSelectMemoVal {
	v := nestedSelectMemoVal{d: d, latency: latency, network: network, stable: stable, err: err, skip: skip}
	if p == nil {
		return v
	}
	v.trial = p.trial
	v.selectedNetwork = p.network
	v.nestedMember = p.NestedMember
	v.n = p.n
	v.inline = p.inline
	v.extra = p.extra
	return v
}

func (m *nestedSelectMemo) get(key nestedSelectMemoKey, skip map[*dialer.Dialer]struct{}) (nestedSelectMemoVal, bool) {
	if m == nil {
		return nestedSelectMemoVal{}, false
	}
	for i := range m.hits {
		if m.hits[i].key == key && skipMemoEqual(m.hits[i].val.skip, skip) {
			return m.hits[i].val, true
		}
	}
	return nestedSelectMemoVal{}, false
}

func (m *nestedSelectMemo) put(key nestedSelectMemoKey, v nestedSelectMemoVal) {
	if m == nil {
		return
	}
	for i := range m.hits {
		if m.hits[i].key == key && skipSliceEqual(m.hits[i].val.skip, v.skip) {
			m.hits[i].val = v
			return
		}
	}
	m.hits = append(m.hits, nestedSelectMemoHit{key: key, val: v})
}

func (g *DialerGroup) now() time.Time {
	if g != nil && g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *DialerGroup) hasConcreteMember(d *dialer.Dialer) bool {
	if g == nil || d == nil {
		return false
	}
	for _, member := range g.nestedConcreteDialers() {
		if member == d {
			return true
		}
	}
	return false
}

func uniqueStickyTables(tables []*siteStickyTable) []*siteStickyTable {
	if len(tables) < 2 {
		return tables
	}
	seen := make(map[*siteStickyTable]struct{}, len(tables))
	out := make([]*siteStickyTable, 0, len(tables))
	for _, table := range tables {
		if table == nil {
			continue
		}
		if _, ok := seen[table]; ok {
			continue
		}
		seen[table] = struct{}{}
		out = append(out, table)
	}
	return out
}

func (g *DialerGroup) collectStickyTablesContaining(d *dialer.Dialer) []*siteStickyTable {
	return uniqueStickyTables(g.collectStickyTablesContainingSeen(d, make(map[*siteStickyTable]struct{})))
}

func (g *DialerGroup) collectStickyTablesOnSelectedPath(d *dialer.Dialer, networkType *dialer.NetworkType) []*siteStickyTable {
	if g == nil {
		return nil
	}
	if g.establishedSnapshot {
		return uniqueStickyTables(g.siteStickyTree)
	}
	var out []*siteStickyTable
	if g.usesSiteSticky() && g.siteSticky != nil && (d == nil || g.hasConcreteMember(d)) {
		out = append(out, g.siteSticky)
	}
	if len(g.nestedMembers) == 0 {
		return uniqueStickyTables(out)
	}
	for _, member := range g.nestedMembersOnExclusivePath(d, networkType) {
		if member.group != nil {
			out = append(out, member.group.collectStickyTablesOnSelectedPath(d, networkType)...)
		}
	}
	return uniqueStickyTables(out)
}

func (g *DialerGroup) collectStickyTablesContainingSeen(d *dialer.Dialer, seen map[*siteStickyTable]struct{}) []*siteStickyTable {
	if g == nil {
		return nil
	}
	if g.establishedSnapshot {
		return uniqueStickyTables(g.siteStickyTree)
	}
	var out []*siteStickyTable
	if g.usesSiteSticky() && g.siteSticky != nil && (d == nil || g.hasConcreteMember(d)) {
		if _, ok := seen[g.siteSticky]; !ok {
			seen[g.siteSticky] = struct{}{}
			out = append(out, g.siteSticky)
		}
	}
	for _, member := range g.nestedMembers {
		if member.group != nil {
			out = append(out, member.group.collectStickyTablesContainingSeen(d, seen)...)
		}
	}
	return out
}

func (t *siteStickyTable) keyFor(net stickyNetwork, site string) stickyKey {
	net = net.normalize()
	var s string
	if !net.isUDP() && t != nil && t.qualityEnforced.Load() {
		s = StickyKey(site)
	} else {
		s = SiteKey(site)
	}
	if s == "" {
		return stickyKey{}
	}
	return stickyKey{net: net, site: s}
}

func (g *DialerGroup) stickyKeyFor(net stickyNetwork, site string) string {
	net = net.normalize()
	if !net.isUDP() && g != nil && g.qualityEnforced() {
		return StickyKey(site)
	}
	return SiteKey(site)
}

func (g *DialerGroup) qualityEnforced() bool {
	return g != nil && g.quality != nil && g.quality.options.Mode == "enforce"
}

func (g *DialerGroup) defaultStickyNetwork() stickyNetwork {
	if g != nil && g.establishedSnapshot {
		return g.snapshotNetwork.normalize()
	}
	return stickyNetTCP4
}

// PinSite records a confirmed first-byte success for this site. The slow
// parameter is retained for call-site compatibility and ignored: origin TTFB
// must never evict a working proxy leaf.
func (g *DialerGroup) PinSite(site string, d *dialer.Dialer, _ bool) {
	if g == nil || d == nil {
		return
	}
	g.pinSiteForStickyNetwork(g.defaultStickyNetwork(), site, d)
}

// PinSiteForNetwork records a confirmed first-byte (or UDP reply) success for
// the exact (L4, IPVersion, site) slot.
func (g *DialerGroup) PinSiteForNetwork(nt *dialer.NetworkType, site string, d *dialer.Dialer) {
	if g == nil || d == nil {
		return
	}
	net := g.defaultStickyNetwork()
	if nt != nil {
		net = stickyNetworkFromType(nt)
	}
	g.pinSiteForStickyNetwork(net, site, d)
}

func (g *DialerGroup) pinSiteForStickyNetwork(net stickyNetwork, site string, d *dialer.Dialer) {
	now := g.now()
	stillMember := g.pinStillMember()
	for _, table := range g.collectStickyTablesContaining(d) {
		table.pin(net, site, d, now, stillMember)
	}
}

// pinStillMember is nil on established-flow snapshots so dwell stays locked
// without retaining every sibling dialer on the compact view.
func (g *DialerGroup) pinStillMember() func(*dialer.Dialer) bool {
	if g == nil || g.establishedSnapshot {
		return nil
	}
	return g.hasConcreteMember
}

// FailSite forgets the pin when this connection failed and hold-downs that
// leaf so the next few requests cannot bounce straight back to it.
func (g *DialerGroup) FailSite(site string, d *dialer.Dialer) {
	if g == nil || d == nil {
		return
	}
	g.failSiteForStickyNetwork(g.defaultStickyNetwork(), site, d)
}

// FailSiteForNetwork forgets the pin and hold-downs d for the exact
// (L4, IPVersion, site) slot.
func (g *DialerGroup) FailSiteForNetwork(nt *dialer.NetworkType, site string, d *dialer.Dialer) {
	if g == nil || d == nil {
		return
	}
	net := g.defaultStickyNetwork()
	if nt != nil {
		net = stickyNetworkFromType(nt)
	}
	g.failSiteForStickyNetwork(net, site, d)
}

func (g *DialerGroup) failSiteForStickyNetwork(net stickyNetwork, site string, d *dialer.Dialer) {
	now := g.now()
	for _, table := range g.collectStickyTablesContaining(d) {
		table.fail(net, site, d, now)
	}
	if g.quality != nil && !net.isUDP() {
		g.quality.onSiteFail(net, g.stickyKeyFor(net, site), d)
	}
}

// FailSitePath is FailSite using the tables and network recorded by the
// original Select. An empty path is a no-op: membership collection would
// hold-down unused sticky siblings that share the failed leaf.
func (g *DialerGroup) FailSitePath(site string, d *dialer.Dialer, path SelectPath) {
	if g == nil || d == nil || !path.HasSiteSticky() {
		return
	}
	net := path.network.normalize()
	now := g.now()
	for _, table := range path.stickyTables() {
		table.fail(net, site, d, now)
	}
	if !net.isUDP() {
		g.notifyQualitySiteFail(path, net, site, d)
	}
}

func (g *DialerGroup) notifyQualitySiteFail(path SelectPath, net stickyNetwork, site string, d *dialer.Dialer) {
	if g == nil || !g.hasQuality {
		return
	}
	if owner := g.qualityOwner(path); owner != nil && owner.quality != nil {
		owner.quality.onSiteFail(net, owner.stickyKeyFor(net, site), d)
	}
}

func (t *siteStickyTable) pin(net stickyNetwork, site string, d *dialer.Dialer, now time.Time, stillMember func(*dialer.Dialer) bool) {
	if t == nil || d == nil {
		return
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return
	}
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
	defer func() {
		t.syncBlockingKeyLocked(key, t.entries[key], now)
		notify = t.finishMutationLocked()
	}()
	entry := t.lookupLocked(key, now)
	if entry == nil {
		t.evictLocked(now)
		entry = &siteStickyEntry{holdDownUntil: make(map[*dialer.Dialer]time.Time), touchedAt: now}
		t.entries[key] = entry
	}
	defer t.touchLocked(key, entry)
	entry.touchedAt = now
	if until, ok := entry.holdDownUntil[d]; ok && now.Before(until) && entry.leaf != nil && entry.leaf != d {
		return
	}
	if entry.leaf != nil && entry.leaf != d {
		dwellLocked := (stillMember == nil || stillMember(entry.leaf)) && now.Before(entry.pinnedAt.Add(siteStickyMinDwell))
		if dwellLocked {
			return
		}
		entry.holdDown(entry.leaf, now)
		// Failure-driven migration replaced the pinned leaf; release any
		// in-flight trial aimed from the old stable leaf.
		t.clearTrialLocked(entry)
	}
	same := entry.leaf == d
	entry.leaf = d
	entry.lastSuccess = now
	if !same {
		entry.pinnedAt = now
		entry.nextTrialAt = now.Add(siteStickyFallbackRecoverAfter)
		entry.trialFailures = 0
		entry.trialTarget = nil
	}
	// When same == true we intentionally do NOT touch entry.trial so
	// concurrent normal connections never clobber an in-flight canary trial.
}

// setQualityPin writes a pin chosen by the enforced qualityRuntime directly
// into the unified table so Admin API, ClearSiteSticky, and KernelFastPathDirect
// always share a single source of truth.
func (t *siteStickyTable) setQualityPin(net stickyNetwork, hostKey string, d *dialer.Dialer, now time.Time) {
	if t == nil || d == nil || hostKey == "" {
		return
	}
	key := stickyKey{net: net.normalize(), site: hostKey}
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
	defer func() {
		t.syncBlockingKeyLocked(key, t.entries[key], now)
		notify = t.finishMutationLocked()
	}()
	entry := t.lookupLocked(key, now)
	if entry == nil {
		t.evictLocked(now)
		entry = &siteStickyEntry{holdDownUntil: make(map[*dialer.Dialer]time.Time), touchedAt: now}
		t.entries[key] = entry
	}
	defer t.touchLocked(key, entry)
	entry.touchedAt = now
	entry.lastSuccess = now
	if entry.leaf != d {
		entry.leaf = d
		entry.pinnedAt = now
		entry.nextTrialAt = now.Add(siteStickyFallbackRecoverAfter)
		entry.trialFailures = 0
		entry.trialTarget = nil
		t.clearTrialLocked(entry)
	}
}

func (t *siteStickyTable) fail(net stickyNetwork, site string, d *dialer.Dialer, now time.Time) {
	if t == nil || d == nil {
		return
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return
	}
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
	defer func() {
		t.syncBlockingKeyLocked(key, t.entries[key], now)
		notify = t.finishMutationLocked()
	}()
	entry := t.lookupLocked(key, now)
	if entry == nil {
		t.evictLocked(now)
		entry = &siteStickyEntry{holdDownUntil: make(map[*dialer.Dialer]time.Time), touchedAt: now}
		t.entries[key] = entry
	}
	defer t.touchLocked(key, entry)
	entry.touchedAt = now
	entry.holdDown(d, now)
	if entry.leaf == d {
		entry.leaf = nil
		t.clearTrialLocked(entry)
	} else if entry.trial != nil && entry.trial.candidate == d {
		t.failTrialLocked(entry, entry.trial, now, "candidate_failed")
	}
}

func (e *siteStickyEntry) holdDown(d *dialer.Dialer, now time.Time) {
	if e == nil || d == nil {
		return
	}
	if e.holdDownUntil == nil {
		e.holdDownUntil = make(map[*dialer.Dialer]time.Time)
	}
	e.holdDownUntil[d] = now.Add(siteStickyHoldDown)
}

func (e *siteStickyEntry) activityStamp() time.Time {
	if e == nil {
		return time.Time{}
	}
	stamp := e.lastSuccess
	if e.pinnedAt.After(stamp) {
		stamp = e.pinnedAt
	}
	if e.touchedAt.After(stamp) {
		stamp = e.touchedAt
	}
	return stamp
}

func (e *siteStickyEntry) hasActiveHoldDown(now time.Time) bool {
	if e == nil {
		return false
	}
	for _, until := range e.holdDownUntil {
		if now.Before(until) {
			return true
		}
	}
	return false
}

// blocksKernelDirect reports whether a site entry currently overrides a
// DIRECT primary leaf—either via an active non-DIRECT pin or an active
// hold-down against builtin DIRECT.
func (e *siteStickyEntry) blocksKernelDirect(now time.Time) bool {
	if e == nil {
		return false
	}
	if e.leaf != nil && !isBuiltinDirectDialer(e.leaf) {
		return true
	}
	for d, until := range e.holdDownUntil {
		if now.Before(until) && isBuiltinDirectDialer(d) {
			return true
		}
	}
	return false
}

func (t *siteStickyTable) syncBlockingKeyLocked(key stickyKey, entry *siteStickyEntry, now time.Time) {
	if t == nil || t.detached || key.site == "" {
		return
	}
	idx := key.net.index()
	if entry != nil && entry.blocksKernelDirect(now) {
		if t.blockingKeys[idx] == nil {
			t.blockingKeys[idx] = make(map[stickyKey]struct{})
		}
		t.blockingKeys[idx][key] = struct{}{}
		return
	}
	if t.blockingKeys[idx] != nil {
		delete(t.blockingKeys[idx], key)
	}
}

func (t *siteStickyTable) finishMutationLocked() func() {
	if t == nil || t.detached {
		return nil
	}
	changed := false
	for i := range t.blockingKeys {
		nowBlocked := len(t.blockingKeys[i]) > 0
		if nowBlocked != t.kernelDirectBlocked[i] {
			t.kernelDirectBlocked[i] = nowBlocked
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return t.onKernelDirect
}

func (t *siteStickyTable) hasBlockingKernelDirectEntry(nt *dialer.NetworkType, now time.Time) bool {
	if t == nil {
		return false
	}
	idx := stickyNetworkFromType(nt).index()
	t.mu.Lock()
	if t.detached || len(t.blockingKeys[idx]) == 0 {
		t.kernelDirectBlocked[idx] = false
		t.mu.Unlock()
		return false
	}
	for key := range t.blockingKeys[idx] {
		entry := t.lookupLocked(key, now)
		if entry != nil && entry.blocksKernelDirect(now) {
			t.kernelDirectBlocked[idx] = true
			t.mu.Unlock()
			return true
		}
		delete(t.blockingKeys[idx], key)
	}
	t.kernelDirectBlocked[idx] = false
	t.mu.Unlock()
	return false
}

func (t *siteStickyTable) clearTrialLocked(entry *siteStickyEntry) {
	if entry == nil || entry.trial == nil {
		return
	}
	entry.trial = nil
	if t.activeTrials > 0 {
		t.activeTrials--
	}
}

func (t *siteStickyTable) lookupLocked(key stickyKey, now time.Time) *siteStickyEntry {
	if t == nil || t.detached || t.entries == nil || key.site == "" {
		return nil
	}
	entry := t.entries[key]
	if entry == nil {
		return nil
	}
	if r := entry.trial; r != nil && !now.Before(r.deadline) {
		t.failTrialLocked(entry, r, now, "expired")
	}
	stamp := entry.activityStamp()
	if !stamp.IsZero() && now.Sub(stamp) > siteStickyTTL && !entry.hasActiveHoldDown(now) {
		t.removeLocked(key)
		return nil
	}
	for d, until := range entry.holdDownUntil {
		if !now.Before(until) {
			delete(entry.holdDownUntil, d)
		}
	}
	if entry.leaf == nil && len(entry.holdDownUntil) == 0 {
		t.removeLocked(key)
		return nil
	}
	t.touchLocked(key, entry)
	return entry
}

func (t *siteStickyTable) unlinkLocked(entry *siteStickyEntry) {
	if entry == nil || entry.lru == nil {
		return
	}
	if entry.live && t.liveLRU != nil {
		t.liveLRU.Remove(entry.lru)
	} else if !entry.live && t.deadLRU != nil {
		t.deadLRU.Remove(entry.lru)
	}
	entry.lru = nil
}

func (t *siteStickyTable) removeLocked(key stickyKey) {
	entry := t.entries[key]
	if entry != nil {
		t.clearTrialLocked(entry)
		t.unlinkLocked(entry)
	}
	delete(t.entries, key)
	idx := key.net.index()
	if t.blockingKeys[idx] != nil {
		delete(t.blockingKeys[idx], key)
	}
}

func (t *siteStickyTable) touchLocked(key stickyKey, entry *siteStickyEntry) {
	if t == nil || entry == nil || key.site == "" {
		return
	}
	live := entry.leaf != nil
	if t.liveLRU == nil {
		t.liveLRU = list.New()
	}
	if t.deadLRU == nil {
		t.deadLRU = list.New()
	}
	if entry.lru != nil && entry.live == live {
		if live {
			t.liveLRU.MoveToFront(entry.lru)
		} else {
			t.deadLRU.MoveToFront(entry.lru)
		}
		return
	}
	t.unlinkLocked(entry)
	entry.live = live
	if live {
		entry.lru = t.liveLRU.PushFront(key)
		return
	}
	entry.lru = t.deadLRU.PushFront(key)
}

func (t *siteStickyTable) evictLocked(now time.Time) {
	if t == nil || len(t.entries) < siteStickyMaxEntries {
		return
	}
	if t.deadLRU != nil {
		if back := t.deadLRU.Back(); back != nil {
			t.removeLocked(back.Value.(stickyKey))
			return
		}
	}
	if t.liveLRU != nil {
		if back := t.liveLRU.Back(); back != nil {
			t.removeLocked(back.Value.(stickyKey))
		}
	}
}

func (t *siteStickyTable) hit(net stickyNetwork, site string, excluded *dialer.Dialer, now time.Time, admit func(*dialer.Dialer) bool, member func(*dialer.Dialer) bool) (d *dialer.Dialer, extraExclude *dialer.Dialer, hit bool) {
	if t == nil {
		return nil, nil, false
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return nil, nil, false
	}
	var notify func()
	t.mu.Lock()
	defer func() {
		t.mu.Unlock()
		if notify != nil {
			notify()
		}
	}()
	if t.detached {
		return nil, nil, false
	}
	defer func() {
		t.syncBlockingKeyLocked(key, t.entries[key], now)
		notify = t.finishMutationLocked()
	}()
	entry := t.lookupLocked(key, now)
	if entry == nil || entry.leaf == nil {
		return nil, t.holdDownExcludeLocked(entry, excluded, now), false
	}
	if member != nil && !member(entry.leaf) {
		entry.leaf = nil
		t.clearTrialLocked(entry)
		t.touchLocked(key, entry)
		return nil, nil, false
	}
	if entry.leaf == excluded {
		return nil, nil, false
	}
	if admit != nil && !admit(entry.leaf) {
		entry.holdDown(entry.leaf, now)
		failed := entry.leaf
		entry.leaf = nil
		t.clearTrialLocked(entry)
		t.touchLocked(key, entry)
		return nil, failed, false
	}
	return entry.leaf, nil, true
}

func (t *siteStickyTable) holdDownActive(net stickyNetwork, site string, d *dialer.Dialer, now time.Time) bool {
	if t == nil || d == nil {
		return false
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.lookupLocked(key, now)
	if entry == nil {
		return false
	}
	until, ok := entry.holdDownUntil[d]
	return ok && now.Before(until)
}

func (t *siteStickyTable) holdDownSet(net stickyNetwork, site string, now time.Time) map[*dialer.Dialer]struct{} {
	if t == nil {
		return nil
	}
	key := t.keyFor(net, site)
	if key.site == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.lookupLocked(key, now)
	if entry == nil || len(entry.holdDownUntil) == 0 {
		return nil
	}
	out := make(map[*dialer.Dialer]struct{}, len(entry.holdDownUntil))
	for d, until := range entry.holdDownUntil {
		if d != nil && now.Before(until) {
			out[d] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (t *siteStickyTable) holdDownExcludeLocked(entry *siteStickyEntry, excluded *dialer.Dialer, now time.Time) *dialer.Dialer {
	if entry == nil {
		return nil
	}
	var newest *dialer.Dialer
	var newestUntil time.Time
	for d, until := range entry.holdDownUntil {
		if d == nil || d == excluded || !now.Before(until) {
			continue
		}
		if newest == nil || until.After(newestUntil) {
			newest = d
			newestUntil = until
		}
	}
	return newest
}

func (g *DialerGroup) stickyOverride(site string, networkType *dialer.NetworkType, excluded *dialer.Dialer, path *selectPathBuilder) (d *dialer.Dialer, extraExclude *dialer.Dialer, hit bool) {
	if g == nil || !g.usesSiteSticky() || g.siteSticky == nil {
		return nil, nil, false
	}
	net := stickyNetworkFromType(networkType)
	table := g.siteSticky
	if table.qualityEnforced.Load() && !net.isUDP() && StickyKey(site) != "" {
		return nil, nil, false
	}
	now := g.now()
	policy := g.GetSelectionPolicy()
	admit := func(leaf *dialer.Dialer) bool {
		if policy == consts.DialerSelectionPolicy_Fallback {
			return g.leafSelectableFallback(leaf, networkType)
		}
		return g.leafSelectable(leaf, networkType)
	}
	d, extraExclude, hit = table.hit(net, site, excluded, now, admit, g.hasConcreteMember)
	if !hit {
		return d, extraExclude, false
	}
	path.network = net
	if candidate, kind, candNet := g.stickyTrialCandidate(net, policy, site, d, networkType, excluded, now); candidate != nil {
		if trial := table.startTrial(net, site, d, candidate, kind, now, candNet, g.nowFn); trial != nil {
			path.trial = trial
			return candidate, extraExclude, true
		}
	}
	return d, extraExclude, true
}

func (g *DialerGroup) stickyTrialCandidate(net stickyNetwork, policy consts.DialerSelectionPolicy, site string, pin *dialer.Dialer, networkType *dialer.NetworkType, excluded *dialer.Dialer, now time.Time) (*dialer.Dialer, trialKind, *dialer.NetworkType) {
	if g == nil || pin == nil || networkType == nil {
		return nil, 0, nil
	}
	switch policy {
	case consts.DialerSelectionPolicy_Fallback:
		eligible, backedOffTarget := g.siteSticky.trialEligible(net, site, pin, now, siteStickyFallbackRecoverAfter)
		if !eligible {
			return nil, 0, nil
		}
		skip := mergeDialerSkip(excluded, g.siteHoldDownSet(site, networkType))
		preferred, _, prefNT, err := g.selectFallbackCandidate(networkType, skip)
		if err != nil || preferred == nil || preferred == pin {
			return nil, 0, nil
		}
		if backedOffTarget != nil && preferred == backedOffTarget {
			return nil, 0, nil
		}
		if prefNT == nil {
			prefNT = networkType
		}
		if g.nestedLeafFallbackAdmission(preferred, prefNT) != dialer.AdmissionAlive {
			return nil, 0, nil
		}
		if g.fallbackRank(preferred) >= g.fallbackRank(pin) {
			return nil, 0, nil
		}
		return preferred, trialKindFallbackRecovery, preferAlternateSelectionNetworkType(preferred, prefNT)

	case consts.DialerSelectionPolicy_UrlTest:
		eligible, backedOffTarget := g.siteSticky.trialEligible(net, site, pin, now, siteStickyUrlTestRefreshAfter)
		if !eligible {
			return nil, 0, nil
		}
		skip := mergeDialerSkip(excluded, g.siteHoldDownSet(site, networkType))
		best, bestLat, bestNT, pinnedLat, ok := g.urlTestRefreshComparison(networkType, pin, skip)
		if !ok || best == nil || best == pin {
			g.siteSticky.deferRefreshCheck(net, site, pin, now, now.Add(siteStickyUrlTestRecheck))
			return nil, 0, nil
		}
		if backedOffTarget != nil && best == backedOffTarget {
			return nil, 0, nil
		}
		if bestNT == nil {
			bestNT = networkType
		}
		pinnedAdm := g.nestedLeafAdmission(pin, networkType)
		bestAdm := g.nestedLeafAdmission(best, bestNT)
		margin := max(g.checkTolerance, siteStickyUrlTestMinMargin)
		shouldRefresh := bestAdm == dialer.AdmissionAlive &&
			(pinnedAdm == dialer.AdmissionDegraded || (pinnedLat > 0 && bestLat > 0 && pinnedLat-bestLat > margin))
		if !shouldRefresh {
			g.siteSticky.deferRefreshCheck(net, site, pin, now, now.Add(siteStickyUrlTestRecheck))
			return nil, 0, nil
		}
		return best, trialKindUrlTestRefresh, preferAlternateSelectionNetworkType(best, bestNT)

	default:
		return nil, 0, nil
	}
}

func (g *DialerGroup) selectFallbackCandidate(networkType *dialer.NetworkType, skip map[*dialer.Dialer]struct{}) (*dialer.Dialer, time.Duration, *dialer.NetworkType, error) {
	if len(g.nestedMembers) == 0 {
		d, lat, nt, _, err := g.selectFirstAdmitted(networkType, g.currentSelectionState(), skip, true)
		return d, lat, nt, err
	}
	var scratch selectPathBuilder
	d, lat, nt, _, err := g.selectNested(networkType, g.currentSelectionState().policy, skip, true, "", false, &scratch)
	scratch.abandonRecovery()
	return d, lat, nt, err
}

func (g *DialerGroup) urlTestRefreshComparison(networkType *dialer.NetworkType, pin *dialer.Dialer, skip map[*dialer.Dialer]struct{}) (best *dialer.Dialer, bestLat time.Duration, bestNT *dialer.NetworkType, pinnedLat time.Duration, ok bool) {
	if len(g.nestedMembers) == 0 {
		state := g.currentSelectionState()
		networkTypes, count := g.selectionNetworkTypes(networkType, state.policy)
		for i := range count {
			a := state.aliveDialerSets[networkTypes[i].Index()]
			if a == nil {
				continue
			}
			d, lat := a.PeekMinLatencySkipping(skip)
			if d == nil {
				continue
			}
			pLat := a.SortingLatency(pin)
			if pLat >= dialer.Timeout {
				pLat = 0
			}
			if lat >= dialer.Timeout {
				lat = 0
			}
			return d, lat, preferAlternateSelectionNetworkType(d, &networkTypes[i]), pLat, true
		}
		return nil, 0, nil, 0, false
	}
	var scratch selectPathBuilder
	d, lat, nt, _, err := g.selectNested(networkType, g.currentSelectionState().policy, skip, false, "", false, &scratch)
	scratch.abandonRecovery()
	if err != nil || d == nil {
		return nil, 0, nil, 0, false
	}
	var pLat time.Duration
	if view := g.parentHealthViewForConcrete(pin); view != nil {
		set := g.MustGetAliveDialerSet(networkType)
		if set != nil {
			pLat = set.SortingLatency(view)
		}
	} else if nt != nil {
		set := g.MustGetAliveDialerSet(nt)
		if set != nil {
			pLat = set.SortingLatency(pin)
		}
	}
	if errors.Is(err, ErrNoAliveDialer) {
		return nil, 0, nil, 0, false
	}
	if pLat >= dialer.Timeout {
		pLat = 0
	}
	if lat >= dialer.Timeout {
		lat = 0
	}
	return d, lat, nt, pLat, true
}

func (g *DialerGroup) fallbackRank(d *dialer.Dialer) int {
	if g == nil || d == nil {
		return 1 << 30
	}
	for i, member := range g.nestedConcreteDialers() {
		if member == d {
			return i
		}
	}
	return 1 << 30
}

func (g *DialerGroup) leafSelectable(d *dialer.Dialer, networkType *dialer.NetworkType) bool {
	if g == nil || d == nil || networkType == nil {
		return false
	}
	if d.AdmissionState(networkType) == dialer.AdmissionDead {
		return false
	}
	return g.leafInAliveSet(d, networkType)
}

func (g *DialerGroup) leafSelectableFallback(d *dialer.Dialer, networkType *dialer.NetworkType) bool {
	if g == nil || d == nil || networkType == nil {
		return false
	}
	if d.FallbackAdmission(networkType) == dialer.AdmissionDead {
		return false
	}
	return g.leafInAliveSet(d, networkType)
}

func (g *DialerGroup) leafInAliveSet(d *dialer.Dialer, networkType *dialer.NetworkType) bool {
	set := g.MustGetAliveDialerSet(networkType)
	admitted := d
	if view := g.parentHealthViewForConcrete(d); view != nil {
		admitted = view
	}
	if set != nil {
		return set.IsAlive(admitted)
	}
	return admitted.MustGetAlive(networkType)
}

func (g *DialerGroup) siteHoldDownActive(site string, d *dialer.Dialer) bool {
	if g == nil || g.siteSticky == nil || !g.usesSiteSticky() {
		return false
	}
	return g.siteSticky.holdDownActive(g.defaultStickyNetwork(), site, d, g.now())
}

func (g *DialerGroup) siteHoldDownSet(site string, networks ...*dialer.NetworkType) map[*dialer.Dialer]struct{} {
	if g == nil || g.siteSticky == nil || !g.usesSiteSticky() {
		return nil
	}
	var nt *dialer.NetworkType
	if len(networks) > 0 {
		nt = networks[0]
	}
	return g.siteSticky.holdDownSet(stickyNetworkFromType(nt), site, g.now())
}

// SiteStickyEntrySnapshot describes one active site-to-leaf pin for the admin API.
type SiteStickyEntrySnapshot struct {
	Site           string   `json:"site"`
	Network        string   `json:"network"`
	Leaf           string   `json:"leaf"`
	PinnedAt       string   `json:"pinned_at,omitempty"`
	LastSuccess    string   `json:"last_success,omitempty"`
	TouchedAt      string   `json:"touched_at,omitempty"`
	HoldDownLeaves []string `json:"hold_down_leaves,omitempty"`
	NextRecoveryAt string   `json:"next_recovery_at,omitempty"`
}

func formatStickyTime(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339)
}

func (e *siteStickyEntry) isExpiredAt(now time.Time) bool {
	if e == nil {
		return true
	}
	stamp := e.activityStamp()
	return !stamp.IsZero() && now.Sub(stamp) > siteStickyTTL && !e.hasActiveHoldDown(now)
}

func (t *siteStickyTable) liveCount(now time.Time) int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached || len(t.entries) == 0 {
		return 0
	}
	count := 0
	for _, entry := range t.entries {
		if entry == nil || entry.leaf == nil || entry.isExpiredAt(now) {
			continue
		}
		count++
	}
	return count
}

type stickySnapshotItem struct {
	snap  SiteStickyEntrySnapshot
	stamp time.Time
}

func (t *siteStickyTable) appendSnapshot(dst []stickySnapshotItem, netFilter, query string, now time.Time) ([]stickySnapshotItem, int) {
	if t == nil {
		return dst, 0
	}
	q := strings.ToLower(strings.TrimSpace(query))

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.detached || len(t.entries) == 0 {
		return dst, 0
	}

	matched := 0
	for key, entry := range t.entries {
		if !key.net.matchesFilter(netFilter) {
			continue
		}
		if entry == nil || entry.leaf == nil || entry.isExpiredAt(now) {
			continue
		}
		leaf := dialerName(entry.leaf)
		if leaf == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(key.site), q) && !strings.Contains(strings.ToLower(leaf), q) {
			continue
		}
		var holdDown []string
		for d, until := range entry.holdDownUntil {
			if d != nil && now.Before(until) {
				if name := dialerName(d); name != "" {
					holdDown = append(holdDown, name)
				}
			}
		}
		if len(holdDown) > 1 {
			sort.Strings(holdDown)
		}
		matched++
		dst = append(dst, stickySnapshotItem{
			snap: SiteStickyEntrySnapshot{
				Site:           key.site,
				Network:        key.net.String(),
				Leaf:           leaf,
				PinnedAt:       formatStickyTime(entry.pinnedAt),
				LastSuccess:    formatStickyTime(entry.lastSuccess),
				TouchedAt:      formatStickyTime(entry.touchedAt),
				HoldDownLeaves: holdDown,
				NextRecoveryAt: formatStickyTime(entry.nextTrialAt),
			},
			stamp: entry.activityStamp(),
		})
	}
	return dst, matched
}

func (t *siteStickyTable) clearSite(netFilter, site string, now time.Time) int {
	if t == nil {
		return 0
	}
	trimmed := strings.TrimSpace(site)
	if trimmed == "" {
		return 0
	}
	var candidates [2]string
	candCount := 0
	addCandidate := func(s string) {
		if s == "" {
			return
		}
		for i := 0; i < candCount; i++ {
			if candidates[i] == s {
				return
			}
		}
		if candCount < len(candidates) {
			candidates[candCount] = s
			candCount++
		}
	}
	addCandidate(SiteKey(trimmed))
	addCandidate(StickyKey(trimmed))

	var notify func()
	clearedLive := 0
	mutated := false
	t.mu.Lock()
	if !t.detached && len(t.entries) > 0 {
		for _, net := range [4]stickyNetwork{stickyNetTCP4, stickyNetTCP6, stickyNetUDP4, stickyNetUDP6} {
			if !net.matchesFilter(netFilter) {
				continue
			}
			for i := 0; i < candCount; i++ {
				k := stickyKey{net: net, site: candidates[i]}
				if entry, ok := t.entries[k]; ok {
					if entry != nil && entry.leaf != nil && !entry.isExpiredAt(now) {
						clearedLive++
					}
					t.removeLocked(k)
					t.syncBlockingKeyLocked(k, nil, now)
					mutated = true
				}
			}
			kRaw := stickyKey{net: net, site: trimmed}
			if entry, ok := t.entries[kRaw]; ok {
				if entry != nil && entry.leaf != nil && !entry.isExpiredAt(now) {
					clearedLive++
				}
				t.removeLocked(kRaw)
				t.syncBlockingKeyLocked(kRaw, nil, now)
				mutated = true
			}
		}
		if mutated {
			notify = t.finishMutationLocked()
		}
	}
	t.mu.Unlock()
	if notify != nil {
		notify()
	}
	return clearedLive
}

func (t *siteStickyTable) clearAll(netFilter string, now time.Time) int {
	if t == nil {
		return 0
	}
	var notify func()
	cleared := 0
	t.mu.Lock()
	if !t.detached && len(t.entries) > 0 {
		if netFilter == "" {
			for _, entry := range t.entries {
				if entry != nil && entry.leaf != nil && !entry.isExpiredAt(now) {
					cleared++
				}
			}
			t.entries = make(map[stickyKey]*siteStickyEntry)
			for i := range t.blockingKeys {
				t.blockingKeys[i] = nil
			}
			t.activeTrials = 0
			t.liveLRU = list.New()
			t.deadLRU = list.New()
			notify = t.finishMutationLocked()
		} else {
			mutated := false
			for key, entry := range t.entries {
				if !key.net.matchesFilter(netFilter) {
					continue
				}
				if entry != nil && entry.leaf != nil && !entry.isExpiredAt(now) {
					cleared++
				}
				t.removeLocked(key)
				t.syncBlockingKeyLocked(key, nil, now)
				mutated = true
			}
			if mutated {
				notify = t.finishMutationLocked()
			}
		}
	}
	t.mu.Unlock()
	if notify != nil {
		notify()
	}
	return cleared
}

// StickyCount returns the total number of active site pins on this group
// across TCP4, TCP6, UDP4, and UDP6.
func (g *DialerGroup) StickyCount() int {
	if g == nil || !g.usesSiteSticky() {
		return 0
	}
	return g.siteSticky.liveCount(g.now())
}

// SnapshotSiteSticky lists active site pins matching network ("", "tcp", "udp",
// "tcp4", "tcp6", "udp4", or "udp6") and query.
func (g *DialerGroup) SnapshotSiteSticky(network, query string, limit int) ([]SiteStickyEntrySnapshot, int) {
	if g == nil || !g.usesSiteSticky() {
		return []SiteStickyEntrySnapshot{}, 0
	}
	now := g.now()
	netFilter := strings.ToLower(strings.TrimSpace(network))
	var items []stickySnapshotItem
	items, total := g.siteSticky.appendSnapshot(items, netFilter, query, now)
	sort.Slice(items, func(i, j int) bool {
		if !items[i].stamp.Equal(items[j].stamp) {
			return items[i].stamp.After(items[j].stamp)
		}
		if items[i].snap.Site != items[j].snap.Site {
			return items[i].snap.Site < items[j].snap.Site
		}
		return items[i].snap.Network < items[j].snap.Network
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	combined := make([]SiteStickyEntrySnapshot, len(items))
	for i, item := range items {
		combined[i] = item.snap
	}
	return combined, total
}

// ClearSiteSticky clears either a single site (when site != "") or all site pins
// matching network ("", "tcp", "udp", "tcp4", "tcp6", "udp4", or "udp6").
func (g *DialerGroup) ClearSiteSticky(site, network string) int {
	if g == nil || !g.usesSiteSticky() {
		return 0
	}
	now := g.now()
	netFilter := strings.ToLower(strings.TrimSpace(network))
	site = strings.TrimSpace(site)
	var cleared int
	if site == "" {
		cleared = g.siteSticky.clearAll(netFilter, now)
	} else {
		cleared = g.siteSticky.clearSite(netFilter, site, now)
	}
	if g.quality != nil {
		g.quality.resetForClear(site, netFilter)
	}
	return cleared
}
