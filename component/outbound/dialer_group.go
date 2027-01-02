/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/sirupsen/logrus"
)

var ErrNoAliveDialer = fmt.Errorf("no alive dialer")

func dialerSkipped(d *dialer.Dialer, skip map[*dialer.Dialer]struct{}) bool {
	if d == nil {
		return true
	}
	if len(skip) == 0 {
		return false
	}
	_, ok := skip[d]
	return ok
}

func mergeDialerSkip(excluded *dialer.Dialer, skip map[*dialer.Dialer]struct{}) map[*dialer.Dialer]struct{} {
	if excluded == nil {
		return skip
	}
	if len(skip) == 0 {
		return map[*dialer.Dialer]struct{}{excluded: {}}
	}
	if _, ok := skip[excluded]; ok {
		return skip
	}
	out := make(map[*dialer.Dialer]struct{}, len(skip)+1)
	for d := range skip {
		out[d] = struct{}{}
	}
	out[excluded] = struct{}{}
	return out
}

func mergeSkipMaps(a, b map[*dialer.Dialer]struct{}) map[*dialer.Dialer]struct{} {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[*dialer.Dialer]struct{}, len(a)+len(b))
	for d := range a {
		out[d] = struct{}{}
	}
	for d := range b {
		out[d] = struct{}{}
	}
	return out
}

func skipBeyondExcluded(skip map[*dialer.Dialer]struct{}, excluded *dialer.Dialer) bool {
	switch len(skip) {
	case 0:
		return false
	case 1:
		if excluded == nil {
			return true
		}
		_, ok := skip[excluded]
		return !ok
	default:
		return true
	}
}

type DialerGroup struct {
	quality    *qualityRuntime
	hasQuality bool
	netproxy.Dialer

	log              *logrus.Logger
	Name             string
	IsolateTransport bool

	Dialers []*dialer.Dialer

	// nestedMembers is nil for the established flat fast path. When populated,
	// selection preserves each child group's own policy instead of treating its
	// leaf dialers as ordinary parent members.
	nestedMembers []dialerGroupMember
	// concreteDialers are the dialers returned by nested selection. They remain
	// distinct from Dialers when this group has a parent health view.
	concreteDialers []*dialer.Dialer
	// parentHealthViews maps concrete nested leaves to this group's private
	// health-check dialers. The clones let a parent apply its own check option
	// without changing a child's health state or check lifecycle.
	parentHealthViews map[*dialer.Dialer]*dialer.Dialer
	// skipAdmissionFallback is set when a nested health layer omitted
	// REJECT/block from Dialers so probes cannot mark the fallback dead.
	// Userspace can still select that member; BPF connectivity must stay
	// alive so new connections reach it.
	skipAdmissionFallback bool

	selectionState   atomic.Pointer[dialerGroupSelectionState]
	selectionStateMu sync.Mutex
	// kernelAliveMu serializes BPF connectivity publishes so a stale
	// SetSelectionPolicy republish or health callback cannot overwrite a
	// newer policy's live KernelOutboundAlive result.
	kernelAliveMu sync.Mutex
	// kernelAliveEpoch increments with each policy store. Publishers that
	// observed an older epoch drop their write after waiting for the mutex.
	kernelAliveEpoch atomic.Uint64
	// kernelAliveDependents are nested parents that must republish their
	// outbound_connectivity_map slot when this group's selected leaf changes.
	kernelAliveDependentsMu sync.Mutex
	kernelAliveDependents   []*DialerGroup
	lazyCheckOnce           sync.Once
	closeOnce               sync.Once

	dialersAnnotations  []*dialer.Annotation
	checkTolerance      time.Duration
	aliveChangeCallback func(alive bool, networkType *dialer.NetworkType, isInit bool)
	userAliveCallback   func(alive bool, networkType *dialer.NetworkType, isInit bool)
	healthCheckEnabled  bool
	lazyCheck           bool

	resuscitateLastTime atomic.Int64
	noAliveLogLastTimes [8]atomic.Int64

	cachedMinCheckInterval time.Duration

	// siteSticky is userspace-only per-site memory for fallback/url_test.
	// Snapshots share the table so first-byte pin still lands on the live map
	// without retaining the full group on established flows.
	siteSticky      *siteStickyTable
	siteStickyTree  []*siteStickyTable
	snapshotNetwork stickyNetwork
	// establishedSnapshot is set on SnapshotForEstablishedFlow views so Close
	// does not detach the live sticky table, and PinSite uses siteStickyTree
	// even when that slice is empty (no sticky on the recorded path).
	establishedSnapshot bool
	nowFn               func() time.Time
	internMu            sync.RWMutex
	internedSelectPaths []*internedSelectPath
	internedByLastTable map[*siteStickyTable][]*internedSelectPath

	// nestedIncumbent is the last nested min/url_test leaf actually returned
	// for each health domain. Flattened AliveDialerSet minima can be unused
	// siblings inside a fixed/select child and must not steal hysteresis.
	nestedIncumbent [8]atomic.Pointer[dialer.Dialer]

	fallbackDirectGen       atomic.Uint64
	degradedDirect          atomic.Bool
	fallbackDirectRecoverMu sync.Mutex
	onFallbackDirectRecover func(gen uint64)
}

type dialerGroupSelectionState struct {
	policy          DialerSelectionPolicy
	aliveDialerSets [8]*dialer.AliveDialerSet
}

// ReloadSelectionFallback records the candidate selected by a fresh group
// before reload health inheritance applies the previous generation's state.
type ReloadSelectionFallback [8]*dialer.Dialer

// NestedDialerGroupMember is one ordered member of a nested group. Exactly one
// of Dialer or Group must be set. Annotations apply only to direct dialers.
type NestedDialerGroupMember struct {
	Dialer     *dialer.Dialer
	Group      *DialerGroup
	Annotation *dialer.Annotation
}

type dialerGroupMember struct {
	dialer     *dialer.Dialer
	group      *DialerGroup
	annotation *dialer.Annotation
}

// DialerGroupRuntimeOptions carries group-level health behavior that is not a
// dialer option. HealthCheckEnabled is needed for fixed Mihomo select groups
// that set tcp_check_url / check_interval / similar probe knobs. Lazy only
// defers those checks until the group participates in a real selection; it
// must not invent a second probe layer on its own.
type DialerGroupRuntimeOptions struct {
	Quality            QualityOptions
	IsolateTransport   bool
	HealthCheckEnabled bool
	Lazy               bool
	HealthDialers      *HealthDialerCache
}

func NewDialerGroup(
	option *dialer.GlobalOption,
	name string,
	dialers []*dialer.Dialer,
	dialersAnnotations []*dialer.Annotation,
	p DialerSelectionPolicy,
	aliveChangeCallback func(alive bool, networkType *dialer.NetworkType, isInit bool),
) *DialerGroup {
	return NewDialerGroupWithRuntimeOptions(
		option,
		name,
		dialers,
		dialersAnnotations,
		p,
		aliveChangeCallback,
		DialerGroupRuntimeOptions{},
	)
}

func NewDialerGroupWithRuntimeOptions(
	option *dialer.GlobalOption,
	name string,
	dialers []*dialer.Dialer,
	dialersAnnotations []*dialer.Annotation,
	p DialerSelectionPolicy,
	aliveChangeCallback func(alive bool, networkType *dialer.NetworkType, isInit bool),
	runtimeOptions DialerGroupRuntimeOptions,
) *DialerGroup {
	log := option.Log

	group := &DialerGroup{
		log:                log,
		Name:               name,
		IsolateTransport:   runtimeOptions.IsolateTransport,
		Dialers:            dialers,
		dialersAnnotations: dialersAnnotations,
		checkTolerance:     option.CheckTolerance,
		healthCheckEnabled: runtimeOptions.HealthCheckEnabled,
		lazyCheck:          runtimeOptions.Lazy,
		siteSticky:         newSiteStickyTable(),
	}
	group.fallbackDirectGen.Store(1)
	groupWeak := weak.Make(group)
	notifyKernelDirect := func() {
		if owner := groupWeak.Value(); owner != nil {
			owner.republishKernelAlive()
		}
	}
	group.siteSticky.setKernelDirectChangeCallback(notifyKernelDirect)
	group.initStickyRecoveryLog()
	group.quality = newQualityRuntime(name, runtimeOptions.Quality, log)
	group.hasQuality = group.quality != nil
	if group.qualityEnforced() {
		group.siteSticky.qualityEnforced.Store(true)
	}
	group.installAlivePublisher(aliveChangeCallback)
	state := group.buildSelectionState(p, true)
	group.registerAliveDialerSets(state.aliveDialerSets)
	group.selectionState.Store(state)
	group.cachedMinCheckInterval = group.MinCheckInterval()

	if aliveChangeCallback != nil {
		for _, nt := range standardSelectionNetworkTypes() {
			aliveChangeCallback(true, nt, true)
		}
	}

	return group
}

func (g *DialerGroup) installAlivePublisher(cb func(alive bool, networkType *dialer.NetworkType, isInit bool)) {
	g.userAliveCallback = cb
	if cb == nil {
		g.aliveChangeCallback = nil
		return
	}
	g.aliveChangeCallback = func(alive bool, networkType *dialer.NetworkType, isInit bool) {
		if isInit {
			cb(alive, networkType, isInit)
			return
		}
		g.publishLiveKernelAlive(networkType)
	}
}

// NewNestedDialerGroup builds an ordered recursive selection tree. Dialers is
// still populated with a unique leaf snapshot so the established health-check,
// reload-inheritance, and ownership paths keep operating on concrete dialers.
func NewNestedDialerGroup(
	option *dialer.GlobalOption,
	name string,
	members []NestedDialerGroupMember,
	p DialerSelectionPolicy,
	aliveChangeCallback func(alive bool, networkType *dialer.NetworkType, isInit bool),
) (*DialerGroup, error) {
	return NewNestedDialerGroupWithRuntimeOptions(
		option, name, members, p, aliveChangeCallback, DialerGroupRuntimeOptions{},
	)
}

// NewNestedDialerGroupWithRuntimeOptions builds an ordered recursive selection
// tree with optional parent-specific health views. Existing callers that do not
// need a parent health layer should keep using NewNestedDialerGroup.
func NewNestedDialerGroupWithRuntimeOptions(
	option *dialer.GlobalOption,
	name string,
	members []NestedDialerGroupMember,
	p DialerSelectionPolicy,
	aliveChangeCallback func(alive bool, networkType *dialer.NetworkType, isInit bool),
	runtimeOptions DialerGroupRuntimeOptions,
) (*DialerGroup, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("nested group %q has no members", name)
	}

	leafDialers := make([]*dialer.Dialer, 0, len(members))
	leafAnnotations := make([]*dialer.Annotation, 0, len(members))
	seenLeaves := make(map[*dialer.Dialer]struct{})
	internalMembers := make([]dialerGroupMember, 0, len(members))
	for i, member := range members {
		if (member.Dialer == nil) == (member.Group == nil) {
			return nil, fmt.Errorf("nested group %q member %d must contain exactly one dialer or child group", name, i)
		}
		if member.Dialer != nil {
			annotation := member.Annotation
			if annotation == nil {
				annotation = &dialer.Annotation{}
			}
			internalMembers = append(internalMembers, dialerGroupMember{dialer: member.Dialer, annotation: annotation})
			if _, exists := seenLeaves[member.Dialer]; !exists {
				seenLeaves[member.Dialer] = struct{}{}
				leafDialers = append(leafDialers, member.Dialer)
				leafAnnotations = append(leafAnnotations, annotation)
			}
			continue
		}
		childLeaves := member.Group.nestedConcreteDialers()
		if len(childLeaves) == 0 {
			return nil, fmt.Errorf("nested group %q references empty child group %q", name, member.Group.Name)
		}
		internalMembers = append(internalMembers, dialerGroupMember{group: member.Group})
		for _, childDialer := range childLeaves {
			if childDialer == nil {
				return nil, fmt.Errorf("nested group %q child group %q contains a nil dialer", name, member.Group.Name)
			}
			if _, exists := seenLeaves[childDialer]; exists {
				continue
			}
			seenLeaves[childDialer] = struct{}{}
			leafDialers = append(leafDialers, childDialer)
			leafAnnotations = append(leafAnnotations, &dialer.Annotation{})
		}
	}
	groupDialers := leafDialers
	groupAnnotations := leafAnnotations
	var parentHealthViews map[*dialer.Dialer]*dialer.Dialer
	skipAdmissionFallback := false
	if runtimeOptions.HealthCheckEnabled {
		groupDialers = make([]*dialer.Dialer, 0, len(leafDialers))
		groupAnnotations = make([]*dialer.Annotation, 0, len(leafDialers))
		parentHealthViews = make(map[*dialer.Dialer]*dialer.Dialer, len(leafDialers))
		for i, leaf := range leafDialers {
			if skipsParentHealthAdmission(leaf) {
				// REJECT/block cannot complete HTTP/DNS probes. Creating a
				// parent view with DisableCheck=false would mark it dead and
				// remove it from first_alive/url-test fallback. Keep it out
				// of Dialers, but remember it so an empty probe set does not
				// tell the kernel the group is unreachable when the current
				// policy can still select it.
				skipAdmissionFallback = true
				continue
			}
			view, _ := runtimeOptions.HealthDialers.CloneShared(leaf, option)
			// A parent health layer is an explicit admission policy. Built-in
			// DIRECT and other disabled concrete members may skip their own
			// checks, but that must not suppress the parent's check.
			view.DisableCheck = false
			parentHealthViews[leaf] = view
			groupDialers = append(groupDialers, view)
			groupAnnotations = append(groupAnnotations, leafAnnotations[i])
		}
	}
	group := NewDialerGroupWithRuntimeOptions(option, name, groupDialers, groupAnnotations, p, aliveChangeCallback, runtimeOptions)
	group.nestedMembers = internalMembers
	for _, member := range internalMembers {
		if member.group != nil && member.group.hasQuality {
			group.hasQuality = true
		}
	}
	group.concreteDialers = leafDialers
	group.parentHealthViews = parentHealthViews
	group.skipAdmissionFallback = skipAdmissionFallback
	for _, member := range internalMembers {
		if member.group != nil {
			member.group.addKernelAliveDependent(group)
		}
	}
	return group, nil
}

func (g *DialerGroup) nestedConcreteDialers() []*dialer.Dialer {
	if g != nil && len(g.concreteDialers) != 0 {
		return g.concreteDialers
	}
	if g == nil {
		return nil
	}
	return g.Dialers
}

func dialerName(d *dialer.Dialer) string {
	if d == nil || d.Property() == nil {
		return ""
	}
	return d.Property().Name
}

// NestedGroupNamed returns the direct nested child group with this name.
func (g *DialerGroup) NestedGroupNamed(name string) *DialerGroup {
	if g == nil || name == "" {
		return nil
	}
	for _, member := range g.nestedMembers {
		if member.group != nil && member.group.Name == name {
			return member.group
		}
	}
	return nil
}

// MemberLeafNames returns unique non-empty leaf dialer names reachable through this group.
func (g *DialerGroup) MemberLeafNames() []string {
	if g == nil {
		return nil
	}
	var names []string
	seen := make(map[string]struct{})
	appendDialers := func(dialers []*dialer.Dialer) {
		for _, d := range dialers {
			if name := dialerName(d); name != "" {
				if _, ok := seen[name]; !ok {
					seen[name] = struct{}{}
					names = append(names, name)
				}
			}
		}
	}
	appendDialers(g.nestedConcreteDialers())
	appendDialers(g.Dialers)
	return names
}

// NotifyCheckMember triggers an immediate latency check for one direct member
// (nested child group or leaf dialer) and any parent health views associated with it.
func (g *DialerGroup) NotifyCheckMember(memberName string) bool {
	if g == nil || memberName == "" {
		return false
	}
	if child := g.NestedGroupNamed(memberName); child != nil {
		seenDialers := make(map[*dialer.Dialer]struct{})
		seenGroups := make(map[*DialerGroup]struct{})
		notifyDialer := func(d *dialer.Dialer) {
			if d == nil {
				return
			}
			if _, ok := seenDialers[d]; ok {
				return
			}
			seenDialers[d] = struct{}{}
			d.NotifyCheck()
		}
		var notifyGroupTree func(cur *DialerGroup)
		notifyGroupTree = func(cur *DialerGroup) {
			if cur == nil {
				return
			}
			if _, ok := seenGroups[cur]; ok {
				return
			}
			seenGroups[cur] = struct{}{}
			for _, d := range cur.Dialers {
				notifyDialer(d)
			}
			for _, member := range cur.nestedMembers {
				if member.group != nil {
					notifyGroupTree(member.group)
				}
			}
			for _, leaf := range cur.nestedConcreteDialers() {
				notifyDialer(cur.HealthViewOf(leaf))
				notifyDialer(leaf)
			}
		}
		notifyGroupTree(child)
		for _, leaf := range child.nestedConcreteDialers() {
			notifyDialer(g.HealthViewOf(leaf))
			notifyDialer(leaf)
		}
		return true
	}
	if d := g.DialerNamed(memberName); d != nil {
		d.NotifyCheck()
		return true
	}
	return false
}

// DialerNamed returns this group's dialer instance for name, preferring a
// parent health clone when the group has a nested health layer.
func (g *DialerGroup) DialerNamed(name string) *dialer.Dialer {
	if g == nil || name == "" {
		return nil
	}
	for concrete, view := range g.parentHealthViews {
		if dialerName(view) == name || dialerName(concrete) == name {
			if view != nil {
				return view
			}
			return concrete
		}
	}
	for _, d := range g.nestedConcreteDialers() {
		if dialerName(d) != name {
			continue
		}
		if view := g.parentHealthViewForConcrete(d); view != nil {
			return view
		}
		return d
	}
	for _, d := range g.Dialers {
		if dialerName(d) == name {
			return d
		}
	}
	return nil
}

// NestedMemberNameFor maps a selected leaf back to the parent member identity
// stored in groupSelectionMembers: a child group name, or a direct leaf name.
// networkType selects the exclusive child that produced d; pointer membership
// is not enough when siblings share builtin DIRECT.
func (g *DialerGroup) NestedMemberNameFor(d *dialer.Dialer, networkType *dialer.NetworkType) string {
	if g == nil || d == nil {
		return ""
	}
	members := g.nestedMembersOnExclusivePath(d, networkType)
	if len(members) == 0 {
		return ""
	}
	member := members[0]
	if member.group != nil {
		return member.group.Name
	}
	return dialerName(member.dialer)
}

// HealthViewOf returns the parent-owned health clone of a nested leaf when
// one exists. Admin/status must read this clone, not the child's dialer.
func (g *DialerGroup) HealthViewOf(d *dialer.Dialer) *dialer.Dialer {
	if g == nil || d == nil {
		return d
	}
	if view := g.parentHealthViewForConcrete(d); view != nil {
		return view
	}
	return d
}

// ParentHealthViewDialers returns the parent-owned dialers created for a
// nested group health layer. Control-plane construction uses this to retain
// them on error paths before egressRuntime assumes ownership.
func (g *DialerGroup) ParentHealthViewDialers() []*dialer.Dialer {
	if g == nil || len(g.parentHealthViews) == 0 {
		return nil
	}
	views := make([]*dialer.Dialer, 0, len(g.parentHealthViews))
	for _, d := range g.Dialers {
		if d != nil {
			views = append(views, d)
		}
	}
	return views
}

// AnnotationOf returns the group-membership annotation for d. Nested health
// clones map back to the concrete leaf.
func (g *DialerGroup) AnnotationOf(d *dialer.Dialer) *dialer.Annotation {
	if g == nil || d == nil {
		return nil
	}
	if anno := g.annotationOfExact(d); anno != nil {
		return anno
	}
	for _, member := range g.nestedMembers {
		if member.dialer == d && member.annotation != nil {
			return member.annotation
		}
	}
	for orig, view := range g.parentHealthViews {
		if orig == d {
			if anno := g.annotationOfExact(view); anno != nil {
				return anno
			}
			return g.annotationOfExact(orig)
		}
	}
	return nil
}

func (g *DialerGroup) annotationOfExact(d *dialer.Dialer) *dialer.Annotation {
	if d == nil {
		return nil
	}
	for i, x := range g.Dialers {
		if x == d && i < len(g.dialersAnnotations) {
			return g.dialersAnnotations[i]
		}
	}
	return nil
}

// IsLazyCheck reports whether ControlPlane should defer this group's health
// checks until the group is selected.
func (g *DialerGroup) IsLazyCheck() bool {
	return g != nil && g.lazyCheck
}

func (g *DialerGroup) activateChecks() {
	if g == nil {
		return
	}
	if len(g.nestedMembers) != 0 {
		for _, view := range g.parentHealthViews {
			view.ActivateCheck()
		}
		for _, member := range g.nestedMembers {
			if member.group != nil {
				member.group.ActivateCheck()
				continue
			}
			// Standalone nested leaves (Mihomo select name() members) share the
			// parent's policy. A fixed select does not need to probe every
			// alternative; the child url-test group already probes its pool.
			if member.dialer != nil && len(g.parentHealthViews) == 0 &&
				g.needsAliveState(g.currentSelectionState().policy.Policy) {
				member.dialer.ActivateCheck()
			}
		}
		return
	}
	for _, d := range g.Dialers {
		if d != nil {
			d.ActivateCheck()
		}
	}
}

// ActivateCheck starts this group's eager checks. Nested groups delegate to
// their child groups so a child's lazy setting is not bypassed by the parent's
// flattened leaf-dialer snapshot.
func (g *DialerGroup) ActivateCheck() {
	if g == nil || g.lazyCheck {
		return
	}
	g.activateChecks()
}

func (g *DialerGroup) activateLazyCheck() {
	if g == nil || !g.lazyCheck {
		return
	}
	g.lazyCheckOnce.Do(g.activateChecks)
}

func (g *DialerGroup) Close() error {
	if g == nil {
		return nil
	}
	g.closeOnce.Do(func() {
		if g.quality != nil {
			g.quality.close()
		}
		g.unregisterAliveDialerSets(g.currentSelectionState().aliveDialerSets)
		for _, member := range g.nestedMembers {
			if member.group != nil {
				member.group.removeKernelAliveDependent(g)
			}
		}
		// Snapshots share this table by pointer. Detach so a retired
		// generation cannot pin or hold-down siblings that now belong to
		// the replacement group. Established-flow snapshots must not detach.
		if !g.establishedSnapshot && g.siteSticky != nil {
			g.siteSticky.detach()
		}
	})
	return nil
}

// SnapshotForEstablishedFlow returns a compact immutable view of the group
// decision retained by an established flow. It deliberately omits health sets
// and every unselected dialer so a long-lived flow cannot retain the full
// retired generation.
func (g *DialerGroup) SnapshotForEstablishedFlow(selected *dialer.Dialer) *DialerGroup {
	if g == nil {
		return nil
	}
	// One-arg snapshots keep membership collection for flat groups and tests.
	// Nested production flows must use SnapshotForEstablishedFlowPath so an
	// unused sticky sibling that shares the leaf is not pinned.
	return g.snapshotForEstablishedFlow(selected, g.collectStickyTablesContaining(selected), stickyNetTCP4)
}

// SnapshotForEstablishedFlowPath is SnapshotForEstablishedFlow using the sticky
// tables recorded by the original Select. An empty path must not fall back to
// membership collection: that would pin unused siblings that share the leaf.
func (g *DialerGroup) SnapshotForEstablishedFlowPath(selected *dialer.Dialer, path SelectPath) *DialerGroup {
	if g == nil {
		return nil
	}
	return g.snapshotForEstablishedFlow(selected, path.stickyTables(), path.network.normalize())
}

func (g *DialerGroup) snapshotForEstablishedFlow(selected *dialer.Dialer, tables []*siteStickyTable, net stickyNetwork) *DialerGroup {
	view := &DialerGroup{
		log:                    g.log,
		Name:                   g.Name,
		IsolateTransport:       g.IsolateTransport,
		cachedMinCheckInterval: g.cachedMinCheckInterval,
		siteSticky:             g.siteSticky,
		siteStickyTree:         uniqueStickyTables(append([]*siteStickyTable(nil), tables...)),
		snapshotNetwork:        net.normalize(),
		establishedSnapshot:    true,
		nowFn:                  g.nowFn,
	}
	if selected != nil {
		view.Dialer = selected
		view.Dialers = []*dialer.Dialer{selected}
	}
	view.selectionState.Store(&dialerGroupSelectionState{
		policy: g.currentSelectionState().policy,
	})
	return view
}

func (g *DialerGroup) SetSelectionPolicy(policy DialerSelectionPolicy) {
	g.selectionStateMu.Lock()
	if g.quality != nil {
		g.quality.reset()
	}
	defer func() {
		g.kernelAliveEpoch.Add(1)
		g.selectionStateMu.Unlock()
		g.republishKernelAlive()
	}()

	current := g.currentSelectionState()
	currentNeedsAliveState := g.needsAliveState(current.policy.Policy)
	newNeedsAliveState := g.needsAliveState(policy.Policy)

	switch {
	case currentNeedsAliveState && newNeedsAliveState:
		if current.policy.Policy != policy.Policy {
			for _, set := range uniqueAliveDialerSets(current.aliveDialerSets) {
				set.SetSelectionPolicy(policy.Policy)
			}
		}
		next := &dialerGroupSelectionState{
			policy:          policy,
			aliveDialerSets: current.aliveDialerSets,
		}
		g.selectionState.Store(next)

	case !currentNeedsAliveState && !newNeedsAliveState:
		g.selectionState.Store(&dialerGroupSelectionState{policy: policy})

	case !currentNeedsAliveState && newNeedsAliveState:
		next := g.buildSelectionState(policy, true)
		g.registerAliveDialerSets(next.aliveDialerSets)
		if !g.lazyCheck {
			g.activateChecks()
		}
		g.selectionState.Store(next)

	case currentNeedsAliveState && !newNeedsAliveState:
		oldSets := current.aliveDialerSets
		g.selectionState.Store(&dialerGroupSelectionState{policy: policy})
		g.unregisterAliveDialerSets(oldSets)
	}
}

func (g *DialerGroup) GetSelectionPolicy() (policy consts.DialerSelectionPolicy) {
	return g.currentSelectionState().policy.Policy
}

// CurrentSelectionPolicy returns the live selection policy, including the
// fixed-member index used by converted Mihomo select groups.
func (g *DialerGroup) CurrentSelectionPolicy() DialerSelectionPolicy {
	if g == nil {
		return DialerSelectionPolicy{}
	}
	return g.currentSelectionState().policy
}

func (g *DialerGroup) MinCheckInterval() time.Duration {
	if len(g.Dialers) == 0 {
		return 30 * time.Second
	}
	min := g.Dialers[0].CheckInterval
	for _, d := range g.Dialers[1:] {
		if d.CheckInterval < min {
			min = d.CheckInterval
		}
	}
	if min < 2*time.Second {
		return 2 * time.Second
	}
	return min
}

func (d *DialerGroup) MustGetAliveDialerSet(typ *dialer.NetworkType) *dialer.AliveDialerSet {
	return d.currentSelectionState().aliveDialerSets[typ.Index()]
}

// KernelOutboundAlive reports whether new connections should still reach
// userspace for this group. REJECT/block is excluded from parent health views,
// so an empty probe set must not mark the group dead when the current policy
// can still select that fallback.
func (g *DialerGroup) KernelOutboundAlive(networkType *dialer.NetworkType) bool {
	if g == nil {
		return true
	}
	if g.rejectReachable() {
		return true
	}
	if networkType == nil {
		return true
	}
	set := g.MustGetAliveDialerSet(networkType)
	if set == nil {
		return true
	}
	return set.Len() > 0
}

// KernelFastPathDirect reports whether new non-DNS connections for this group
// can skip userspace because the selected leaf is the builtin direct dialer
// and that selection is published into outbound_connectivity_map.
//
// The real selector walks the same nested members, parent health views, and
// competitive latencies as Select. A stable flag follows that path: random
// anywhere on it is unstable, so a first_alive/min parent cannot pin BPF
// DIRECT after sampling a random child that happens to contain DIRECT.
func (g *DialerGroup) KernelFastPathDirect(networkType *dialer.NetworkType) bool {
	if g == nil || networkType == nil {
		return false
	}
	d, _, _, stable, err := g.selectWithExclusionResult(networkType, true, nil, false, "", nil)
	if err != nil || !stable || !isBuiltinDirectDialer(d) {
		return false
	}
	// A fixed/select parent wrapping fallback/url_test is not itself sticky.
	// Group-level selection can still land on DIRECT while the child has an
	// admitted proxy; recurse so that nested site sticky stays in userspace.
	return !g.stickySubtreeBlocksKernelDirect(d, networkType)
}

func (g *DialerGroup) stickySubtreeBlocksKernelDirect(selected *dialer.Dialer, networkType *dialer.NetworkType) bool {
	if g == nil || networkType == nil {
		return false
	}
	if g.usesSiteSticky() && g.hasAdmittedNonDirectLeaf(networkType) {
		if g.GetSelectionPolicy() != consts.DialerSelectionPolicy_Fallback {
			return true
		}
		if g.quality != nil && g.quality.options.Mode == "enforce" && networkType.L4Proto == consts.L4ProtoStr_TCP {
			return true
		}
		if !g.fallbackDirectIsUnconditionalPrimary(selected, networkType) {
			return true
		}
		if g.siteSticky.hasBlockingKernelDirectEntry(networkType, g.now()) {
			return true
		}
	}
	for _, member := range g.nestedMembersAffectingKernelDirect(selected, networkType) {
		if member.group != nil && member.group.stickySubtreeBlocksKernelDirect(selected, networkType) {
			return true
		}
	}
	return false
}

// fallbackDirectIsUnconditionalPrimary reports whether DIRECT is the rank-0
// alive primary of a Policy_Fallback group ahead of every admitted proxy leaf.
// When DIRECT only won because a higher-ranked proxy was degraded, userspace
// site-sticky must still govern connections so KernelFastPathDirect stays false.
func (g *DialerGroup) fallbackDirectIsUnconditionalPrimary(selected *dialer.Dialer, networkType *dialer.NetworkType) bool {
	if g == nil || networkType == nil || selected == nil || !isBuiltinDirectDialer(selected) {
		return false
	}
	if g.GetSelectionPolicy() != consts.DialerSelectionPolicy_Fallback {
		return false
	}
	if selected.FallbackAdmission(networkType) != dialer.AdmissionAlive {
		return false
	}
	if len(g.nestedMembers) > 0 {
		for _, member := range g.nestedMembers {
			d, _, _, stable, err := g.selectNestedMember(networkType, consts.DialerSelectionPolicy_Fallback, member, nil, false, false, "", false, nil)
			if err != nil || d == nil {
				continue
			}
			if !stable || !isBuiltinDirectDialer(d) || d.FallbackAdmission(networkType) != dialer.AdmissionAlive {
				return false
			}
			return member.group == nil || !member.group.stickySubtreeBlocksKernelDirect(d, networkType)
		}
		return false
	}
	for _, d := range g.Dialers {
		if d == nil || !g.leafSelectable(d, networkType) {
			continue
		}
		if isBuiltinDirectDialer(d) {
			return d.FallbackAdmission(networkType) == dialer.AdmissionAlive
		}
		return false
	}
	return false
}

// HasAlternativeDialer reports whether this group can currently select an
// admitted leaf other than excluded for the given networkType without forcing
// a fixed group off its selected member.
func (g *DialerGroup) HasAlternativeDialer(excluded *dialer.Dialer, nt *dialer.NetworkType) bool {
	if g == nil || excluded == nil || nt == nil {
		return false
	}
	return g.selectableContainsOtherThan(excluded, nt)
}

func (g *DialerGroup) selectableContainsOtherThan(excluded *dialer.Dialer, nt *dialer.NetworkType) bool {
	if g == nil || nt == nil {
		return false
	}
	if len(g.nestedMembers) > 0 {
		if g.CurrentSelectionPolicy().Policy == consts.DialerSelectionPolicy_Fixed {
			idx := g.CurrentSelectionPolicy().FixedIndex
			if idx < 0 || idx >= len(g.nestedMembers) {
				return false
			}
			member := g.nestedMembers[idx]
			if member.group != nil {
				return member.group.selectableContainsOtherThan(excluded, nt)
			}
			return member.dialer != nil && member.dialer != excluded && g.leafSelectable(member.dialer, nt)
		}
		for _, member := range g.nestedMembers {
			if member.group != nil && member.group.selectableContainsOtherThan(excluded, nt) {
				return true
			}
			if member.dialer != nil && member.dialer != excluded && g.leafSelectable(member.dialer, nt) {
				return true
			}
		}
		return false
	}
	if g.CurrentSelectionPolicy().Policy == consts.DialerSelectionPolicy_Fixed {
		idx := g.CurrentSelectionPolicy().FixedIndex
		if idx < 0 || idx >= len(g.Dialers) {
			return false
		}
		d := g.Dialers[idx]
		return d != nil && d != excluded && g.leafSelectable(d, nt)
	}
	for _, d := range g.Dialers {
		if d != nil && d != excluded && g.leafSelectable(d, nt) {
			return true
		}
	}
	return false
}

// nestedMembersAffectingKernelDirect returns child groups whose site sticky
// can still change this group's result. Competitive min/url_test parents
// compare siblings, so a pin on any admitted proxy must stay in userspace.
// Exclusive policies (fixed, first_alive, fallback) only walk the selected
// path: an unused fallback sibling must not disable kernel DIRECT.
func (g *DialerGroup) nestedMembersAffectingKernelDirect(selected *dialer.Dialer, networkType *dialer.NetworkType) []dialerGroupMember {
	if g == nil || len(g.nestedMembers) == 0 {
		return nil
	}
	switch g.CurrentSelectionPolicy().Policy {
	case consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_UrlTest,
		consts.DialerSelectionPolicy_Random:
		return g.nestedMembers
	case consts.DialerSelectionPolicy_Fixed:
		idx := g.CurrentSelectionPolicy().FixedIndex
		if idx >= 0 && idx < len(g.nestedMembers) {
			return g.nestedMembers[idx : idx+1]
		}
		return nil
	default:
		return g.nestedMembersOnSelectedPath(selected, networkType)
	}
}

// nestedMembersOnSelectedPath returns the exclusive child that actually
// produced selected. Pointer membership is not enough: builtin DIRECT is a
// singleton, so an unused fallback sibling that also lists DIRECT would
// otherwise look selected and keep kernel DIRECT off.
func (g *DialerGroup) nestedMembersOnSelectedPath(selected *dialer.Dialer, networkType *dialer.NetworkType) []dialerGroupMember {
	if g == nil || selected == nil || networkType == nil {
		return nil
	}
	policy := g.CurrentSelectionPolicy().Policy
	match := func(skip map[*dialer.Dialer]struct{}, applyHoldDown bool) []dialerGroupMember {
		for _, member := range g.nestedMembers {
			d, _, _, _, err := g.selectNestedMember(networkType, policy, member, skip, false, false, "", applyHoldDown, nil)
			if err == nil && d == selected {
				return []dialerGroupMember{member}
			}
		}
		return nil
	}
	if members := match(g.siteHoldDownSet(""), true); len(members) > 0 {
		return members
	}
	if members := match(nil, false); len(members) > 0 {
		return members
	}
	return g.nestedMembersContaining(selected)
}

// nestedMembersOnExclusivePath is nestedMembersOnSelectedPath without the
// pointer-membership fallback. Sticky and admin identity must not treat an
// unused sibling that shares a leaf as the selected child.
func (g *DialerGroup) nestedMembersOnExclusivePath(selected *dialer.Dialer, networkType *dialer.NetworkType) []dialerGroupMember {
	if g == nil || selected == nil || networkType == nil {
		return nil
	}
	policy := g.CurrentSelectionPolicy().Policy
	match := func(skip map[*dialer.Dialer]struct{}, applyHoldDown bool) []dialerGroupMember {
		for _, member := range g.nestedMembers {
			d, _, _, _, err := g.selectNestedMember(networkType, policy, member, skip, false, false, "", applyHoldDown, nil)
			if err == nil && d == selected {
				return []dialerGroupMember{member}
			}
		}
		return nil
	}
	if members := match(g.siteHoldDownSet(""), true); len(members) > 0 {
		return members
	}
	return match(nil, false)
}

func (g *DialerGroup) nestedMembersContaining(d *dialer.Dialer) []dialerGroupMember {
	if g == nil || d == nil {
		return nil
	}
	out := make([]dialerGroupMember, 0, 1)
	for _, member := range g.nestedMembers {
		if member.group != nil && member.group.hasConcreteMember(d) {
			out = append(out, member)
			continue
		}
		if member.dialer == d {
			out = append(out, member)
		}
	}
	return out
}

func (g *DialerGroup) hasAdmittedNonDirectLeaf(networkType *dialer.NetworkType) bool {
	if g == nil || networkType == nil {
		return false
	}
	for _, d := range g.nestedConcreteDialers() {
		if d == nil || isBuiltinDirectDialer(d) {
			continue
		}
		if g.leafSelectable(d, networkType) {
			return true
		}
	}
	return false
}

func isBuiltinDirectDialer(d *dialer.Dialer) bool {
	if d == nil {
		return false
	}
	property := d.Property()
	return property != nil && property.Name == consts.OutboundDirect.String() && property.Link == ""
}

func (g *DialerGroup) republishKernelAlive() {
	if g == nil || g.userAliveCallback == nil {
		return
	}
	epoch := g.kernelAliveEpoch.Load()
	g.kernelAliveMu.Lock()
	if g.kernelAliveEpoch.Load() != epoch {
		g.kernelAliveMu.Unlock()
		return
	}
	for _, nt := range standardSelectionNetworkTypes() {
		if g.kernelAliveEpoch.Load() != epoch {
			g.kernelAliveMu.Unlock()
			return
		}
		g.userAliveCallback(g.KernelOutboundAlive(nt), nt, false)
	}
	g.kernelAliveMu.Unlock()
	for _, nt := range standardSelectionNetworkTypes() {
		g.checkFallbackDirectRecovery(nt)
	}
	g.notifyKernelAliveDependentsAll()
}

func (g *DialerGroup) publishLiveKernelAlive(networkType *dialer.NetworkType) {
	if g == nil || g.userAliveCallback == nil || networkType == nil {
		return
	}
	epoch := g.kernelAliveEpoch.Load()
	g.kernelAliveMu.Lock()
	if g.kernelAliveEpoch.Load() != epoch {
		g.kernelAliveMu.Unlock()
		return
	}
	g.userAliveCallback(g.KernelOutboundAlive(networkType), networkType, false)
	g.kernelAliveMu.Unlock()
	g.checkFallbackDirectRecovery(networkType)
	g.notifyKernelAliveDependents(networkType)
}

// SetFallbackDirectRecoverCallback registers a callback invoked with the new
// generation when the group leaves degraded fallback-to-DIRECT state.
func (g *DialerGroup) SetFallbackDirectRecoverCallback(cb func(gen uint64)) {
	if g == nil {
		return
	}
	g.fallbackDirectRecoverMu.Lock()
	g.onFallbackDirectRecover = cb
	g.fallbackDirectRecoverMu.Unlock()
}

// hasNonDirectMember reports whether this group includes any proxy leaf other
// than the builtin DIRECT dialer.
func (g *DialerGroup) hasNonDirectMember() bool {
	if g == nil {
		return false
	}
	for _, d := range g.Dialers {
		if d != nil && !isBuiltinDirectDialer(d) {
			return true
		}
	}
	for _, m := range g.nestedMembers {
		if m.dialer != nil && !isBuiltinDirectDialer(m.dialer) {
			return true
		}
		if m.group != nil && m.group.hasNonDirectMember() {
			return true
		}
	}
	return false
}

// FallbackDirectLeaseGen returns a non-zero lease generation when selected is
// a degraded fallback to builtin DIRECT (i.e., the group has proxy members and
// DIRECT is not the unconditional rank-0 primary). Genuine direct selections
// return 0 so they are never retired on proxy recovery.
func (g *DialerGroup) FallbackDirectLeaseGen(selected *dialer.Dialer, networkType *dialer.NetworkType) uint64 {
	if g == nil || selected == nil || !isBuiltinDirectDialer(selected) {
		return 0
	}
	if !g.hasNonDirectMember() {
		return 0
	}
	if g.fallbackDirectIsUnconditionalPrimary(selected, networkType) {
		return 0
	}
	g.degradedDirect.Store(true)
	gen := g.fallbackDirectGen.Load()
	if gen == 0 {
		gen = 1
		g.fallbackDirectGen.CompareAndSwap(0, 1)
	}
	return gen
}

func (g *DialerGroup) checkFallbackDirectRecovery(networkType *dialer.NetworkType) {
	if g == nil || networkType == nil || !g.degradedDirect.Load() {
		return
	}
	if !g.hasAdmittedNonDirectLeaf(networkType) {
		return
	}
	if !g.degradedDirect.CompareAndSwap(true, false) {
		return
	}
	newGen := g.fallbackDirectGen.Add(1)
	g.fallbackDirectRecoverMu.Lock()
	cb := g.onFallbackDirectRecover
	g.fallbackDirectRecoverMu.Unlock()
	if cb != nil {
		cb(newGen)
	}
}

func (g *DialerGroup) addKernelAliveDependent(parent *DialerGroup) {
	if g == nil || parent == nil || g == parent {
		return
	}
	g.kernelAliveDependentsMu.Lock()
	defer g.kernelAliveDependentsMu.Unlock()
	for _, existing := range g.kernelAliveDependents {
		if existing == parent {
			return
		}
	}
	g.kernelAliveDependents = append(g.kernelAliveDependents, parent)
}

func (g *DialerGroup) removeKernelAliveDependent(parent *DialerGroup) {
	if g == nil || parent == nil {
		return
	}
	g.kernelAliveDependentsMu.Lock()
	defer g.kernelAliveDependentsMu.Unlock()
	out := g.kernelAliveDependents[:0]
	for _, existing := range g.kernelAliveDependents {
		if existing != parent {
			out = append(out, existing)
		}
	}
	g.kernelAliveDependents = out
}

func (g *DialerGroup) kernelAliveDependentSnapshot() []*DialerGroup {
	if g == nil {
		return nil
	}
	g.kernelAliveDependentsMu.Lock()
	defer g.kernelAliveDependentsMu.Unlock()
	if len(g.kernelAliveDependents) == 0 {
		return nil
	}
	out := make([]*DialerGroup, len(g.kernelAliveDependents))
	copy(out, g.kernelAliveDependents)
	return out
}

func (g *DialerGroup) notifyKernelAliveDependents(networkType *dialer.NetworkType) {
	for _, parent := range g.kernelAliveDependentSnapshot() {
		parent.publishLiveKernelAlive(networkType)
	}
}

func (g *DialerGroup) notifyKernelAliveDependentsAll() {
	for _, parent := range g.kernelAliveDependentSnapshot() {
		parent.republishKernelAlive()
	}
}

// rejectReachable reports whether the current selection policy can still land
// on a REJECT/block member that parent health probes omitted.
func (g *DialerGroup) rejectReachable() bool {
	if g == nil {
		return false
	}
	return g.policyRejectReachable(g.CurrentSelectionPolicy())
}

func (g *DialerGroup) policyRejectReachable(policy DialerSelectionPolicy) bool {
	if len(g.nestedMembers) > 0 {
		switch policy.Policy {
		case consts.DialerSelectionPolicy_Fixed:
			if policy.FixedIndex < 0 || policy.FixedIndex >= len(g.nestedMembers) {
				return false
			}
			return memberRejectReachable(g.nestedMembers[policy.FixedIndex])
		default:
			for _, member := range g.nestedMembers {
				if memberRejectReachable(member) {
					return true
				}
			}
			return false
		}
	}
	dialers := g.concreteDialers
	if len(dialers) == 0 {
		dialers = g.Dialers
	}
	switch policy.Policy {
	case consts.DialerSelectionPolicy_Fixed:
		if policy.FixedIndex < 0 || policy.FixedIndex >= len(dialers) {
			return false
		}
		return skipsParentHealthAdmission(dialers[policy.FixedIndex])
	default:
		for _, d := range dialers {
			if skipsParentHealthAdmission(d) {
				return true
			}
		}
		return false
	}
}

func memberRejectReachable(member dialerGroupMember) bool {
	if member.dialer != nil {
		return skipsParentHealthAdmission(member.dialer)
	}
	if member.group == nil {
		return false
	}
	return member.group.rejectReachable()
}

// CaptureReloadSelectionFallback captures one fallback candidate per network
// type so reload inheritance can avoid leaving a group with no selectable dialer.
func (g *DialerGroup) CaptureReloadSelectionFallback() ReloadSelectionFallback {
	var fallback ReloadSelectionFallback
	if g == nil {
		return fallback
	}
	for _, nt := range standardSelectionNetworkTypes() {
		d, _, _, _, err := g.selectWithExclusionResult(nt, false, nil, false, "", nil)
		if err == nil && d != nil {
			fallback[nt.Index()] = d
		}
	}
	return fallback
}

// EnsureReloadSelectionFloor keeps exactly one fallback candidate alive for
// network types whose inherited health state would otherwise be empty.
func (g *DialerGroup) EnsureReloadSelectionFloor(fallback ReloadSelectionFallback) {
	if g == nil {
		return
	}
	for _, nt := range standardSelectionNetworkTypes() {
		set := g.MustGetAliveDialerSet(nt)
		if set == nil || set.Len() > 0 {
			continue
		}
		candidate := fallback[nt.Index()]
		if candidate == nil && len(g.Dialers) > 0 {
			candidate = g.Dialers[0]
		}
		if candidate == nil {
			continue
		}
		admissionCandidate := g.parentHealthViewForConcrete(candidate)
		if admissionCandidate == nil {
			admissionCandidate = candidate
		}
		admissionCandidate.MarkAliveForReloadFallback(nt)
		if g.log != nil && g.log.IsLevelEnabled(logrus.DebugLevel) {
			dialerName := ""
			if p := admissionCandidate.Property(); p != nil {
				dialerName = p.Name
			}
			g.log.WithFields(logrus.Fields{
				"dialer":  dialerName,
				"group":   g.Name,
				"network": nt.String(),
			}).Debugln("Reload health inheritance kept a selection fallback alive")
		}
	}
}

func (g *DialerGroup) parentHealthViewForConcrete(concrete *dialer.Dialer) *dialer.Dialer {
	if g == nil || concrete == nil {
		return nil
	}
	return g.parentHealthViews[concrete]
}

// concreteForNestedIncumbent maps a CachedMinDialer identity back to the
// nested leaf Select returns. Parent health clones live in AliveDialerSet;
// picks and skip sets use the concrete pointer.
func (g *DialerGroup) concreteForNestedIncumbent(d *dialer.Dialer) *dialer.Dialer {
	if g == nil || d == nil || len(g.parentHealthViews) == 0 {
		return d
	}
	if _, ok := g.parentHealthViews[d]; ok {
		return d
	}
	for concrete, view := range g.parentHealthViews {
		if view == d {
			return concrete
		}
	}
	return d
}

func (g *DialerGroup) nestedLeafAdmission(d *dialer.Dialer, networkType *dialer.NetworkType) dialer.AdmissionState {
	if d == nil || networkType == nil {
		return dialer.AdmissionDead
	}
	if view := g.parentHealthViewForConcrete(d); view != nil {
		return view.AdmissionState(networkType)
	}
	return d.AdmissionState(networkType)
}

func (g *DialerGroup) nestedLeafFallbackAdmission(d *dialer.Dialer, networkType *dialer.NetworkType) dialer.AdmissionState {
	if d == nil || networkType == nil {
		return dialer.AdmissionDead
	}
	if view := g.parentHealthViewForConcrete(d); view != nil {
		return view.FallbackAdmission(networkType)
	}
	return d.FallbackAdmission(networkType)
}

// tryDoRateLimitedAction checks if an action can be performed based on a rate limit.
// It uses atomic operations to ensure thread-safety with minimal overhead.
func (g *DialerGroup) tryDoRateLimitedAction(last *atomic.Int64, interval time.Duration) bool {
	now := time.Now().UnixNano()
	l := last.Load()
	if now-l < int64(interval) {
		return false
	}
	return last.CompareAndSwap(l, now)
}

// HandleNoAliveDialer is the unified entry point for handling dialer selection failures.
// IT MUST ONLY BE CALLED ON THE ERROR PATH to ensure zero overhead for successful requests.
// It automatically triggers a resuscitation probe and logs the failure, both subject to
// their respective (cached) rate limits.
func (g *DialerGroup) HandleNoAliveDialer(
	origNetworkType string,
	selectionNetworkType *dialer.NetworkType,
	src netip.AddrPort,
	dst netip.AddrPort,
	domain string,
	strictIpVersion bool,
) {
	// 1. Attempt resuscitation (rate-limited by min check interval)
	if g.tryDoRateLimitedAction(&g.resuscitateLastTime, g.cachedMinCheckInterval) {
		g.resuscitate(selectionNetworkType)
	}

	// 2. Log the failure (rate-limited by 5x check interval, min 10s)
	idx := selectionNetworkType.Index()
	logInterval := max(g.cachedMinCheckInterval*5, 10*time.Second)

	if g.tryDoRateLimitedAction(&g.noAliveLogLastTimes[idx], logInterval) {
		g.logNoAlive(origNetworkType, selectionNetworkType, src, dst, domain, strictIpVersion, logInterval)
	}
}

// Resuscitate triggers a targeted health check for all dialers in the group.
// It is rate-limited to once per group per MinCheckInterval to prevent worker pool starvation.
// Returns true if a resuscitation probe was actually signaled.
func (g *DialerGroup) Resuscitate(networkType *dialer.NetworkType) bool {
	if g.tryDoRateLimitedAction(&g.resuscitateLastTime, g.cachedMinCheckInterval) {
		g.resuscitate(networkType)
		return true
	}
	return false
}

func (g *DialerGroup) resuscitate(networkType *dialer.NetworkType) {
	for _, d := range g.Dialers {
		if networkType.L4Proto == consts.L4ProtoStr_UDP {
			// UDP admission may recover through DNS-UDP first and then shared TCP.
			// Probe both families so emergency recovery does not wait for the next
			// periodic full check when only the TCP fallback has come back.
			d.NotifyCheckDnsUdp()
			d.NotifyCheckTcp()
			continue
		}
		d.NotifyCheckTcp()
	}
}

func (g *DialerGroup) logNoAlive(
	origNetworkType string,
	selectionNetworkType *dialer.NetworkType,
	src netip.AddrPort,
	dst netip.AddrPort,
	domain string,
	strictIpVersion bool,
	interval time.Duration,
) {
	total := len(g.Dialers)
	alive := 0
	if a := g.MustGetAliveDialerSet(selectionNetworkType); a != nil {
		alive = a.Len()
	}

	g.log.WithFields(logrus.Fields{
		"outbound":               g.Name,
		"orig_network_type":      origNetworkType,
		"selection_network_type": selectionNetworkType.String(),
		"src":                    src.String(),
		"to":                     dst.String(),
		"sniffed":                domain,
		"interval":               interval.String(),
		"total":                  total,
		"alive":                  alive,
	}).Warn("no alive dialer for selection (rate-limited)")
}

// Select is a backward-compatible wrapper for SelectWithExclusion.
func (g *DialerGroup) Select(networkType *dialer.NetworkType, strictIpVersion bool) (d *dialer.Dialer, latency time.Duration, err error) {
	d, latency, _, err = g.SelectWithExclusionResult(networkType, strictIpVersion, nil)
	return d, latency, err
}

// SelectWithExclusion selects a dialer from group according to selectionPolicy.
// The 'excluded' parameter specifies a dialer to avoid during selection (for
// failover scenarios). Note that Fixed policy ignores 'excluded' because user
// configuration takes precedence over automatic exclusion.
// If 'strictIpVersion' is false and no alive dialer, it will fallback to another ipversion.
func (g *DialerGroup) SelectWithExclusion(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer) (d *dialer.Dialer, latency time.Duration, err error) {
	d, latency, _, err = g.SelectWithExclusionResult(networkType, strictIpVersion, excluded)
	return d, latency, err
}

// SelectWithExclusionResult returns the chosen dialer together with the health
// domain actually used to admit that dialer. For ordinary selections this is
// the requested network type; for data-UDP recovery it may be DNS-UDP or TCP.
func (g *DialerGroup) SelectWithExclusionResult(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, err error) {
	d, latency, selectedNetworkType, _, err = g.selectWithExclusionResult(networkType, strictIpVersion, excluded, true, "", nil)
	return d, latency, selectedNetworkType, err
}

// PeekSelect returns the group-level leaf without activating lazy probes or
// applying per-site stickiness. Admin/status paths use this so a poll cannot
// arm health checks or look like a real flow.
func (g *DialerGroup) PeekSelect(networkType *dialer.NetworkType) (*dialer.Dialer, error) {
	d, _, err := g.PeekSelectPath(networkType)
	return d, err
}

// PeekSelectPath is PeekSelect plus the nested member identity recorded by
// that same peek. Admin must not call NestedMemberNameFor afterwards: a
// random child can return a different leaf on a second selection.
func (g *DialerGroup) PeekSelectPath(networkType *dialer.NetworkType) (*dialer.Dialer, string, error) {
	if g == nil || networkType == nil {
		return nil, "", ErrNoAliveDialer
	}
	var b selectPathBuilder
	d, _, _, _, err := g.selectWithExclusionResult(networkType, false, nil, false, "", &b)
	return d, b.NestedMember, err
}

// PeekSelectNestedMember returns the leaf this parent would currently admit
// from child, including the parent health-view retry. Admin must use this
// instead of child.PeekSelect: a parent clone can reject the child's first
// leaf while the data plane already moved to the next one.
func (g *DialerGroup) PeekSelectNestedMember(child *DialerGroup, networkType *dialer.NetworkType) (*dialer.Dialer, error) {
	if g == nil || child == nil || networkType == nil {
		return nil, ErrNoAliveDialer
	}
	policy := g.CurrentSelectionPolicy().Policy
	for _, member := range g.nestedMembers {
		if member.group != child {
			continue
		}
		d, _, _, _, err := g.selectNestedMember(networkType, policy, member, nil, false, false, "", false, nil)
		return d, err
	}
	return nil, ErrNoAliveDialer
}

// SelectWithExclusionResultForSite is SelectWithExclusionResult with per-site
// stickiness for fallback/url_test. Empty site keeps group-level admission.
func (g *DialerGroup) SelectWithExclusionResultForSite(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer, site string) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, err error) {
	var b selectPathBuilder
	d, latency, selectedNetworkType, _, err = g.selectWithExclusionResult(networkType, strictIpVersion, excluded, true, site, &b)
	return d, latency, selectedNetworkType, err
}

// SelectWithPath is SelectWithExclusionResultForSite plus the nested path
// actually used. Slow-handshake and established-flow snapshots must keep this
// token instead of reconstructing the path later.
func (g *DialerGroup) SelectWithPath(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer, site string) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, path SelectPath, err error) {
	var b selectPathBuilder
	d, latency, selectedNetworkType, _, err = g.selectWithExclusionResult(networkType, strictIpVersion, excluded, true, site, &b)
	return d, latency, selectedNetworkType, internSelectPath(g, b), err
}

func (g *DialerGroup) selectWithExclusionResult(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer, activateLazy bool, site string, path *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	if path == nil && len(g.nestedMembers) != 0 {
		var scratch selectPathBuilder
		return g.selectWithSkip(networkType, strictIpVersion, excluded, g.siteHoldDownSet(site, networkType), activateLazy, site, true, true, &scratch)
	}
	return g.selectWithSkip(networkType, strictIpVersion, excluded, g.siteHoldDownSet(site, networkType), activateLazy, site, true, true, path)
}

func (g *DialerGroup) selectWithSkip(networkType *dialer.NetworkType, strictIpVersion bool, excluded *dialer.Dialer, skip map[*dialer.Dialer]struct{}, activateLazy bool, site string, allowLastResort bool, applyHoldDown bool, path *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	if path != nil && len(g.nestedMembers) != 0 {
		path.ensureMemo()
		if key, ok := nestedMemoKey(g, networkType, excluded, site, strictIpVersion, activateLazy, allowLastResort, applyHoldDown); ok {
			if hit, found := path.memo.get(key, skip); found {
				path.restoreMemoPath(hit)
				return hit.d, hit.latency, hit.network, hit.stable, hit.err
			}
			defer func() {
				path.memo.put(key, path.captureMemo(d, latency, selectedNetworkType, stable, err, skipCopy(skip)))
			}()
		}
	}
	if activateLazy {
		g.activateLazyCheck()
	}
	path.addSticky(g, networkType)
	path.setNetwork(networkType)
	combined := mergeDialerSkip(excluded, skip)
	if applyHoldDown && !(g.qualityEnforced() && StickyKey(site) != "" && networkType != nil && networkType.L4Proto == consts.L4ProtoStr_TCP) {
		if pinned, extra, hit := g.stickyOverride(site, networkType, excluded, path); hit {
			if !dialerSkipped(pinned, combined) {
				selected := preferAlternateSelectionNetworkType(pinned, networkType)
				path.setNetwork(selected)
				return pinned, 0, selected, true, nil
			}
			// A parent-level skip rejected the trial candidate before any
			// connection was made; that is not evidence against the node.
			path.abandonRecovery()
		} else if extra != nil && extra != excluded {
			combined = mergeDialerSkip(extra, combined)
		}
	}
	d, latency, selectedNetworkType, stable, err = g.selectWithExclusionResultCore(networkType, strictIpVersion, combined, activateLazy, site, applyHoldDown, path)
	if allowLastResort && errors.Is(err, ErrNoAliveDialer) && skipBeyondExcluded(combined, excluded) {
		d, latency, selectedNetworkType, stable, err = g.selectWithExclusionResultCore(networkType, strictIpVersion, mergeDialerSkip(excluded, nil), activateLazy, site, false, path)
	}
	if err == nil && selectedNetworkType != nil {
		path.setNetwork(selectedNetworkType)
	}
	return d, latency, selectedNetworkType, stable, err
}

func (g *DialerGroup) selectWithExclusionResultCore(networkType *dialer.NetworkType, strictIpVersion bool, skip map[*dialer.Dialer]struct{}, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	if len(g.nestedMembers) != 0 {
		return g.selectNestedWithExclusionResult(networkType, strictIpVersion, skip, activateLazy, site, applyHoldDown, path)
	}
	state := g.currentSelectionState()
	policy := state.policy
	d, latency, selectedNetworkType, stable, err = g._select(networkType, state, policy, skip, !activateLazy)
	if !strictIpVersion && errors.Is(err, ErrNoAliveDialer) {
		nt := *networkType
		nt.IpVersion = (consts.IpVersion_X - networkType.IpVersion.ToIpVersionType()).ToIpVersionStr()
		d, latency, selectedNetworkType, stable, err = g._select(&nt, state, policy, skip, !activateLazy)
	}
	if err == nil {
		return d, latency, selectedNetworkType, stable, nil
	}
	if errors.Is(err, ErrNoAliveDialer) && len(g.Dialers) == 1 &&
		policy.Policy != consts.DialerSelectionPolicy_FirstAlive &&
		policy.Policy != consts.DialerSelectionPolicy_Fallback {
		if d, _, selectedNetworkType, stable, err = g._select(networkType, state, DialerSelectionPolicy{
			Policy:     consts.DialerSelectionPolicy_Fixed,
			FixedIndex: 0,
		}, skip); err != nil {
			return nil, 0, nil, false, err
		}
		return d, dialer.Timeout, selectedNetworkType, stable, nil
	}
	return nil, latency, selectedNetworkType, false, err
}

func (g *DialerGroup) selectNestedWithExclusionResult(networkType *dialer.NetworkType, strictIpVersion bool, skip map[*dialer.Dialer]struct{}, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	policy := g.currentSelectionState().policy
	d, latency, selectedNetworkType, stable, err = g.selectNested(networkType, policy, skip, activateLazy, site, applyHoldDown, path)
	if !strictIpVersion && errors.Is(err, ErrNoAliveDialer) {
		nt := *networkType
		nt.IpVersion = (consts.IpVersion_X - networkType.IpVersion.ToIpVersionType()).ToIpVersionStr()
		return g.selectNested(&nt, policy, skip, activateLazy, site, applyHoldDown, path)
	}
	return d, latency, selectedNetworkType, stable, err
}

func (g *DialerGroup) selectNested(networkType *dialer.NetworkType, policy DialerSelectionPolicy, skip map[*dialer.Dialer]struct{}, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	if len(g.nestedMembers) == 0 {
		return nil, 0, nil, false, fmt.Errorf("nested group %q has no members", g.Name)
	}
	networkTypes, count := g.selectionNetworkTypes(networkType, policy)
	for i := range count {
		d, latency, selectedNetworkType, stable, err = g.selectNestedForNetworkType(&networkTypes[i], policy, skip, activateLazy, site, applyHoldDown, path)
		if err == nil {
			return d, latency, selectedNetworkType, stable, nil
		}
		if !errors.Is(err, ErrNoAliveDialer) {
			return nil, latency, selectedNetworkType, false, err
		}
	}
	return nil, time.Hour, nil, false, ErrNoAliveDialer
}

func (g *DialerGroup) pickNestedMember(networkType *dialer.NetworkType, policy consts.DialerSelectionPolicy, member dialerGroupMember, skip map[*dialer.Dialer]struct{}, fixed bool, activateLazy bool, site string, applyHoldDown bool, parent *selectPathBuilder) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, sub selectPathBuilder, err error) {
	sub = childSelectPath(parent)
	d, latency, selectedNetworkType, stable, err = g.selectNestedMember(networkType, policy, member, skip, fixed, activateLazy, site, applyHoldDown, &sub)
	return d, latency, selectedNetworkType, stable, sub, err
}

func (g *DialerGroup) selectNestedForNetworkType(networkType *dialer.NetworkType, policy DialerSelectionPolicy, skip map[*dialer.Dialer]struct{}, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (*dialer.Dialer, time.Duration, *dialer.NetworkType, bool, error) {
	switch policy.Policy {
	case consts.DialerSelectionPolicy_Fixed:
		if policy.FixedIndex < 0 || policy.FixedIndex >= len(g.nestedMembers) {
			return nil, 0, nil, false, fmt.Errorf("selected nested group member index is out of range")
		}
		member := g.nestedMembers[policy.FixedIndex]
		d, latency, selectedNetworkType, stable, sub, err := g.pickNestedMember(networkType, policy.Policy, member, skip, true, activateLazy, site, applyHoldDown, path)
		if err == nil {
			path.adopt(member, &sub)
		}
		return d, latency, selectedNetworkType, stable, err

	case consts.DialerSelectionPolicy_Random:
		start := fastrand.Intn(len(g.nestedMembers))
		for offset := range len(g.nestedMembers) {
			member := g.nestedMembers[(start+offset)%len(g.nestedMembers)]
			d, latency, selectedNetworkType, _, sub, err := g.pickNestedMember(networkType, policy.Policy, member, skip, false, activateLazy, site, applyHoldDown, path)
			if err == nil {
				path.adopt(member, &sub)
				return d, latency, selectedNetworkType, false, nil
			}
			if !errors.Is(err, ErrNoAliveDialer) {
				return nil, latency, selectedNetworkType, false, err
			}
		}
		return nil, time.Hour, nil, false, ErrNoAliveDialer

	case consts.DialerSelectionPolicy_FirstAlive:
		for _, member := range g.nestedMembers {
			d, latency, selectedNetworkType, stable, sub, err := g.pickNestedMember(networkType, policy.Policy, member, skip, false, activateLazy, site, applyHoldDown, path)
			if err == nil {
				path.adopt(member, &sub)
				return d, latency, selectedNetworkType, stable, nil
			}
			if !errors.Is(err, ErrNoAliveDialer) {
				return nil, latency, selectedNetworkType, false, err
			}
		}
		return nil, time.Hour, nil, false, ErrNoAliveDialer

	case consts.DialerSelectionPolicy_Fallback:
		var degraded *dialer.Dialer
		var degradedNetworkType *dialer.NetworkType
		var degradedLatency time.Duration
		var degradedStable bool
		var degradedMember dialerGroupMember
		degradedPath := childSelectPath(path)
		for _, member := range g.nestedMembers {
			d, latency, selectedNetworkType, stable, sub, err := g.pickNestedMember(networkType, policy.Policy, member, skip, false, activateLazy, site, applyHoldDown, path)
			if err == nil {
				if g.nestedLeafFallbackAdmission(d, selectedNetworkType) == dialer.AdmissionAlive {
					degradedPath.abandonRecovery()
					path.adopt(member, &sub)
					return d, latency, selectedNetworkType, stable, nil
				}
				if degraded == nil {
					degraded, degradedLatency, degradedNetworkType, degradedStable = d, latency, selectedNetworkType, stable
					degradedMember = member
					degradedPath = sub
				} else {
					sub.abandonRecovery()
				}
				continue
			}
			if !errors.Is(err, ErrNoAliveDialer) {
				degradedPath.abandonRecovery()
				return nil, latency, selectedNetworkType, false, err
			}
		}
		if degraded != nil {
			path.adopt(degradedMember, &degradedPath)
			return degraded, degradedLatency, degradedNetworkType, degradedStable, nil
		}
		return nil, time.Hour, nil, false, ErrNoAliveDialer

	case consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_UrlTest:
		needPicks := g.checkTolerance > 0
		var picks []nestedMinPick
		var best nestedMinPick
		best.latency = time.Hour
		for _, member := range g.nestedMembers {
			d, latency, memberNetworkType, stable, sub, err := g.pickNestedMember(networkType, policy.Policy, member, skip, false, activateLazy, site, applyHoldDown, path)
			if err == nil {
				pick := nestedMinPick{d: d, latency: latency, network: memberNetworkType, stable: stable, member: member, path: sub}
				if needPicks {
					picks = append(picks, pick)
				}
				if best.d == nil || latency < best.latency {
					if !needPicks {
						best.path.abandonRecovery()
					}
					best = pick
				} else if !needPicks {
					pick.path.abandonRecovery()
				}
				continue
			}
			if !errors.Is(err, ErrNoAliveDialer) {
				// Tokens taken while evaluating earlier members will never
				// get a connection now.
				best.path.abandonRecovery()
				for i := range picks {
					picks[i].path.abandonRecovery()
				}
				return nil, latency, memberNetworkType, false, err
			}
		}
		if best.d == nil {
			return nil, time.Hour, nil, false, ErrNoAliveDialer
		}
		if needPicks {
			best = g.preferNestedIncumbent(networkType, skip, picks, best)
			for i := range picks {
				if picks[i].path.trial != best.path.trial {
					picks[i].path.abandonRecovery()
				}
			}
		}
		if activateLazy {
			g.storeNestedIncumbent(networkType, best.d)
		}
		path.adopt(best.member, &best.path)
		return best.d, best.latency, best.network, best.stable, nil
	default:
		return nil, 0, nil, false, fmt.Errorf("unsupported DialerSelectionPolicy: %v", policy.Policy)
	}
}

func (g *DialerGroup) betterThanIncumbent(candidate, incumbent time.Duration) bool {
	return dialer.LatencyBeatsIncumbent(candidate, incumbent, g.checkTolerance)
}

type nestedMinPick struct {
	d       *dialer.Dialer
	latency time.Duration
	network *dialer.NetworkType
	stable  bool
	member  dialerGroupMember
	path    selectPathBuilder
}

func nestedIncumbentIndex(networkType *dialer.NetworkType) int {
	if networkType == nil {
		return -1
	}
	idx := networkType.Index()
	if idx < 0 || idx >= 8 {
		return -1
	}
	return idx
}

func (g *DialerGroup) loadNestedIncumbent(networkType *dialer.NetworkType) *dialer.Dialer {
	idx := nestedIncumbentIndex(networkType)
	if g == nil || idx < 0 {
		return nil
	}
	return g.nestedIncumbent[idx].Load()
}

func (g *DialerGroup) storeNestedIncumbent(networkType *dialer.NetworkType, d *dialer.Dialer) {
	idx := nestedIncumbentIndex(networkType)
	if g == nil || idx < 0 {
		return
	}
	g.nestedIncumbent[idx].Store(d)
}

func nestedPickOf(picks []nestedMinPick, d *dialer.Dialer) (nestedMinPick, bool) {
	if d == nil {
		return nestedMinPick{}, false
	}
	for _, pick := range picks {
		if pick.d == d {
			return pick, true
		}
	}
	return nestedMinPick{}, false
}

func (g *DialerGroup) preferNestedIncumbent(networkType *dialer.NetworkType, skip map[*dialer.Dialer]struct{}, picks []nestedMinPick, best nestedMinPick) nestedMinPick {
	if g.checkTolerance <= 0 || best.d == nil {
		return best
	}
	inc := g.loadNestedIncumbent(networkType)
	if pick, ok := nestedPickOf(picks, inc); ok {
		return g.chooseNestedIncumbent(skip, best, pick)
	}
	incSet := g.MustGetAliveDialerSet(networkType)
	inc = g.concreteForNestedIncumbent(incSet.CachedMinDialer())
	if pick, ok := nestedPickOf(picks, inc); ok {
		return g.chooseNestedIncumbent(skip, best, pick)
	}
	return best
}

func (g *DialerGroup) chooseNestedIncumbent(skip map[*dialer.Dialer]struct{}, best, inc nestedMinPick) nestedMinPick {
	if inc.d == nil || inc.d == best.d {
		return best
	}
	if _, skipped := skip[inc.d]; skipped {
		return best
	}
	if g.betterThanIncumbent(best.latency, inc.latency) {
		return best
	}
	return inc
}

func (g *DialerGroup) selectNestedMember(networkType *dialer.NetworkType, policy consts.DialerSelectionPolicy, member dialerGroupMember, skip map[*dialer.Dialer]struct{}, fixed bool, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (*dialer.Dialer, time.Duration, *dialer.NetworkType, bool, error) {
	first := childSelectPath(path)
	d, latency, selectedNetworkType, stable, err := member.selectForNestedGroup(networkType, policy, skip, fixed, activateLazy, site, applyHoldDown, &first)
	// A non-fixed parent asked this child to skip failed/hold-down leaves.
	// Fixed children ignore skip by design, so the concrete leaf must be
	// rejected here or fallback never reaches the next parent member.
	if err == nil && d != nil && !fixed && dialerSkipped(d, skip) {
		first.abandonRecovery()
		return nil, time.Hour, nil, false, ErrNoAliveDialer
	}
	if err == nil && d != nil && activateLazy {
		d.ActivateCheck()
	}
	// Fixed parent selection keeps the established flat-group contract: the
	// explicit user choice is returned even when a health view currently marks
	// it unavailable. The parent view still runs for observability and reload.
	if err != nil || len(g.parentHealthViews) == 0 || policy == consts.DialerSelectionPolicy_Fixed {
		if err == nil {
			path.take(&first)
		} else {
			first.abandonRecovery()
		}
		return d, latency, selectedNetworkType, stable, err
	}
	if g.parentHealthViewAlive(d, selectedNetworkType) {
		latency = g.parentHealthViewSelectionLatency(d, selectedNetworkType, policy, latency, member.annotation)
		path.take(&first)
		return d, latency, selectedNetworkType, stable, nil
	}
	// The parent health view rejected this leaf; the child's trial, if any,
	// never gets a connection.
	first.abandonRecovery()

	// A parent rejection is local to the parent health view. Give a non-fixed
	// child one opportunity to select another concrete leaf before this parent
	// proceeds to its next declared member. A fixed child remains fixed intent.
	if member.group != nil && member.group.GetSelectionPolicy() != consts.DialerSelectionPolicy_Fixed {
		retry := childSelectPath(path)
		retrySkip := mergeDialerSkip(d, skip)
		d, latency, selectedNetworkType, stable, err = member.selectForNestedGroup(networkType, policy, retrySkip, false, activateLazy, site, applyHoldDown, &retry)
		if err == nil && !dialerSkipped(d, skip) && g.parentHealthViewAlive(d, selectedNetworkType) {
			latency = g.parentHealthViewSelectionLatency(d, selectedNetworkType, policy, latency, member.annotation)
			path.take(&retry)
			return d, latency, selectedNetworkType, stable, nil
		}
		retry.abandonRecovery()
		if err != nil && !errors.Is(err, ErrNoAliveDialer) {
			return nil, latency, selectedNetworkType, false, err
		}
	}
	return nil, time.Hour, nil, false, ErrNoAliveDialer
}

func (g *DialerGroup) parentHealthViewAlive(concrete *dialer.Dialer, networkType *dialer.NetworkType) bool {
	if concrete == nil || networkType == nil {
		return false
	}
	if skipsParentHealthAdmission(concrete) {
		return true
	}
	view, ok := g.parentHealthViews[concrete]
	return ok && view != nil && view.MustGetAlive(networkType)
}

// skipsParentHealthAdmission reports leaves that a parent HTTP/DNS health
// layer must not admit or reject. Builtin REJECT/block is constructed with
// DisableCheck and has no proxy link; probing it can only fail, which would
// drop the Mihomo fallback member. DIRECT remains probeable.
func skipsParentHealthAdmission(d *dialer.Dialer) bool {
	if d == nil || !d.DisableCheck {
		return false
	}
	property := d.Property()
	return property != nil && property.Name == consts.OutboundBlock.String() && property.Link == ""
}

func (g *DialerGroup) parentHealthViewSelectionLatency(concrete *dialer.Dialer, networkType *dialer.NetworkType, policy consts.DialerSelectionPolicy, fallback time.Duration, annotation *dialer.Annotation) time.Duration {
	switch policy {
	case consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_UrlTest:
	default:
		return fallback
	}
	view := g.parentHealthViews[concrete]
	if view == nil {
		return fallback
	}
	latency, ok := view.SelectionLatency(networkType, policy)
	if !ok {
		return fallback
	}
	if annotation != nil {
		latency += annotation.AddLatency
	}
	return latency
}

func (m dialerGroupMember) selectForNestedGroup(networkType *dialer.NetworkType, policy consts.DialerSelectionPolicy, skip map[*dialer.Dialer]struct{}, fixed bool, activateLazy bool, site string, applyHoldDown bool, path *selectPathBuilder) (*dialer.Dialer, time.Duration, *dialer.NetworkType, bool, error) {
	if m.group != nil {
		childSkip := skip
		if applyHoldDown {
			childSkip = mergeSkipMaps(skip, m.group.siteHoldDownSet(site, networkType))
		}
		return m.group.selectWithSkip(networkType, true, nil, childSkip, activateLazy, site, false, applyHoldDown, path)
	}
	if m.dialer == nil {
		return nil, 0, nil, false, fmt.Errorf("nested group member has no selectable dialer")
	}
	selectedNetworkType := preferAlternateSelectionNetworkType(m.dialer, networkType)
	if fixed {
		return m.dialer, 0, selectedNetworkType, true, nil
	}
	if dialerSkipped(m.dialer, skip) || !m.dialer.MustGetAlive(networkType) {
		return nil, time.Hour, nil, false, ErrNoAliveDialer
	}
	if policy == consts.DialerSelectionPolicy_Random {
		return m.dialer, 0, selectedNetworkType, true, nil
	}
	if policy == consts.DialerSelectionPolicy_FirstAlive || policy == consts.DialerSelectionPolicy_Fallback {
		return m.dialer, 0, selectedNetworkType, true, nil
	}
	latency, ok := m.dialer.SelectionLatency(networkType, policy)
	if !ok {
		latency = time.Hour
	}
	if m.annotation != nil {
		latency += m.annotation.AddLatency
	}
	return m.dialer, latency, selectedNetworkType, true, nil
}

func (g *DialerGroup) _select(networkType *dialer.NetworkType, state *dialerGroupSelectionState, policy DialerSelectionPolicy, skip map[*dialer.Dialer]struct{}, peek ...bool) (d *dialer.Dialer, latency time.Duration, selectedNetworkType *dialer.NetworkType, stable bool, err error) {
	if len(g.Dialers) == 0 {
		if policy.Policy == consts.DialerSelectionPolicy_FirstAlive ||
			policy.Policy == consts.DialerSelectionPolicy_Fallback {
			return nil, 0, nil, false, ErrNoAliveDialer
		}
		return nil, 0, nil, false, fmt.Errorf("no dialer in this group")
	}
	switch policy.Policy {
	case consts.DialerSelectionPolicy_Random:
		networkTypes, count := g.selectionNetworkTypes(networkType, policy)
		for i := range count {
			a := state.aliveDialerSets[networkTypes[i].Index()]
			d := a.GetRandSkipping(skip)
			if d != nil {
				selected := preferAlternateSelectionNetworkType(d, &networkTypes[i])
				return d, 0, selected, false, nil
			}
		}
		return nil, time.Hour, nil, false, ErrNoAliveDialer

	case consts.DialerSelectionPolicy_FirstAlive:
		return g.selectFirstAdmitted(networkType, state, skip, false)

	case consts.DialerSelectionPolicy_Fallback:
		return g.selectFirstAdmitted(networkType, state, skip, true)

	case consts.DialerSelectionPolicy_Fixed:
		// Fixed policy represents explicit user intent to use a specific dialer.
		// It ignores the skip set because user configuration takes precedence
		// over automatic exclusion. Even if the dialer is marked as skipped,
		// Fixed policy returns it as configured.
		if policy.FixedIndex < 0 || policy.FixedIndex >= len(g.Dialers) {
			return nil, 0, nil, false, fmt.Errorf("selected dialer index is out of range")
		}
		selected := preferAlternateSelectionNetworkType(g.Dialers[policy.FixedIndex], networkType)
		return g.Dialers[policy.FixedIndex], 0, selected, true, nil

	case consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_UrlTest:
		networkTypes, count := g.selectionNetworkTypes(networkType, policy)
		for i := range count {
			a := state.aliveDialerSets[networkTypes[i].Index()]
			var d *dialer.Dialer
			var latency time.Duration
			if len(peek) > 0 && peek[0] {
				d, latency = a.PeekMinLatencySkipping(skip)
			} else {
				d, latency = a.GetMinLatencySkipping(skip)
			}
			if d != nil {
				selected := preferAlternateSelectionNetworkType(d, &networkTypes[i])
				return d, latency, selected, true, nil
			}
		}
		return nil, time.Hour, nil, false, ErrNoAliveDialer

	default:
		return nil, 0, nil, false, fmt.Errorf("unsupported DialerSelectionPolicy: %v", policy)
	}
}

func (g *DialerGroup) selectFirstAdmitted(networkType *dialer.NetworkType, state *dialerGroupSelectionState, skip map[*dialer.Dialer]struct{}, preferAlive bool) (*dialer.Dialer, time.Duration, *dialer.NetworkType, bool, error) {
	networkTypes, count := g.selectionNetworkTypes(networkType, state.policy)
	for i := range count {
		a := state.aliveDialerSets[networkTypes[i].Index()]
		if a == nil {
			continue
		}
		var degraded *dialer.Dialer
		var degradedNetworkType *dialer.NetworkType
		for _, d := range g.Dialers {
			if d == nil || dialerSkipped(d, skip) || !a.IsAlive(d) {
				continue
			}
			selected := preferAlternateSelectionNetworkType(d, &networkTypes[i])
			if !preferAlive || d.FallbackAdmission(&networkTypes[i]) == dialer.AdmissionAlive {
				return d, 0, selected, true, nil
			}
			if degraded == nil {
				degraded = d
				degradedNetworkType = selected
			}
		}
		if degraded != nil {
			return degraded, 0, degradedNetworkType, true, nil
		}
	}
	return nil, time.Hour, nil, false, ErrNoAliveDialer
}

func (g *DialerGroup) selectionNetworkTypes(networkType *dialer.NetworkType, policy DialerSelectionPolicy) (networkTypes [3]dialer.NetworkType, count int) {
	networkTypes[0] = *networkType
	count = 1

	if policy.Policy == consts.DialerSelectionPolicy_Fixed ||
		networkType.L4Proto != consts.L4ProtoStr_UDP ||
		networkType.EffectiveUdpHealthDomain() != dialer.UdpHealthDomainData {
		return networkTypes, count
	}

	// If data-plane UDP has no alive dialer, retry selection against DNS UDP
	// first, then shared TCP health for the same IP family. A successful real
	// UDP flow will revive the data-UDP domain via ReportAvailableTraffic.
	networkTypes[count] = dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       networkType.IpVersion,
		IsDns:           true,
		UdpHealthDomain: dialer.UdpHealthDomainDns,
	}
	count++
	networkTypes[count] = dialer.NetworkType{
		L4Proto:   consts.L4ProtoStr_TCP,
		IpVersion: networkType.IpVersion,
	}
	count++
	return networkTypes, count
}

func (g *DialerGroup) currentSelectionState() *dialerGroupSelectionState {
	state := g.selectionState.Load()
	if state == nil {
		return &dialerGroupSelectionState{}
	}
	return state
}

func (g *DialerGroup) buildSelectionState(policy DialerSelectionPolicy, setAlive bool) *dialerGroupSelectionState {
	state := &dialerGroupSelectionState{
		policy: policy,
	}
	if !g.needsAliveState(policy.Policy) {
		return state
	}

	specs := standardSelectionNetworkTypes()
	keys := dialer.StandardHealthKeys()

	for i, nt := range specs {
		networkType := *nt
		set := dialer.NewAliveDialerSet(
			g.log, g.Name, &networkType, g.checkTolerance, policy.Policy,
			g.Dialers, g.dialersAnnotations,
			func(networkType *dialer.NetworkType) func(alive bool) {
				return func(alive bool) { g.aliveChangeCallback(alive, networkType, false) }
			}(&networkType),
			false,
		)
		if setAlive {
			for _, d := range g.Dialers {
				set.NotifyLatencyChange(d, d.MustGetAlive(&networkType))
			}
		}
		state.aliveDialerSets[keys[i].CollectionIndex()] = set
		if networkType.L4Proto == consts.L4ProtoStr_TCP {
			if networkType.IpVersion == consts.IpVersionStr_4 {
				state.aliveDialerSets[dialer.IdxDnsTcp4] = set
			} else {
				state.aliveDialerSets[dialer.IdxDnsTcp6] = set
			}
		}
	}
	return state
}

func (g *DialerGroup) needsAliveState(policy consts.DialerSelectionPolicy) bool {
	return g.healthCheckEnabled || policyNeedsAliveState(policy)
}

func (g *DialerGroup) registerAliveDialerSets(aliveDialerSets [8]*dialer.AliveDialerSet) {
	for _, d := range g.Dialers {
		for _, a := range aliveDialerSets {
			d.RegisterAliveDialerSet(a)
		}
	}
}

func (g *DialerGroup) unregisterAliveDialerSets(aliveDialerSets [8]*dialer.AliveDialerSet) {
	for _, d := range g.Dialers {
		for _, a := range aliveDialerSets {
			d.UnregisterAliveDialerSet(a)
		}
	}
}

func policyNeedsAliveState(policy consts.DialerSelectionPolicy) bool {
	switch policy {
	case consts.DialerSelectionPolicy_Random,
		consts.DialerSelectionPolicy_FirstAlive,
		consts.DialerSelectionPolicy_Fallback,
		consts.DialerSelectionPolicy_MinLastLatency,
		consts.DialerSelectionPolicy_MinAverage10Latencies,
		consts.DialerSelectionPolicy_MinMovingAverageLatencies,
		consts.DialerSelectionPolicy_UrlTest:
		return true
	case consts.DialerSelectionPolicy_Fixed:
		return false
	default:
		panic(fmt.Sprintf("unexpected dialer selection policy: %v", policy))
	}
}

func uniqueAliveDialerSets(aliveDialerSets [8]*dialer.AliveDialerSet) []*dialer.AliveDialerSet {
	unique := make(map[*dialer.AliveDialerSet]struct{}, len(aliveDialerSets))
	var sets []*dialer.AliveDialerSet
	for _, set := range aliveDialerSets {
		if set == nil {
			continue
		}
		if _, ok := unique[set]; ok {
			continue
		}
		unique[set] = struct{}{}
		sets = append(sets, set)
	}
	return sets
}

func standardSelectionNetworkTypes() [6]*dialer.NetworkType {
	keys := dialer.StandardHealthKeys()
	var networkTypes [6]*dialer.NetworkType
	for i, key := range keys {
		networkTypes[i] = key.NetworkType()
	}
	return networkTypes
}

func preferAlternateSelectionNetworkType(d *dialer.Dialer, networkType *dialer.NetworkType) *dialer.NetworkType {
	if d == nil || networkType == nil {
		return networkType
	}
	if d.MustGetAlive(networkType) {
		return networkType
	}
	altType := alternateNetworkType(networkType)
	if altType == nil {
		return networkType
	}
	if d.MustGetAlive(altType) {
		return altType
	}
	return networkType
}

func alternateNetworkType(networkType *dialer.NetworkType) *dialer.NetworkType {
	if networkType == nil {
		return nil
	}
	switch networkType.IpVersion {
	case consts.IpVersionStr_4:
		alt := *networkType
		alt.IpVersion = consts.IpVersionStr_6
		return &alt
	case consts.IpVersionStr_6:
		alt := *networkType
		alt.IpVersion = consts.IpVersionStr_4
		return &alt
	default:
		return nil
	}
}

// PeekResolveDNSCandidate avoids sticky/hold-down updates and lazy health
// activation. Its single speculative leaf never binds the subsequent flow.
func (g *DialerGroup) PeekResolveDNSCandidate(nt *dialer.NetworkType) (*dialer.Dialer, error) {
	if g == nil || nt == nil {
		return nil, ErrNoAliveDialer
	}
	var path selectPathBuilder
	d, _, _, _, err := g.selectWithSkip(nt, false, nil, nil, false, "", false, false, &path)
	return d, err
}

// CheckToleranceMs returns the configured hysteresis tolerance in milliseconds.
func (g *DialerGroup) CheckToleranceMs() int64 {
	if g == nil {
		return 0
	}
	return g.checkTolerance.Milliseconds()
}

// QualityMode returns the configured local TCP quality mode (e.g. "observe", "enforce").
func (g *DialerGroup) QualityMode() string {
	if g == nil || g.quality == nil {
		return ""
	}
	return g.quality.options.Mode
}

// LazyCheck reports whether health checks for this group are lazily activated.
func (g *DialerGroup) LazyCheck() bool {
	if g == nil {
		return false
	}
	return g.lazyCheck
}
