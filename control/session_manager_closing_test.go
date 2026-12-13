/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/routing"
	"golang.org/x/sys/unix"
)

type fakeConnStateStore struct {
	mu          sync.Mutex
	entries     map[bpfTuplesKey]bpfConnState
	failUpdates map[bpfTuplesKey]error
}

func newFakeConnStateStore() *fakeConnStateStore {
	return &fakeConnStateStore{entries: make(map[bpfTuplesKey]bpfConnState)}
}

func (f *fakeConnStateStore) LookupConnState(key *bpfTuplesKey, out *bpfConnState) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	val, ok := f.entries[*key]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*out = val
	return nil
}

func (f *fakeConnStateStore) UpdateConnState(key *bpfTuplesKey, val *bpfConnState, flags ebpf.MapUpdateFlags) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failUpdates[*key]; err != nil {
		return err
	}
	_, exists := f.entries[*key]
	if flags == ebpf.UpdateExist && !exists {
		return ebpf.ErrKeyNotExist
	}
	f.entries[*key] = *val
	return nil
}

func (f *fakeConnStateStore) BatchDeleteConnState(keys []bpfTuplesKey) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	deleted := 0
	for _, k := range keys {
		if _, ok := f.entries[k]; ok {
			delete(f.entries, k)
			deleted++
		}
	}
	return deleted, nil
}

func (f *fakeConnStateStore) get(key bpfTuplesKey) (bpfConnState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.entries[key]
	return v, ok
}

func TestReleaseFlowMarksProxiedConnStateClosingAndDeletesDirect(t *testing.T) {
	const nowNs uint64 = 50_000_000_000
	primaryMap := &ebpf.Map{}
	primaryStore := newFakeConnStateStore()

	manager := NewSessionManager(context.Background())
	defer manager.Close()
	manager.udpBPF.Store(&bpfObjects{bpfMaps: bpfMaps{ConnStateMap: primaryMap}})
	manager.testConnStateOps = func(m *ebpf.Map) bpfConnStateStore {
		if m == primaryMap {
			return primaryStore
		}
		return nil
	}
	manager.testMonotonicNow = func() (uint64, error) {
		return nowNs, nil
	}

	runtime := newEgressRuntime(nil, nil)
	defer runtime.releaseOwner()

	src := netip.MustParseAddrPort("192.0.2.10:41001")
	dst := netip.MustParseAddrPort("198.51.100.10:443")
	proxiedKey := bpfTuplesKeyFromAddrPorts(src, dst, unix.IPPROTO_TCP)
	unusedReverseKey := bpfTuplesKeyFromAddrPorts(dst, src, unix.IPPROTO_TCP)
	directKey := bpfTuplesKeyFromAddrPorts(netip.MustParseAddrPort("192.0.2.10:41002"), dst, unix.IPPROTO_TCP)
	unroutedKey := bpfTuplesKeyFromAddrPorts(netip.MustParseAddrPort("192.0.2.10:41003"), dst, unix.IPPROTO_TCP)

	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = 1_000_000_000
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	primaryStore.entries[proxiedKey] = proxiedVal

	var directVal bpfConnState
	directVal.LastSeenNs = 1_000_000_000
	directVal.SeenNonSyn = 1
	directVal.Meta.Data.HasRouting = 1
	directVal.Meta.Data.Outbound = uint8(consts.OutboundDirect)
	primaryStore.entries[directKey] = directVal

	var unroutedVal bpfConnState
	unroutedVal.LastSeenNs = 1_000_000_000
	unroutedVal.Meta.Data.HasRouting = 0
	unroutedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	primaryStore.entries[unroutedKey] = unroutedVal

	proxiedFlow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 101},
		nil,
		TcpFlowBinding{},
		runtime,
		[]bpfTuplesKey{proxiedKey, unusedReverseKey},
		src,
		dst,
	)
	if err != nil {
		t.Fatalf("adopt proxied flow: %v", err)
	}
	directFlow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 102},
		nil,
		TcpFlowBinding{},
		runtime,
		[]bpfTuplesKey{directKey, unroutedKey},
		netip.MustParseAddrPort("192.0.2.10:41002"),
		dst,
	)
	if err != nil {
		t.Fatalf("adopt direct flow: %v", err)
	}

	proxiedFlow.finish()
	directFlow.finish()

	gotProxied, ok := primaryStore.get(proxiedKey)
	if !ok {
		t.Fatal("proxied conn_state entry was deleted on releaseFlow; want TCP_STATE_CLOSING cooldown")
	}
	if gotProxied.State != tcpConnStateClosing {
		t.Fatalf("proxied state = %d, want %d (tcpConnStateClosing)", gotProxied.State, tcpConnStateClosing)
	}
	if gotProxied.LastSeenNs != nowNs {
		t.Fatalf("proxied LastSeenNs = %d, want refreshed monotonic %d", gotProxied.LastSeenNs, nowNs)
	}
	if _, ok := primaryStore.get(unusedReverseKey); ok {
		t.Fatal("unused reverse key should not be created in conn_state_map")
	}
	if _, ok := primaryStore.get(directKey); ok {
		t.Fatal("OUTBOUND_DIRECT conn_state entry should be deleted immediately on releaseFlow")
	}
	if _, ok := primaryStore.get(unroutedKey); ok {
		t.Fatal("unrouted conn_state entry should be deleted immediately on releaseFlow")
	}
	if got := tcpConnStateExpireTimeoutNs(gotProxied.State, gotProxied.SeenNonSyn, 0, 0, false); got != tcpConnStateTimeoutClosing.Nanoseconds() {
		t.Fatalf("closing timeout = %d, want %d", got, tcpConnStateTimeoutClosing.Nanoseconds())
	}
}

func TestReleaseFlowRespectsSharedPinAndMigratedMaps(t *testing.T) {
	const nowNs uint64 = 75_000_000_000
	primaryMap := &ebpf.Map{}
	distinctMigratedMap := &ebpf.Map{}
	primaryStore := newFakeConnStateStore()
	migratedStore := newFakeConnStateStore()

	manager := NewSessionManager(context.Background())
	defer manager.Close()
	primaryBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: primaryMap}}
	migratedBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: distinctMigratedMap}}
	manager.udpBPF.Store(primaryBPF)
	manager.testConnStateOps = func(m *ebpf.Map) bpfConnStateStore {
		switch m {
		case primaryMap:
			return primaryStore
		case distinctMigratedMap:
			return migratedStore
		default:
			return nil
		}
	}
	manager.testMonotonicNow = func() (uint64, error) {
		return nowNs, nil
	}

	runtime := newEgressRuntime(nil, nil)
	defer runtime.releaseOwner()

	src := netip.MustParseAddrPort("192.0.2.11:42001")
	dst := netip.MustParseAddrPort("198.51.100.11:443")
	sharedKey := bpfTuplesKeyFromAddrPorts(src, dst, unix.IPPROTO_TCP)
	uniqueKey := bpfTuplesKeyFromAddrPorts(netip.MustParseAddrPort("192.0.2.11:42002"), dst, unix.IPPROTO_TCP)

	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = 2_000_000_000
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	primaryStore.entries[sharedKey] = proxiedVal
	primaryStore.entries[uniqueKey] = proxiedVal
	migratedStore.entries[sharedKey] = proxiedVal
	migratedStore.entries[uniqueKey] = proxiedVal

	flowA, err := manager.adoptTCP(
		&memoryLayoutConn{id: 201},
		nil,
		TcpFlowBinding{},
		runtime,
		[]bpfTuplesKey{sharedKey, uniqueKey},
		src,
		dst,
	)
	if err != nil {
		t.Fatalf("adopt flowA: %v", err)
	}
	flowB, err := manager.adoptTCP(
		&memoryLayoutConn{id: 202},
		nil,
		TcpFlowBinding{},
		runtime,
		[]bpfTuplesKey{sharedKey},
		src,
		dst,
	)
	if err != nil {
		t.Fatalf("adopt flowB: %v", err)
	}

	// Simulate migration into both an alias of primaryBPF and a distinct map.
	flowA.repinConnStateMapsForRollback(primaryBPF)
	flowA.repinConnStateMapsForRollback(migratedBPF)

	// Releasing flowA leaves sharedKey pinned by flowB, while uniqueKey transitions
	// to TCP_STATE_CLOSING on both primaryMap and distinctMigratedMap without
	// being clobbered by the primaryBPF alias entry in flowA.migratedBpf.
	flowA.finish()

	gotShared, ok := primaryStore.get(sharedKey)
	if !ok || gotShared.State != 0 {
		t.Fatalf("sharedKey state while flowB still alive = %+v (exists=%v), want State=0 untouched", gotShared, ok)
	}
	if migShared, ok := migratedStore.get(sharedKey); !ok || migShared.State != 0 {
		t.Fatalf("migrated sharedKey state while flowB still alive = %+v (exists=%v), want State=0 untouched", migShared, ok)
	}

	for name, store := range map[string]*fakeConnStateStore{
		"primary":  primaryStore,
		"migrated": migratedStore,
	} {
		gotUnique, ok := store.get(uniqueKey)
		if !ok {
			t.Fatalf("%s store deleted uniqueKey instead of marking TCP_STATE_CLOSING", name)
		}
		if gotUnique.State != tcpConnStateClosing || gotUnique.LastSeenNs != nowNs {
			t.Fatalf("%s uniqueKey = %+v, want State=%d LastSeenNs=%d", name, gotUnique, tcpConnStateClosing, nowNs)
		}
	}

	flowB.finish()
	gotShared, ok = primaryStore.get(sharedKey)
	if !ok || gotShared.State != tcpConnStateClosing || gotShared.LastSeenNs != nowNs {
		t.Fatalf("sharedKey after flowB finish = %+v (exists=%v), want TCP_STATE_CLOSING at %d", gotShared, ok, nowNs)
	}
}

func TestReleaseFlowDeduplicatesMigratedMapAliasByMapID(t *testing.T) {
	const nowNs uint64 = 90_000_000_000
	primaryMap := &ebpf.Map{}
	aliasedPrimaryMap := &ebpf.Map{}
	distinctMigratedMap := &ebpf.Map{}
	aliasedDistinctMap := &ebpf.Map{}

	primaryStore := newFakeConnStateStore()
	distinctStore := newFakeConnStateStore()
	var opsCalls struct {
		mu     sync.Mutex
		counts map[*ebpf.Map]int
	}
	opsCalls.counts = make(map[*ebpf.Map]int)

	manager := NewSessionManager(context.Background())
	defer manager.Close()
	primaryBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: primaryMap}}
	aliasedPrimaryBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: aliasedPrimaryMap}}
	distinctBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: distinctMigratedMap}}
	aliasedDistinctBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: aliasedDistinctMap}}

	manager.udpBPF.Store(primaryBPF)
	manager.testConnStateMapID = func(m *ebpf.Map) (ebpf.MapID, bool) {
		switch m {
		case primaryMap, aliasedPrimaryMap:
			return ebpf.MapID(42), true
		case distinctMigratedMap, aliasedDistinctMap:
			return ebpf.MapID(99), true
		default:
			return 0, false
		}
	}
	manager.testConnStateOps = func(m *ebpf.Map) bpfConnStateStore {
		opsCalls.mu.Lock()
		opsCalls.counts[m]++
		opsCalls.mu.Unlock()
		switch m {
		case primaryMap, aliasedPrimaryMap:
			return primaryStore
		case distinctMigratedMap, aliasedDistinctMap:
			return distinctStore
		default:
			return nil
		}
	}
	manager.testMonotonicNow = func() (uint64, error) {
		return nowNs, nil
	}

	runtime := newEgressRuntime(nil, nil)
	defer runtime.releaseOwner()

	src := netip.MustParseAddrPort("192.0.2.12:42010")
	dst := netip.MustParseAddrPort("198.51.100.12:443")
	key := bpfTuplesKeyFromAddrPorts(src, dst, unix.IPPROTO_TCP)

	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = 3_000_000_000
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	primaryStore.entries[key] = proxiedVal
	distinctStore.entries[key] = proxiedVal

	flow, err := manager.adoptTCP(&memoryLayoutConn{id: 250}, nil, TcpFlowBinding{}, runtime, []bpfTuplesKey{key}, src, dst)
	if err != nil {
		t.Fatalf("adoptTCP: %v", err)
	}
	flow.repinConnStateMapsForRollback(aliasedPrimaryBPF)
	flow.repinConnStateMapsForRollback(distinctBPF)
	flow.repinConnStateMapsForRollback(aliasedDistinctBPF)

	opsCalls.mu.Lock()
	clear(opsCalls.counts)
	opsCalls.mu.Unlock()

	flow.finish()

	opsCalls.mu.Lock()
	primaryCalls := opsCalls.counts[primaryMap]
	aliasedPrimaryCalls := opsCalls.counts[aliasedPrimaryMap]
	distinctCalls := opsCalls.counts[distinctMigratedMap]
	aliasedDistinctCalls := opsCalls.counts[aliasedDistinctMap]
	opsCalls.mu.Unlock()

	if primaryCalls != 1 {
		t.Fatalf("primaryMap ops calls = %d, want 1", primaryCalls)
	}
	if aliasedPrimaryCalls != 0 {
		t.Fatalf("aliasedPrimaryMap ops calls = %d, want 0 (must skip MapID matching primary)", aliasedPrimaryCalls)
	}
	if distinctCalls != 1 || aliasedDistinctCalls != 0 {
		t.Fatalf("distinct ops calls = (%d, alias=%d), want (1, 0)", distinctCalls, aliasedDistinctCalls)
	}

	for name, store := range map[string]*fakeConnStateStore{
		"primary":  primaryStore,
		"distinct": distinctStore,
	} {
		got, ok := store.get(key)
		if !ok || got.State != tcpConnStateClosing || got.LastSeenNs != nowNs {
			t.Fatalf("%s store state = %+v (exists=%v), want TCP_STATE_CLOSING at %d", name, got, ok, nowNs)
		}
	}
}

func TestReleaseFlowRealConnStateClosingAndJanitorExpire(t *testing.T) {
	f := newReloadRetirementCleanupFixture(t)
	f.manager.udpBPF.Store(f.plane.core.bpf.Load())

	nowNs, err := monotonicNowNano()
	if err != nil {
		t.Fatalf("monotonicNowNano: %v", err)
	}

	dst := netip.MustParseAddrPort("198.51.100.30:443")
	proxiedSrc := netip.MustParseAddrPort("192.0.2.30:43001")
	directSrc := netip.MustParseAddrPort("192.0.2.30:43002")
	proxiedKey := bpfTuplesKeyFromAddrPorts(proxiedSrc, dst, unix.IPPROTO_TCP)
	directKey := bpfTuplesKeyFromAddrPorts(directSrc, dst, unix.IPPROTO_TCP)

	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = nowNs - uint64(30*time.Second)
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	if err := f.connState.Update(&proxiedKey, &proxiedVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed proxied conn_state: %v", err)
	}

	var directVal bpfConnState
	directVal.LastSeenNs = nowNs - uint64(30*time.Second)
	directVal.SeenNonSyn = 1
	directVal.Meta.Data.HasRouting = 1
	directVal.Meta.Data.Outbound = uint8(consts.OutboundDirect)
	if err := f.connState.Update(&directKey, &directVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed direct conn_state: %v", err)
	}

	runtime := newEgressRuntime(nil, nil)
	defer runtime.releaseOwner()

	proxiedFlow, err := f.manager.adoptTCP(&memoryLayoutConn{id: 301}, nil, TcpFlowBinding{}, runtime, []bpfTuplesKey{proxiedKey}, proxiedSrc, dst)
	if err != nil {
		t.Fatalf("adopt proxied: %v", err)
	}
	directFlow, err := f.manager.adoptTCP(&memoryLayoutConn{id: 302}, nil, TcpFlowBinding{}, runtime, []bpfTuplesKey{directKey}, directSrc, dst)
	if err != nil {
		t.Fatalf("adopt direct: %v", err)
	}

	proxiedFlow.finish()
	directFlow.finish()

	if connStateExists(f.connState, directKey) {
		t.Fatal("direct TCP entry must be deleted immediately on finish")
	}
	var got bpfConnState
	if err := f.connState.Lookup(&proxiedKey, &got); err != nil {
		t.Fatalf("proxied entry missing after finish: %v", err)
	}
	if got.State != tcpConnStateClosing {
		t.Fatalf("proxied state = %d, want %d", got.State, tcpConnStateClosing)
	}
	if got.LastSeenNs < nowNs {
		t.Fatalf("proxied LastSeenNs = %d, want >= %d", got.LastSeenNs, nowNs)
	}

	// Janitor cleanup while within closing cooldown must keep the entry.
	f.plane.cleanupConnStateMapBeforeLocked(false, 0)
	if !connStateExists(f.connState, proxiedKey) {
		t.Fatal("fresh TCP_STATE_CLOSING entry must survive janitor before 10s timeout")
	}

	// Simulate expiration past tcpConnStateTimeoutClosing; janitor must reclaim it.
	got.LastSeenNs = nowNs - uint64(tcpConnStateTimeoutClosing+time.Second)
	if err := f.connState.Update(&proxiedKey, &got, ebpf.UpdateExist); err != nil {
		t.Fatalf("age closing entry: %v", err)
	}
	f.plane.cleanupConnStateMapBeforeLocked(false, 0)
	var lookupAfter bpfConnState
	if err := f.connState.Lookup(&proxiedKey, &lookupAfter); !stderrors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("expired closing entry lookup err = %v, want ErrKeyNotExist", err)
	}
}

// TestFlowRuntimeMigratesAcrossMultipleConsecutiveReloads verifies that a live
// TCP flow can migrate across 3+ consecutive reloads without being blocked by a
// single-use migrateOnce, while keeping generation refcounts, dialer leases,
// and partial/repeated BPF conn_state_map pin refcounts symmetric on finish.
func TestFlowRuntimeMigratesAcrossMultipleConsecutiveReloads(t *testing.T) {
	const nowNs uint64 = 120_000_000_000
	primaryMap := &ebpf.Map{}
	map2 := &ebpf.Map{}
	map3 := &ebpf.Map{}
	map4 := &ebpf.Map{}

	primaryStore := newFakeConnStateStore()
	store2 := newFakeConnStateStore()
	store3 := newFakeConnStateStore()
	store4 := newFakeConnStateStore()

	src := netip.MustParseAddrPort("192.168.10.20:51000")
	dst := netip.MustParseAddrPort("203.0.113.8:443")
	key1 := bpfTuplesKeyFromAddrPorts(src, dst, unix.IPPROTO_TCP)
	key2 := bpfTuplesKeyFromAddrPorts(dst, src, unix.IPPROTO_TCP)
	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = 2_000_000_000
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	// Seed only key1 in primaryStore initially to verify partial (1-of-2) repin
	// symmetry when releaseFlow unpins.
	primaryStore.entries[key1] = proxiedVal

	manager := NewSessionManager(context.Background())
	defer manager.Close()
	primaryBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: primaryMap}}
	bpf2 := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: map2}}
	bpf3 := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: map3}}
	bpf4 := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: map4}}
	manager.udpBPF.Store(primaryBPF)
	manager.testMonotonicNow = func() (uint64, error) { return nowNs, nil }
	manager.testConnStateOps = func(m *ebpf.Map) bpfConnStateStore {
		switch m {
		case primaryMap:
			return primaryStore
		case map2:
			return store2
		case map3:
			return store3
		case map4:
			return store4
		default:
			return nil
		}
	}

	makeRuntime := func() (*egressRuntime, *dialer.Dialer) {
		d := &dialer.Dialer{}
		rt := newEgressRuntime(nil, nil)
		rt.configureResources(nil, []*dialer.Dialer{d}, nil)
		return rt, d
	}
	rt1, d1 := makeRuntime()
	rt2, d2 := makeRuntime()
	rt3, d3 := makeRuntime()
	rt4, d4 := makeRuntime()

	var binding TcpFlowBinding
	binding.Route.PolicyEpoch = routing.PolicyEpoch(1)
	binding.Egress.Dialer = d1

	flow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 401},
		nil,
		binding,
		rt1,
		[]bpfTuplesKey{key1, key2},
		src,
		dst,
	)
	if err != nil {
		t.Fatalf("adoptTCP: %v", err)
	}

	// Reload 1: epoch 1 -> 2 (partial 1-of-2 key repin into bpf2).
	migrated, remaining := manager.MigrateGeneration(1, 2, bpf2, rt2)
	if migrated != 1 || remaining != 0 {
		t.Fatalf("reload 1 MigrateGeneration = (%d, %d), want (1, 0)", migrated, remaining)
	}
	// Duplicate call for already-migrated epoch 1 must be a no-op.
	if m2, r2 := manager.MigrateGeneration(1, 2, bpf2, rt2); m2 != 0 || r2 != 0 {
		t.Fatalf("duplicate reload 1 MigrateGeneration = (%d, %d), want (0, 0)", m2, r2)
	}

	// Add key2 before Reload 2 so bpf3 receives both keys, and test Reload 3
	// reusing bpf3 (same map pointer) followed by Reload 4 into distinct bpf4.
	primaryStore.mu.Lock()
	primaryStore.entries[key2] = proxiedVal
	primaryStore.mu.Unlock()

	// Reload 2: epoch 2 -> 3 (both keys repinned into bpf3).
	migrated, remaining = manager.MigrateGeneration(2, 3, bpf3, rt3)
	if migrated != 1 || remaining != 0 {
		t.Fatalf("reload 2 MigrateGeneration = (%d, %d), want (1, 0)", migrated, remaining)
	}
	// Reload 3: epoch 3 -> 4 (reuses bpf3 map pointer, verifying dedup).
	migrated, remaining = manager.MigrateGeneration(3, 4, bpf3, rt3)
	if migrated != 1 || remaining != 0 {
		t.Fatalf("reload 3 MigrateGeneration = (%d, %d), want (1, 0)", migrated, remaining)
	}
	// Reload 4: epoch 4 -> 5 (distinct bpf4 + rt4).
	migrated, remaining = manager.MigrateGeneration(4, 5, bpf4, rt4)
	if migrated != 1 || remaining != 0 {
		t.Fatalf("reload 4 MigrateGeneration = (%d, %d), want (1, 0)", migrated, remaining)
	}

	if got := flow.Binding().Route.PolicyEpoch; got != 5 {
		t.Fatalf("flow PolicyEpoch = %d, want 5", got)
	}
	if rt1.dialerRefs[d1] != 0 || rt2.dialerRefs[d2] != 0 || rt3.dialerRefs[d3] != 0 || rt4.dialerRefs[d4] != 1 {
		t.Fatalf("dialerRefs = [%d %d %d %d], want [0 0 0 1]",
			rt1.dialerRefs[d1], rt2.dialerRefs[d2], rt3.dialerRefs[d3], rt4.dialerRefs[d4])
	}

	// Verify generation table has only epoch 5 with count 1.
	manager.generationsMu.Lock()
	genCount := len(manager.generations)
	epoch5State := manager.generations[5]
	epoch5Count := 0
	if epoch5State != nil {
		epoch5Count = epoch5State.active
	}
	manager.generationsMu.Unlock()
	if genCount != 1 || epoch5Count != 1 {
		t.Fatalf("generations len=%d epoch5=%d, want len=1 epoch5=1", genCount, epoch5Count)
	}

	// Finish flow and confirm every runtime, generation, pin shard, and map is clean.
	flow.finish()

	if rt4.dialerRefs[d4] != 0 || rt4.refs != 1 {
		t.Fatalf("after finish rt4 dialerRefs=%d refs=%d, want 0 and 1", rt4.dialerRefs[d4], rt4.refs)
	}
	if manager.pinnedShards[tuplesShardIndex(&key1)].has(key1) {
		t.Fatal("key1 still pinned after flow finish")
	}
	if manager.pinnedShards[tuplesShardIndex(&key2)].has(key2) {
		t.Fatal("key2 still pinned after flow finish")
	}
	for name, st := range map[string]*fakeConnStateStore{
		"primary": primaryStore,
		"map2":    store2,
		"map3":    store3,
		"map4":    store4,
	} {
		got, ok := st.get(key1)
		if !ok || got.State != tcpConnStateClosing || got.LastSeenNs != nowNs {
			t.Fatalf("%s key1 = %+v (ok=%v), want TCP_STATE_CLOSING at %d", name, got, ok, nowNs)
		}
	}
}

func TestFlowRuntimePartialUpdateFailureRepinUnpinsSymmetrically(t *testing.T) {
	const nowNs uint64 = 150_000_000_000
	primaryMap := &ebpf.Map{}
	map2 := &ebpf.Map{}

	primaryStore := newFakeConnStateStore()
	store2 := newFakeConnStateStore()

	src1 := netip.MustParseAddrPort("192.168.10.30:52000")
	dst1 := netip.MustParseAddrPort("203.0.113.9:443")
	key1 := bpfTuplesKeyFromAddrPorts(src1, dst1, unix.IPPROTO_TCP)
	key2 := bpfTuplesKeyFromAddrPorts(dst1, src1, unix.IPPROTO_TCP)
	src2 := netip.MustParseAddrPort("192.168.10.31:52001")
	dst2 := netip.MustParseAddrPort("203.0.113.10:443")
	key3 := bpfTuplesKeyFromAddrPorts(src2, dst2, unix.IPPROTO_TCP)

	var proxiedVal bpfConnState
	proxiedVal.LastSeenNs = 2_000_000_000
	proxiedVal.SeenNonSyn = 1
	proxiedVal.Meta.Data.HasRouting = 1
	proxiedVal.Meta.Data.Outbound = uint8(consts.OutboundUserDefinedMin)
	primaryStore.entries[key1] = proxiedVal
	primaryStore.entries[key2] = proxiedVal
	// Simulate UpdateConnState failing on the second key (e.g. map full).
	store2.failUpdates = map[bpfTuplesKey]error{key2: unix.ENOSPC}

	manager := NewSessionManager(context.Background())
	defer manager.Close()
	primaryBPF := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: primaryMap}}
	bpf2 := &bpfObjects{bpfMaps: bpfMaps{ConnStateMap: map2}}
	manager.udpBPF.Store(primaryBPF)
	manager.testMonotonicNow = func() (uint64, error) { return nowNs, nil }
	manager.testConnStateOps = func(m *ebpf.Map) bpfConnStateStore {
		switch m {
		case primaryMap:
			return primaryStore
		case map2:
			return store2
		default:
			return nil
		}
	}

	makeRuntime := func() (*egressRuntime, *dialer.Dialer) {
		d := &dialer.Dialer{}
		rt := newEgressRuntime(nil, nil)
		rt.configureResources(nil, []*dialer.Dialer{d}, nil)
		return rt, d
	}
	rt1, d1 := makeRuntime()
	rt2, _ := makeRuntime()

	var binding1 TcpFlowBinding
	binding1.Route.PolicyEpoch = routing.PolicyEpoch(1)
	binding1.Egress.Dialer = d1
	flow1, err := manager.adoptTCP(&memoryLayoutConn{id: 501}, nil, binding1, rt1, []bpfTuplesKey{key1, key2}, src1, dst1)
	if err != nil {
		t.Fatalf("adoptTCP flow1: %v", err)
	}
	// Sibling flow shares key2 so any over-unpin on flow1 release would
	// prematurely drop key2's pin refcount.
	flow2, err := manager.adoptTCP(&memoryLayoutConn{id: 502}, nil, binding1, rt1, []bpfTuplesKey{key3, key2}, src2, dst2)
	if err != nil {
		t.Fatalf("adoptTCP flow2: %v", err)
	}

	rePinned := flow1.repinConnStateMapsForRollback(bpf2)
	if len(rePinned) != 1 || rePinned[0] != key1 {
		t.Fatalf("repinConnStateMapsForRollback = %v, want [%v]", rePinned, key1)
	}

	pinCount := func(k bpfTuplesKey) int {
		sh := &manager.pinnedShards[tuplesShardIndex(&k)]
		sh.mu.Lock()
		defer sh.mu.Unlock()
		return sh.keys[k]
	}

	// Pin refcounts must be: key1=2 (adopt + repin), key2=2 (flow1 + flow2, NOT repinned).
	if got := pinCount(key1); got != 2 {
		t.Fatalf("key1 pin count = %d, want 2", got)
	}
	if got := pinCount(key2); got != 2 {
		t.Fatalf("key2 pin count = %d, want 2", got)
	}

	// Releasing flow1 must unpin key1 twice (down to 0) and key2 only once (leaving flow2's pin).
	flow1.finish()
	if manager.pinnedShards[tuplesShardIndex(&key1)].has(key1) {
		t.Fatal("key1 still pinned after flow1 finish")
	}
	if got := pinCount(key2); got != 1 {
		t.Fatalf("key2 pin count after flow1 finish = %d, want 1 (owned by flow2)", got)
	}
	// Keep rt2 referenced cleanly and finish flow2 to assert full cleanup.
	_ = rt2
	flow2.finish()
	if manager.pinnedShards[tuplesShardIndex(&key2)].has(key2) {
		t.Fatal("key2 still pinned after flow2 finish")
	}
	if manager.pinnedShards[tuplesShardIndex(&key3)].has(key3) {
		t.Fatal("key3 still pinned after flow2 finish")
	}
}
