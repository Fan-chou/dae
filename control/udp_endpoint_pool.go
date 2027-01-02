/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
)

var (
	ErrEndpointFailed             = fmt.Errorf("endpoint creation recently failed (negative cache)")
	errUdpEndpointAdmissionClosed = stderrors.New("udp endpoint admission closed")
	errUdpBlocked                 = stderrors.New("udp flow blocked by policy")
)

func isBuiltinBlockUdpSelection(res *proxyDialResult) bool {
	if res == nil {
		return false
	}
	if res.OutboundIndex == consts.OutboundBlock {
		return true
	}
	if res.Dialer != nil {
		if prop := res.Dialer.Property(); prop != nil && prop.Link == "" && prop.Name == "block" {
			return true
		}
	}
	return false
}

// udpEndpointCreateShardCount is the number of sharded mutexes that guard
// concurrent endpoint creation. Because a creation lock is held across the
// dial (up to DefaultDialTimeout), unrelated keys hashing to the same shard
// queue behind it; a larger shard count keeps
// that head-of-line blocking negligible under high concurrent-create rates.
const (
	udpEndpointCreateShardCount      = 1024
	udpEndpointJanitorInterval       = 250 * time.Millisecond
	udpEndpointJanitorMaxInterval    = 30 * time.Second
	udpEndpointPendingReplyPeerLimit = 8
	udpEndpointReplyCacheSlots       = 4
	udpEndpointRetryMinRemaining     = 200 * time.Millisecond
)

type UdpHandler func(ue *UdpEndpoint, data []byte, from netip.AddrPort) error

type udpConnStateOwner interface {
	RetainUdpConnStateTuples(keys []bpfTuplesKey)
	TransferRetainedUdpConnStateTuplesFrom(previous udpConnStateOwner, keys []bpfTuplesKey)
	ReleaseUdpConnStateTuples(keys []bpfTuplesKey) error
}

type udpPassivePin struct {
	addr   netip.AddrPort
	target string
}

type udpPassivePinState struct {
	pinned    atomic.Pointer[udpPassivePin]
	cache     *proxyResolveDNSPinCache
	key       string
	fakeStore *FakeIPStore
}

type UdpEndpoint struct {
	replyStage  atomic.Int32
	prepared    atomic.Bool
	crossFamily *UDPCrossFamilyStore
	conn        netproxy.PacketConn
	// writeBatch, when non-nil, aggregates outgoing datagrams and flushes
	// them through the transport's batched writer (netproxy.PacketBatchWriter,
	// e.g. sendmmsg on direct UDP). See udp_write_batch.go.
	writeBatch                      *udpWriteBatchAggregator
	replyDrought                    *udpReplyDroughtFlow // belongs to the creating generation
	rebuildPeers                    atomic.Pointer[udpRebuildPeers]
	rebuildLifecycleMu              sync.Mutex // retirement versus recovery publication only
	rebuildLineage, rebuildRevision uint64     // immutable before adoption
	expiresAtNano                   atomic.Int64
	handler                         UdpHandler
	// NatTimeout is guarded by natTimeoutMu after endpoint creation.
	NatTimeout   time.Duration
	natTimeoutMu sync.Mutex
	closeOnce    sync.Once
	closeErr     error

	// lastRefreshNano tracks the last TTL refresh time for throttling.
	// Reduces atomic store + time.Now() frequency under high QPS from every packet to ~5/sec max.
	lastRefreshNano atomic.Int64

	// writeDeadlineArmedAtNano tracks when the proxy-side write deadline was
	// last armed, so the hot path pays one SetWriteDeadline per half-interval
	// window instead of one syscall per packet.
	writeDeadlineArmedAtNano atomic.Int64

	// hasReply indicates the upstream side has replied at least once.
	// Before this flips true, the endpoint is still probing and must not
	// use the normal sliding NAT lifetime.
	hasReply atomic.Bool
	// Last successful local send and downstream reply timestamps. A pause
	// does not by itself invalidate the endpoint or its remote identity.
	lastSendNano  atomic.Int64
	lastReplyNano atomic.Int64
	// hasSent indicates the endpoint has already forwarded at least one client
	// packet successfully. Once a flow reaches this point, control-plane health
	// probes should not tear it down proactively; only data-plane errors,
	// transport lifecycle end, or NAT timeout should retire it.
	hasSent atomic.Bool
	// initialWriteMu serializes the transition from a probing endpoint to one
	// that has forwarded traffic. Health invalidation must not retire an
	// endpoint between a successful first socket write and hasSent becoming true.
	initialWriteMu       sync.Mutex
	initialWritesPending atomic.Int32
	respConnMu           sync.Mutex

	// pendingReplyPeers keeps a small ring of recently written upstream peers
	// while the endpoint is still probing. The first reply must match one of
	// these peers before the endpoint is promoted to established state.
	pendingReplyMu        sync.Mutex
	pendingReplyPeers     [udpEndpointPendingReplyPeerLimit]netip.AddrPort
	pendingReplyPeerCount int
	pendingReplyPeerNext  int

	Dialer            *dialer.Dialer
	Outbound          *outbound.DialerGroup
	flowRouteBinding  UdpRouteBinding
	flowNetwork       string
	flowBindingSet    bool
	flowBindingDialIP bool

	// Non-empty indicates this UDP Endpoint is related with a sniffed domain.
	SniffedDomain   string
	DialTarget      string
	resolveDNSState *udpResolveDNSState
	passivePin      *udpPassivePinState
	// quicIdentified is set when this endpoint forwarded identified QUIC
	// (Initial, sniffer session, or persisted mark). Later 1-RTT packets
	// keep that identity after the sniffer expires.
	quicIdentified atomic.Bool

	routingMu         sync.RWMutex
	routingCacheDst   netip.AddrPort
	routingCacheProto uint8
	hasRoutingCache   bool
	routingCache      bpfRoutingResult

	lAddr netip.AddrPort
	// respConn is a cached Anyfrom socket used to send responses back to the client.
	// This avoids repeated pool lookups and bind syscalls in the hot path.
	respConn *Anyfrom
	// fullConeRespCache keeps a tiny bindAddr-keyed Anyfrom cache for full-cone
	// reply reinjection. This preserves safety for multi-peer sessions while
	// still skipping repeated pool lookups on hot reply paths.
	fullConeRespCacheMu   sync.Mutex
	fullConeRespCache     [udpEndpointReplyCacheSlots]udpEndpointResponseCacheEntry
	fullConeRespCacheNext int
	udpConnStateMu        sync.Mutex
	udpConnStateTuples    map[bpfTuplesKey]struct{}
	udpConnStateLastPair  atomic.Pointer[udpConnStateTuplePairSnapshot]
	udpConnStateClosed    bool
	udpConnStateOwner     udpConnStateOwner
	drainTracker          *controlPlaneDrainTracker
	drainRelease          func()

	log *logrus.Logger

	dead         atomic.Bool
	failed       atomic.Bool
	stickyFailed atomic.Bool

	softErrorCount      int
	writeSoftErrorCount atomic.Int32
	pmtudHintsSent      atomic.Int32

	// Transport-owned packet receiver ("push mode"): when the conn supports
	// netproxy.PacketReceiver it delivers packets through handleReceivedPacket
	// instead of a blocking ReadFrom loop, and the bounded reply queue below
	// feeds the shared replySender goroutine. ReadFrom-loop endpoints keep
	// their queue as read-loop locals and never touch these fields.
	receiverMu   sync.Mutex // guards receiverStop
	receiverStop func()
	receiveMu    sync.Mutex // serializes concurrent receiver deliveries

	replyQueueMu     sync.Mutex // guards replyQueueCh vs teardown
	replyQueueCh     chan *udpEndpointReply
	replyQueueDone   chan struct{}
	replyQueueStop   chan struct{} // sender error signal; nobody listens in this mode
	replyQueueClosed bool

	// poolRef and poolKey allow hard-failure paths to self-remove from the pool
	// immediately. Soft read-loop exits intentionally keep the endpoint cached so
	// active flows continue to follow the old timer-based reuse model.
	poolRef *UdpEndpointPool
	poolKey UdpEndpointKey

	dialerGeneration    uint64
	dialerGenerationRef *atomic.Uint64
	endpointNetworkType dialer.NetworkType
	lifecycleProfile    UdpLifecycleProfile
	// transportDone stores a <-chan struct{} once the transport lifecycle is
	// indexed. atomic.Value avoids carrying a mutex in every endpoint.
	transportDone     atomic.Value
	sessionRuntime    *UDPFlowRuntime
	pinnedTarget      *udpPinnedTargetIdentity
	pmtudPeers        atomic.Pointer[udpPmtudPeers]
	pmtudHintLastNano atomic.Int64
}

// UdpEndpointKey is the pool key. Dst=0 for Full-Cone NAT, non-zero for
// destination-affine flows such as QUIC or userspace-routed UDP. RouteScope is
// only populated when UDP routing depends on packet metadata that userspace
// cannot safely infer from payload reuse alone.
type UdpEndpointKey struct {
	Src        netip.AddrPort
	Dst        netip.AddrPort
	RouteScope udpEndpointRouteScope
}

func (ue *UdpEndpoint) identifiedQuic() bool {
	return ue != nil && ue.quicIdentified.Load()
}

func (ue *UdpEndpoint) markIdentifiedQuic() {
	if ue != nil {
		ue.quicIdentified.Store(true)
	}
}

type udpEndpointCreateFlight struct {
	done chan struct{}
	ue   *UdpEndpoint
	err  error
}

type udpEndpointPoolShard struct {
	mu       sync.RWMutex
	pool     map[UdpEndpointKey]*UdpEndpoint
	inflight map[UdpEndpointKey]*udpEndpointCreateFlight
}

func (s *udpEndpointPoolShard) inflightLocked() map[UdpEndpointKey]*udpEndpointCreateFlight {
	if s.inflight == nil {
		s.inflight = make(map[UdpEndpointKey]*udpEndpointCreateFlight)
	}
	return s.inflight
}

// poolLocked returns the shard's endpoint map, creating it on first use.
// Shard maps stay nil until the shard holds an endpoint so the per-shard
// preallocation cost tracks the endpoint count, not the shard count; the
// shard's mu must be held for writing by the caller.
func (s *udpEndpointPoolShard) poolLocked() map[UdpEndpointKey]*UdpEndpoint {
	if s.pool == nil {
		s.pool = make(map[UdpEndpointKey]*UdpEndpoint)
	}
	return s.pool
}

type udpEndpointDialerBucket struct {
	mu        sync.RWMutex
	endpoints map[*UdpEndpoint]struct{}
}

type udpEndpointTransportBucket struct {
	mu        sync.RWMutex
	endpoints map[*UdpEndpoint]struct{}
	watchOnce sync.Once
	stop      chan struct{}
	stopOnce  sync.Once
	done      chan struct{}
	closed    bool
}

type udpEndpointDialerNetworkKey struct {
	dialer      *dialer.Dialer
	networkType dialer.NetworkType
}

// UdpEndpointPool is a UDP connection pool.
type UdpEndpointPool struct {
	rebuildOverrides    sync.Map // target-specific key -> process-owned peer claim
	hasRebuildOverrides atomic.Bool
	hasPinnedDNSRebuild atomic.Bool
	count               atomic.Int64
	shards              [udpEndpointCreateShardCount]udpEndpointPoolShard
	janitorOnce         sync.Once
	janitorStop         chan struct{}
	janitorDone         chan struct{}
	dialerIndex         sync.Map // map[udpEndpointDialerNetworkKey]*udpEndpointDialerBucket
	dialerEpoch         sync.Map // map[udpEndpointDialerNetworkKey]*atomic.Uint64
	fallbackLeases      sync.Map // map[*UdpEndpoint]udpFallbackDirectLease
	transportIndex      sync.Map // map[<-chan struct{}]*udpEndpointTransportBucket
	transportWatchMu    sync.RWMutex
}

// udpEndpointAdmissionGate keeps endpoint publication ordered with forced
// control-plane retirement. GetOrCreate holds a read lease for its full
// operation, while CloseAndWait prevents later leases and drains earlier ones.
type udpEndpointAdmissionGate struct {
	mu     sync.RWMutex
	closed atomic.Bool
}

func (g *udpEndpointAdmissionGate) tryAcquire() bool {
	if g == nil {
		return true
	}
	if g.closed.Load() {
		return false
	}
	g.mu.RLock()
	if g.closed.Load() {
		g.mu.RUnlock()
		return false
	}
	return true
}

func (g *udpEndpointAdmissionGate) release() {
	if g != nil {
		g.mu.RUnlock()
	}
}

func (g *udpEndpointAdmissionGate) closeAndWait() {
	if g == nil {
		return
	}
	g.closed.Store(true)
	g.mu.Lock()
	// This lock/unlock pair waits for in-flight admission checks to finish.
	//nolint:staticcheck // The empty critical section is an intentional synchronization barrier.
	g.mu.Unlock()
}

type UdpEndpointOptions struct {
	crossFamily *UDPCrossFamilyStore
	Ctx         context.Context
	Handler     UdpHandler
	NatTimeout  time.Duration
	// ConnStateOwner releases eBPF UDP conn-state tuples when the endpoint exits.
	ConnStateOwner udpConnStateOwner
	// DrainTracker keeps the creating generation alive while the endpoint remains
	// active. Reusing an endpoint never transfers this ownership.
	DrainTracker *controlPlaneDrainTracker
	// admissionGate prevents endpoint creation after its control plane begins
	// forced retirement and keeps in-flight creation visible to retirement.
	admissionGate *udpEndpointAdmissionGate
	// GetTarget is useful only if the underlay does not support Full-cone.
	GetDialOption func(ctx context.Context) (option *DialOption, err error)
	// Log is the logger to use for endpoint lifecycle events.
	// If nil, logs are discarded.
	Log *logrus.Logger
	// NowNano is an optional pre-calculated timestamp to avoid calling time.Now()
	// in the hot path. If 0, time.Now() will be used.
	NowNano int64
	// sessionManager promotes a successfully dialed endpoint into the
	// process-owned session lifecycle before it is published in the pool.
	sessionManager *SessionManager
	egressRuntime  *egressRuntime
	replyDrought   *udpReplyDroughtObserver
}

var DefaultUdpEndpointPool = NewUdpEndpointPool()

func NewUdpEndpointPool() *UdpEndpointPool {
	p := &UdpEndpointPool{
		janitorStop: make(chan struct{}),
		janitorDone: make(chan struct{}),
	}
	// Shard maps are created lazily on first insert: most shards stay empty
	// on small deployments, and eagerly preallocating a 16-slot map for all
	// udpEndpointCreateShardCount shards costs ~1 MiB of resident heap that
	// scales with the shard count instead of the endpoint count. Reads,
	// len(), and range over a nil map are well-defined no-ops.
	p.startJanitor()
	return p
}

func (p *UdpEndpointPool) setShardEntryLocked(shard *udpEndpointPoolShard, key UdpEndpointKey, ue *UdpEndpoint) {
	m := shard.poolLocked()
	if _, exists := m[key]; !exists {
		p.count.Add(1)
	}
	m[key] = ue
}

func (p *UdpEndpointPool) deleteShardEntryLocked(shard *udpEndpointPoolShard, key UdpEndpointKey) {
	if _, exists := shard.pool[key]; exists {
		delete(shard.pool, key)
		p.count.Add(-1)
	}
}

// Len returns the approximate number of pooled UDP endpoints in O(1) without locking shards.
func (p *UdpEndpointPool) Len() int {
	if p == nil {
		return 0
	}
	return max(0, int(p.count.Load()))
}

func normalizeUdpEndpointPoolNetworkType(networkType dialer.NetworkType) dialer.NetworkType {
	if networkType.L4Proto == "" {
		networkType.L4Proto = consts.L4ProtoStr_UDP
	}
	networkType.IsDns = false
	if networkType.L4Proto == consts.L4ProtoStr_UDP {
		networkType.UdpHealthDomain = dialer.UdpHealthDomainData
	}
	return networkType
}

func (p *UdpEndpointPool) dialerNetworkKey(d *dialer.Dialer, networkType dialer.NetworkType) udpEndpointDialerNetworkKey {
	return udpEndpointDialerNetworkKey{
		dialer:      d,
		networkType: normalizeUdpEndpointPoolNetworkType(networkType),
	}
}

func (p *UdpEndpointPool) endpointDialerNetworkKey(ue *UdpEndpoint) (udpEndpointDialerNetworkKey, bool) {
	if ue == nil || ue.Dialer == nil {
		return udpEndpointDialerNetworkKey{}, false
	}
	return p.dialerNetworkKey(ue.Dialer, udpEndpointNetworkType(ue)), true
}

func (p *UdpEndpointPool) dialerEpochCounter(d *dialer.Dialer, networkType dialer.NetworkType) *atomic.Uint64 {
	if d == nil {
		return nil
	}
	key := p.dialerNetworkKey(d, networkType)
	if counter, ok := p.dialerEpoch.Load(key); ok {
		return counter.(*atomic.Uint64)
	}
	actual, _ := p.dialerEpoch.LoadOrStore(key, &atomic.Uint64{})
	return actual.(*atomic.Uint64)
}

func (p *UdpEndpointPool) currentDialerGeneration(d *dialer.Dialer, networkType dialer.NetworkType) uint64 {
	counter := p.dialerEpochCounter(d, networkType)
	if counter == nil {
		return 0
	}
	return counter.Load()
}

func (p *UdpEndpointPool) forgetDialerEpochs(dialers []*dialer.Dialer) {
	if p == nil || len(dialers) == 0 {
		return
	}
	retired := make(map[*dialer.Dialer]struct{}, len(dialers))
	for _, d := range dialers {
		if d != nil {
			retired[d] = struct{}{}
		}
	}
	p.dialerEpoch.Range(func(rawKey, _ any) bool {
		key, ok := rawKey.(udpEndpointDialerNetworkKey)
		if !ok {
			return true
		}
		if _, exists := retired[key.dialer]; exists {
			p.dialerEpoch.Delete(rawKey)
		}
		return true
	})
}

func (p *UdpEndpointPool) endpointGenerationCurrent(ue *UdpEndpoint) bool {
	if ue == nil || ue.Dialer == nil {
		return true
	}
	if udpEndpointIgnoresDialerHealth(ue) {
		return true
	}
	if ue.dialerGenerationRef == nil {
		return ue.dialerGeneration == p.currentDialerGeneration(ue.Dialer, udpEndpointNetworkType(ue))
	}
	return ue.dialerGeneration == ue.dialerGenerationRef.Load()
}

func (p *UdpEndpointPool) registerEndpoint(ue *UdpEndpoint) {
	if udpEndpointIgnoresDialerHealth(ue) {
		p.registerTransportEndpoint(ue)
		return
	}
	key, ok := p.endpointDialerNetworkKey(ue)
	if ok {
		actual, _ := p.dialerIndex.LoadOrStore(key, &udpEndpointDialerBucket{
			endpoints: make(map[*UdpEndpoint]struct{}),
		})
		bucket := actual.(*udpEndpointDialerBucket)
		bucket.mu.Lock()
		bucket.endpoints[ue] = struct{}{}
		bucket.mu.Unlock()
	}
	p.registerTransportEndpoint(ue)
}

type udpFallbackDirectLease struct {
	group string
	gen   uint64
}

func (p *UdpEndpointPool) setFallbackDirectLease(ue *UdpEndpoint, group string, gen uint64) {
	if p == nil || ue == nil || group == "" || gen == 0 {
		return
	}
	p.fallbackLeases.Store(ue, udpFallbackDirectLease{group: group, gen: gen})
}

func (p *UdpEndpointPool) unregisterEndpoint(ue *UdpEndpoint) {
	p.fallbackLeases.Delete(ue)
	key, ok := p.endpointDialerNetworkKey(ue)
	if ok {
		actual, ok := p.dialerIndex.Load(key)
		if ok {
			bucket := actual.(*udpEndpointDialerBucket)
			bucket.mu.Lock()
			delete(bucket.endpoints, ue)
			// Keep empty buckets for the lifetime of the pool. The key space is tiny
			// (dialer x UDP family), and never deleting avoids a register/unregister
			// race where a newly re-added endpoint could lose its reverse index.
			bucket.mu.Unlock()
		}
	}

	transportDone := endpointTransportDoneChannel(ue)
	if transportDone == nil {
		return
	}
	actual, ok := p.transportIndex.Load(transportDone)
	if !ok {
		return
	}
	bucket := actual.(*udpEndpointTransportBucket)
	bucket.mu.Lock()
	if bucket.closed {
		bucket.mu.Unlock()
		return
	}
	delete(bucket.endpoints, ue)
	empty := len(bucket.endpoints) == 0
	if empty {
		bucket.closed = true
	}
	bucket.mu.Unlock()
	if empty {
		bucket.stopWatching()
		p.transportIndex.CompareAndDelete(transportDone, bucket)
		<-bucket.done
	}
}

func (p *UdpEndpointPool) InvalidateDialerNetworkType(d *dialer.Dialer, networkType *dialer.NetworkType) int {
	if d == nil || networkType == nil {
		return 0
	}
	key := p.dialerNetworkKey(d, *networkType)
	if counter := p.dialerEpochCounter(d, *networkType); counter != nil {
		counter.Add(1)
	}

	actual, ok := p.dialerIndex.Load(key)
	if !ok {
		return 0
	}
	bucket := actual.(*udpEndpointDialerBucket)
	bucket.mu.RLock()
	endpoints := make([]*UdpEndpoint, 0, len(bucket.endpoints))
	for ue := range bucket.endpoints {
		endpoints = append(endpoints, ue)
	}
	bucket.mu.RUnlock()

	removed := 0
	for _, ue := range endpoints {
		if ue.retireIfUnforwardedForDialerHealth() {
			removed++
		}
	}
	return removed
}

// AbortEndpointsOwnedBy closes endpoints whose BPF conn-state tuples belong to
// owner. It is used only after a generation has been forced to retire; normal
// reload draining intentionally leaves existing endpoints owned by their
// creating generation.
func (p *UdpEndpointPool) AbortEndpointsOwnedBy(owner udpConnStateOwner) error {
	if p == nil || owner == nil {
		return nil
	}

	var endpoints []*UdpEndpoint
	for i := range p.shards {
		shard := &p.shards[i]
		shard.mu.Lock()
		for key, ue := range shard.pool {
			if ue == nil || !ue.markDeadIfOwnedBy(owner) {
				continue
			}
			p.deleteShardEntryLocked(shard, key)
			endpoints = append(endpoints, ue)
		}
		shard.mu.Unlock()
	}

	var errs []error
	for _, ue := range endpoints {
		if err := ue.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

// RetireFallbackDirectEndpoints closes cached UDP endpoints opened under a
// degraded fallback-to-DIRECT lease older than minValidGen for groupName.
// Genuine direct endpoints (no fallback lease) are untouched.
func (p *UdpEndpointPool) RetireFallbackDirectEndpoints(groupName string, minValidGen uint64) int {
	if p == nil || groupName == "" || minValidGen == 0 {
		return 0
	}
	var endpoints []*UdpEndpoint
	p.fallbackLeases.Range(func(k, v any) bool {
		ue, ok := k.(*UdpEndpoint)
		lease, lok := v.(udpFallbackDirectLease)
		if !ok || !lok || lease.gen == 0 || lease.gen >= minValidGen || lease.group != groupName {
			return true
		}
		p.fallbackLeases.Delete(ue)
		shard := p.shardFor(ue.poolKey)
		shard.mu.Lock()
		if cur, exists := shard.pool[ue.poolKey]; exists && cur == ue {
			p.deleteShardEntryLocked(shard, ue.poolKey)
		}
		shard.mu.Unlock()
		endpoints = append(endpoints, ue)
		return true
	})
	for _, ue := range endpoints {
		_ = ue.Close()
	}
	return len(endpoints)
}

// Reset clears all cached UDP endpoints.
// Called on reload to prevent stale endpoints from using pre-reload routing state.
// Uses LoadAndDelete for atomic removal that races safely with concurrent GetOrCreate.
func (p *UdpEndpointPool) Reset() {
	for i := range udpEndpointCreateShardCount {
		shard := &p.shards[i]
		shard.mu.Lock()
		toClose := make([]*UdpEndpoint, 0, len(shard.pool))
		for key, ue := range shard.pool {
			p.deleteShardEntryLocked(shard, key)
			if ue != nil {
				toClose = append(toClose, ue)
			}
		}
		shard.mu.Unlock()
		for _, ue := range toClose {
			_ = ue.Close()
		}
	}
	// Closed rebuild owners otherwise keep shadowing ordinary endpoints
	// for the remainder of the recovery window.
	p.rebuildOverrides.Range(func(key, value any) bool {
		slot := value.(*udpRebuildPeer)
		slot.mu.Lock()
		// An endpoint admitted into an already-reset shard can be live.
		if owner := slot.owner.Load(); owner == nil || owner.endpoint.IsDead() {
			p.rebuildOverrides.CompareAndDelete(key, slot)
		}
		slot.mu.Unlock()
		return true
	})
	// Clear index maps by deleting entries rather than reassigning a new
	// sync.Map struct. Struct assignment races with background goroutines
	// (e.g. endpoint retire → unregisterEndpoint) that concurrently Load
	// from the same map.
	p.dialerIndex.Range(func(key, _ any) bool {
		p.dialerIndex.Delete(key)
		return true
	})
	p.dialerEpoch.Range(func(key, _ any) bool {
		p.dialerEpoch.Delete(key)
		return true
	})
	p.stopTransportWatchers()
}

// Close stops the janitor goroutine and clears all pooled endpoints.
// Non-singleton pools must be closed when no longer needed.
func (p *UdpEndpointPool) Close() {
	if p == nil {
		return
	}
	if p.janitorStop != nil {
		select {
		case <-p.janitorStop:
		default:
			close(p.janitorStop)
		}
	}
	if p.janitorDone != nil {
		<-p.janitorDone
	}
	p.Reset()
}

func (p *UdpEndpointPool) Remove(key UdpEndpointKey, udpEndpoint *UdpEndpoint) (err error) {
	return p.remove(key, udpEndpoint, false)
}

// Ordinary write-error cleanup preserves the retired target for the next
// packet too, including when this packet's replacement dial fails.
func (p *UdpEndpointPool) removeForRetry(key UdpEndpointKey, udpEndpoint *UdpEndpoint) error {
	return p.remove(key, udpEndpoint, true)
}

func (p *UdpEndpointPool) remove(key UdpEndpointKey, udpEndpoint *UdpEndpoint, retry bool) error {
	closeEndpoint := func() error {
		if retry {
			udpEndpoint.retire()
			return udpEndpoint.closeErr
		}
		return udpEndpoint.Close()
	}
	shard := p.shardFor(key)
	shard.mu.Lock()
	if ue, ok := shard.pool[key]; !ok || ue != udpEndpoint {
		shard.mu.Unlock()
		_ = closeEndpoint()
		return fmt.Errorf("target udp endpoint is not in the pool")
	}
	p.deleteShardEntryLocked(shard, key)
	shard.mu.Unlock()
	// Close waits for the reply sender; never hold shard.mu across it.
	return closeEndpoint()
}

// udpEndpointPoolGetObserver, when non-nil, is invoked on every Get. Tests
// use it to count per-packet pool lookups; production leaves it nil.
var udpEndpointPoolGetObserver func(UdpEndpointKey)

func (p *UdpEndpointPool) Get(key UdpEndpointKey) (udpEndpoint *UdpEndpoint, ok bool) {
	if observe := udpEndpointPoolGetObserver; observe != nil {
		observe(key)
	}
	shard := p.shardFor(key)
	shard.mu.RLock()
	defer shard.mu.RUnlock()

	ue, ok := shard.pool[key]
	if !ok {
		return nil, ok
	}
	if ue.failed.Load() || ue.IsDead() || (!p.endpointGenerationCurrent(ue) && !p.endpointSurvivesDialerInvalidation(ue)) {
		return nil, false
	}
	return ue, ok
}

// udpCreateBudgetInheritedFromParent reports whether createCtx's deadline is
// the caller's remaining time rather than DefaultDialTimeout. context.WithTimeout
// takes the earlier of parent and the 8s cap, so a parent deadline at or before
// create's is inherited; a later parent leaves the 8s self-cap in force.
func udpCreateBudgetInheritedFromParent(baseCtx, createCtx context.Context) bool {
	parentDL, ok := baseCtx.Deadline()
	if !ok {
		return false
	}
	createDL, createOK := createCtx.Deadline()
	if !createOK {
		return true
	}
	return !parentDL.After(createDL)
}

// createEndpoint dials and registers a new UdpEndpoint for key.
// Callers serialize per-key creation via shard.inflight rather than holding
// shard.mu across blocking selection or network dials.
func (p *UdpEndpointPool) createEndpoint(key UdpEndpointKey, createOption *UdpEndpointOptions) (*UdpEndpoint, error) {
	started := udpCreateWait.start()
	defer udpCreateWait.finish(started)
	if createOption == nil {
		createOption = &UdpEndpointOptions{}
	}
	if createOption.NatTimeout == 0 {
		createOption.NatTimeout = DefaultNatTimeout
	}
	if createOption.Handler == nil {
		return nil, fmt.Errorf("createOption.Handler cannot be nil")
	}

	baseCtx := createOption.Ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	// One end-to-end budget for select, dial, and a leftover retry.
	// resolve_dns already has its own 800ms cap; a second DefaultDialTimeout
	// per stage used to stretch a black-hole create to ~32s.
	createCtx, createCancel := context.WithTimeout(baseCtx, consts.DefaultDialTimeout)
	defer createCancel()
	deadline, hasDeadline := createCtx.Deadline()
	// Distinguish a caller-imposed deadline from this create's own 8s cap.
	// Parent exhaustion must not penalize a newly selected dialer; a first
	// dial that burns the full DefaultDialTimeout still should.
	parentExhausted := func() bool {
		return udpCreateBudgetInheritedFromParent(baseCtx, createCtx) && createCtx.Err() != nil
	}
	retryRemaining := func() time.Duration {
		if !hasDeadline {
			return 0
		}
		return time.Until(deadline)
	}

	selectStarted := udpSelectWait.start()
	dialOption, err := createOption.GetDialOption(createCtx)
	udpSelectWait.finish(selectStarted)
	if err != nil {
		if shouldCacheUdpEndpointCreateFailure(err) && !parentExhausted() {
			p.cacheFailureLocked(key, createOption.Log, err)
		}
		return nil, err
	}
	dialCtx := netproxy.ContextWithUDPReplyAddr(createCtx, dialOption.Target, key.Dst)
	dialStarted := udpDialWait.start()
	udpConn, err := dialOption.Outbound.DialContextWithSelected(dialCtx, dialOption.Dialer, dialOption.Network, dialOption.Target)
	udpDialWait.finish(dialStarted)
	if err != nil {
		transientClosed := stderrors.Is(err, net.ErrClosed) && (baseCtx == nil || baseCtx.Err() == nil)
		if parentExhausted() || stderrors.Is(err, context.Canceled) {
			dialOption.SelectPath.RecoveryAbandon()
		} else if !transientClosed {
			reportUdpEndpointDialCreateFailure(key, dialOption, err)
		} else {
			dialOption.SelectPath.RecoveryAbandon()
		}
		if !parentExhausted() && (shouldForceMarkUnavailableOnProxyDialError(err) || transientClosed) &&
			retryRemaining() >= udpEndpointRetryMinRemaining {
			selectStarted = udpSelectWait.start()
			retryOption, retryErr := createOption.GetDialOption(createCtx)
			udpSelectWait.finish(selectStarted)
			if retryErr == nil {
				dialOption = retryOption
				retryDialCtx := netproxy.ContextWithUDPReplyAddr(createCtx, dialOption.Target, key.Dst)
				dialStarted = udpDialWait.start()
				udpConn, err = dialOption.Outbound.DialContextWithSelected(retryDialCtx, dialOption.Dialer, dialOption.Network, dialOption.Target)
				udpDialWait.finish(dialStarted)
				if err == nil {
					goto dialSuccess
				}
				if parentExhausted() || stderrors.Is(err, context.Canceled) {
					dialOption.SelectPath.RecoveryAbandon()
				} else {
					reportUdpEndpointDialCreateFailure(key, dialOption, err)
				}
			} else {
				err = retryErr
			}
		}
		if shouldCacheUdpEndpointCreateFailure(err) && !parentExhausted() {
			p.cacheFailureLocked(key, createOption.Log, err)
		}
		return nil, err
	}
dialSuccess:
	packetConn, ok := udpConn.(netproxy.PacketConn)
	if !ok {
		dialOption.SelectPath.RecoveryAbandon()
		_ = udpConn.Close()
		return nil, fmt.Errorf("protocol does not support udp")
	}
	ue := newUDPEndpointFromConn(p, key, createOption, dialOption, packetConn)
	rebound, hasRebound := p.rebuildOverride(key)
	if hasRebound && !p.prepareOrdinaryRebuildSuccessor(ue, rebound, dialOption) {
		hasRebound = false
	}
	if hasRebound {
		ue.rebuildLineage = rebound.lineageID
		ue.rebuildRevision = rebound.owner.Load().revision + 1
		if !ue.installRebuildPeer(rebound.peer, rebound) {
			dialOption.SelectPath.RecoveryAbandon()
			_ = ue.Close()
			return nil, errUdpEndpointAdmissionClosed
		}
	}
	if createOption.sessionManager != nil {
		if ue.resolveDNSState != nil {
			ue.resolveDNSState.store = &createOption.sessionManager.resolveDNSRecovery
		}
		if _, err := createOption.sessionManager.adoptUDP(ue, dialOption.Binding, createOption.egressRuntime); err != nil {
			dialOption.SelectPath.RecoveryAbandon()
			_ = packetConn.Close()
			return nil, err
		}
	} else {
		ue.setFlowBinding(dialOption.Binding)
	}
	if createOption.DrainTracker != nil {
		ue.drainRelease = createOption.DrainTracker.Acquire()
	}
	ue.dialerGenerationRef = p.dialerEpochCounter(dialOption.Dialer, ue.endpointNetworkType)
	if ue.dialerGenerationRef != nil {
		ue.dialerGeneration = ue.dialerGenerationRef.Load()
	}

	// Prewarm the initial Anyfrom socket used to reinject replies back to the
	// client. Symmetric endpoints can pin a single fixed socket. Full-cone
	// endpoints still keep their bind-address cache keyed by remote peer, but
	// priming the first dial target removes the cold bind syscall from the
	// earliest reply path that games are sensitive to.
	ue.prewarmResponseConn(dialOption.Target)

	ue.RefreshTtlWithTime(createOption.NowNano)
	if hasRebound {
		if !ue.startTransportReceiver() {
			go ue.startReadLoop()
		}
		if !p.rebindNormalRebuildOwner(key, rebound, ue) {
			_ = ue.Close()
			return nil, errUdpEndpointAdmissionClosed
		}
		return ue, nil
	}

	// Register reverse indexes before publishing into the shard map so a
	// concurrent Reset/Close/Invalidate cannot unregister an endpoint before its
	// index insertion lands and leave a stale bucket entry behind.
	if dialOption.FallbackLeaseGen > 0 {
		p.setFallbackDirectLease(ue, dialOption.FallbackGroup, dialOption.FallbackLeaseGen)
	}
	p.registerEndpoint(ue)
	shard := p.shardFor(key)
	shard.mu.Lock()
	if ue.dead.Load() {
		shard.mu.Unlock()
		p.unregisterEndpoint(ue)
		return nil, errUdpEndpointAdmissionClosed
	}
	p.setShardEntryLocked(shard, key, ue)
	shard.mu.Unlock()

	// Receive UDP messages. Transports that own a packet receiver register
	// synchronously and reuse the protocol's existing reader; everything else
	// gets a dedicated blocking ReadFrom loop.
	if !ue.startTransportReceiver() {
		go ue.startReadLoop()
	}
	return ue, nil
}

// Builds a connection capsule without adopting it or making it selectable.
func newUDPEndpointFromConn(p *UdpEndpointPool, key UdpEndpointKey, createOption *UdpEndpointOptions, dialOption *DialOption, packetConn netproxy.PacketConn) *UdpEndpoint {
	ue := &UdpEndpoint{
		crossFamily:   createOption.crossFamily,
		conn:          packetConn,
		handler:       createOption.Handler,
		NatTimeout:    effectiveUdpEndpointNatTimeout(dialOption.Dialer, createOption.NatTimeout),
		Dialer:        dialOption.Dialer,
		Outbound:      dialOption.Outbound,
		SniffedDomain: dialOption.SniffedDomain,
		DialTarget:    dialOption.Target,

		lAddr:             key.Src,
		log:               createOption.Log,
		poolRef:           p,
		poolKey:           key,
		udpConnStateOwner: createOption.ConnStateOwner,
		drainTracker:      createOption.DrainTracker,
		lifecycleProfile:  newDataSessionLifecycleProfile(dialOption.Dialer),
		endpointNetworkType: func() dialer.NetworkType {
			if dialOption.NetworkType != nil {
				return *dialOption.NetworkType
			}
			return dialer.NetworkType{
				L4Proto:         consts.L4ProtoStr_UDP,
				IpVersion:       consts.IpVersionFromAddr(key.Src.Addr()),
				IsDns:           false,
				UdpHealthDomain: dialer.UdpHealthDomainData,
			}
		}(),
	}
	if dialOption.ResolveDNSPinned {
		ue.resolveDNSState = &udpResolveDNSState{initial: dialOption.ResolveDNSInitial, id: resolveDNSRecoverySequence.Add(1)}
	} else if dialOption.PassiveReplyPin && key.Dst.IsValid() {
		ue.passivePin = &udpPassivePinState{
			cache:     dialOption.ResolveDNSPinCache,
			key:       dialOption.ResolveDNSPinKey,
			fakeStore: dialOption.FakeIPStore,
		}
	}
	if udpWriteBatchOptedIn() {
		if _, ok := packetConn.(netproxy.PacketBatchWriter); ok {
			ue.writeBatch = newUDPWriteBatchAggregator(ue)
		}
	}
	if createOption.replyDrought != nil && isProxyBackedDialer(ue.Dialer) && !ue.endpointNetworkType.IsDns && ue.Outbound != nil {
		// Initialize before adoptUDP publishes this endpoint to generation
		// abort/Close. The observer admits a peer only after a completed write.
		ue.replyDrought = createOption.replyDrought.newFlow(key.Src.String(), ue.Outbound.Name, ue.Dialer.Property().Name, isStatelessProxyBackedUdpProtocol(ue.Dialer))
		if ue.replyDrought != nil {
			ue.replyDrought.endpoint = ue
			if dialOption.ResolveDNSPinned && createOption.replyDrought.policy.Enforce {
				ue.pinnedTarget = newUDPPinnedTarget(ue, dialOption)
				if ue.pinnedTarget != nil {
					p.hasPinnedDNSRebuild.Store(true)
				}
			}
		}
	}
	return ue
}

func reportUdpEndpointDialCreateFailure(key UdpEndpointKey, dialOption *DialOption, err error) {
	if err == nil || dialOption == nil || dialOption.Dialer == nil {
		return
	}
	if stderrors.Is(err, context.Canceled) {
		dialOption.SelectPath.RecoveryAbandon()
		return
	}
	if isTransientLocalUdpDialCreateError(err) {
		dialOption.SelectPath.RecoveryAbandon()
		return
	}
	if dialOption.NetworkType == nil || !dialOption.NetworkType.IsDns {
		dialOption.SelectPath.RecoveryFail("udp_dial_failed")
		if dialOption.Outbound != nil {
			dialOption.Outbound.FailSitePath(pinSiteSubject(dialOption.StickySite, dialOption.SniffedDomain), dialOption.Dialer, dialOption.SelectPath)
		}
	}

	lifecycle, ok := newUdpDialOptionLifecycleContext(dialOption, key.Src)
	if !ok {
		return
	}

	wrappedErr := fmt.Errorf("udp endpoint dial failed: %w", err)
	if shouldForceMarkUnavailableOnProxyDialError(err) {
		lifecycle.reportUnavailableForced(wrappedErr)
		return
	}
	lifecycle.reportUnavailable(wrappedErr)
}

func shouldCacheUdpEndpointCreateFailure(err error) bool {
	if err == nil {
		return false
	}
	// "No alive dialer" is group-level admission state rather than flow-local
	// endpoint creation failure. Caching it per flow key can explode memory
	// under unhealthy-node bursts without preventing any extra dial attempts.
	if stderrors.Is(err, outbound.ErrNoAliveDialer) || stderrors.Is(err, ErrQuicAdministrativelyProhibited) ||
		stderrors.Is(err, errUdpBlocked) {
		return false
	}
	if isUdpEndpointTimeoutFailure(err) {
		return true
	}
	if stderrors.Is(err, context.Canceled) || stderrors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if isTransientLocalUdpDialCreateError(err) {
		return false
	}
	if shouldForceMarkUnavailableOnProxyDialError(err) {
		return false
	}
	return true
}

func isUdpEndpointTimeoutFailure(err error) bool {
	return err != nil && stderrors.Is(err, netutils.ErrResolveTimeout)
}

func udpEndpointCreateFailureTTL(err error) time.Duration {
	if isUdpEndpointTimeoutFailure(err) {
		return consts.UdpEndpointFailureCacheTimeoutTTL
	}
	return consts.UdpEndpointFailureCacheTTL
}

func (p *UdpEndpointPool) cacheFailureLocked(key UdpEndpointKey, log *logrus.Logger, err error) {
	failedUe := &UdpEndpoint{
		log:     log,
		poolRef: p,
		poolKey: key,
	}
	failedUe.failed.Store(true)
	failedUe.expiresAtNano.Store(time.Now().Add(udpEndpointCreateFailureTTL(err)).UnixNano())

	shard := p.shardFor(key)
	shard.mu.Lock()
	p.setShardEntryLocked(shard, key, failedUe)
	shard.mu.Unlock()
}

// udpEndpointHitClass classifies an endpoint found by GetOrCreate.
type udpEndpointHitClass int

const (
	udpEndpointHitUsable udpEndpointHitClass = iota
	udpEndpointHitFailed
	udpEndpointHitStale
)

// classifyUdpEndpointHit applies the shared existing-endpoint policy: usable
// entries get their TTL/NAT timeout refreshed in place; fresh failures are
// hard errors; expired failures, dead and generation-stale entries are stale
// and eligible for replacement. Callers hold the shard lock appropriate to
// their path.
func (p *UdpEndpointPool) classifyUdpEndpointHit(ue *UdpEndpoint, createOption *UdpEndpointOptions) udpEndpointHitClass {
	switch {
	case ue.failed.Load():
		if !ue.IsExpired(time.Now().UnixNano()) {
			return udpEndpointHitFailed
		}
		return udpEndpointHitStale
	case ue.IsDead() || (!p.endpointGenerationCurrent(ue) && !p.endpointSurvivesDialerInvalidation(ue)):
		return udpEndpointHitStale
	default:
		if createOption != nil && createOption.NatTimeout > 0 {
			ue.updateNatTimeoutAt(effectiveUdpEndpointNatTimeout(ue.Dialer, createOption.NatTimeout), createOption.NowNano)
		} else {
			var nowNano int64
			if createOption != nil {
				nowNano = createOption.NowNano
			}
			ue.RefreshTtlWithTime(nowNano)
		}
		return udpEndpointHitUsable
	}
}

func (p *UdpEndpointPool) GetOrCreate(key UdpEndpointKey, createOption *UdpEndpointOptions) (udpEndpoint *UdpEndpoint, isNew bool, err error) {
	var admissionGate *udpEndpointAdmissionGate
	if createOption != nil {
		admissionGate = createOption.admissionGate
	}
	if !admissionGate.tryAcquire() {
		return nil, false, errUdpEndpointAdmissionClosed
	}
	defer admissionGate.release()

	shard := p.shardFor(key)

	// Fast path: existing socket
	shard.mu.RLock()
	ue, ok := shard.pool[key]
	if ok {
		switch p.classifyUdpEndpointHit(ue, createOption) {
		case udpEndpointHitFailed:
			shard.mu.RUnlock()
			return nil, false, ErrEndpointFailed
		case udpEndpointHitUsable:
			shard.mu.RUnlock()
			return ue, false, nil
		}
		// Stale entry — fall through to the write-locked path for replacement.
	}
	shard.mu.RUnlock()

	// Slow path: serialize creation per key via an in-flight table instead of a
	// shard-wide creation mutex, so unrelated flows hashing to the same shard
	// never queue behind one slow resolve_dns or proxy dial.
	var waitCtx context.Context
	if createOption != nil {
		waitCtx = createOption.Ctx
	}
	for {
		var staleToClose *UdpEndpoint
		shard.mu.Lock()
		if ue, ok := shard.pool[key]; ok {
			switch p.classifyUdpEndpointHit(ue, createOption) {
			case udpEndpointHitFailed:
				shard.mu.Unlock()
				return nil, false, ErrEndpointFailed
			case udpEndpointHitUsable:
				shard.mu.Unlock()
				return ue, false, nil
			default:
				p.deleteShardEntryLocked(shard, key)
				staleToClose = ue
			}
		}
		if existingFlight := shard.inflight[key]; existingFlight != nil {
			shard.mu.Unlock()
			if staleToClose != nil {
				_ = staleToClose.Close()
			}
			if waitCtx != nil {
				select {
				case <-existingFlight.done:
				case <-waitCtx.Done():
					return nil, false, waitCtx.Err()
				}
			} else {
				<-existingFlight.done
			}
			if existingFlight.err != nil {
				return nil, false, existingFlight.err
			}
			if existingFlight.ue != nil {
				shard.mu.RLock()
				hitClass := p.classifyUdpEndpointHit(existingFlight.ue, createOption)
				shard.mu.RUnlock()
				if hitClass == udpEndpointHitUsable {
					return existingFlight.ue, false, nil
				}
			}
			continue
		}
		flight := &udpEndpointCreateFlight{done: make(chan struct{})}
		shard.inflightLocked()[key] = flight
		shard.mu.Unlock()

		if staleToClose != nil {
			if _, has := p.rebuildOverride(key); has {
				staleToClose.markDead()
			}
		}

		var newUe *UdpEndpoint
		var createErr error
		func() {
			defer func() {
				shard.mu.Lock()
				if shard.inflight[key] == flight {
					delete(shard.inflight, key)
				}
				flight.ue = newUe
				flight.err = createErr
				close(flight.done)
				shard.mu.Unlock()
				// Close stale endpoint outside shard.mu: Close waits on the
				// transport receiver and must not extend any lock hold.
				if staleToClose != nil {
					_ = staleToClose.Close()
					staleToClose = nil
				}
			}()
			newUe, createErr = p.createEndpoint(key, createOption)
		}()
		if createErr != nil {
			return nil, true, createErr
		}
		return newUe, true, nil
	}
}

func (p *UdpEndpointPool) shardFor(key UdpEndpointKey) *udpEndpointPoolShard {
	idx := int(hashUdpEndpointKey(key) & uint64(udpEndpointCreateShardCount-1))
	return &p.shards[idx]
}

func (p *UdpEndpointPool) startJanitor() {
	p.janitorOnce.Do(func() {
		go func() {
			interval := udpEndpointJanitorInterval
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			defer close(p.janitorDone)

			var toClose []*UdpEndpoint
			var expiredIdle []*UdpEndpoint

			for {
				select {
				case <-p.janitorStop:
					return
				case now := <-ticker.C:
					nowNano := now.UnixNano()
					cleaned := 0
					entriesSeen := 0
					for i := range udpEndpointCreateShardCount {
						shard := &p.shards[i]
						shard.mu.Lock()
						entriesSeen += len(shard.pool)
						toClose = toClose[:0]
						expiredIdle = expiredIdle[:0]
						for key, ue := range shard.pool {
							if ue.IsExpired(nowNano) {
								p.deleteShardEntryLocked(shard, key)
								expiredIdle = append(expiredIdle, ue)
								continue
							}
							if !p.endpointGenerationCurrent(ue) && !p.endpointSurvivesDialerInvalidation(ue) {
								p.deleteShardEntryLocked(shard, key)
								toClose = append(toClose, ue)
							}
						}
						shard.mu.Unlock()
						for _, ue := range expiredIdle {
							_ = ue.closeIdleExpired()
						}
						for _, ue := range toClose {
							_ = ue.Close()
						}
						cleaned += len(expiredIdle) + len(toClose)
					}
					// Back off only while the pool is completely empty, so an
					// idle dae does not wake up to no-op scans. Any entries at
					// all keep the base cadence so their expiry is reaped
					// promptly.
					if cleaned > 0 || entriesSeen > 0 {
						interval = udpEndpointJanitorInterval
					} else if interval < udpEndpointJanitorMaxInterval {
						interval *= 2
						if interval > udpEndpointJanitorMaxInterval {
							interval = udpEndpointJanitorMaxInterval
						}
					}
					ticker.Reset(interval)
				}
			}
		}()
	})
}
