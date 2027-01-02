/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	commonerrors "github.com/daeuniverse/dae/common/errors"
	"github.com/daeuniverse/dae/component/observation"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

var (
	// ErrSessionManagerClosed is returned when a flow is registered after the
	// process-level session manager has begun shutdown.
	ErrSessionManagerClosed = stderrors.New("session manager is closed")
	// ErrFlowAlreadyRegistered is returned when an ingress connection already
	// belongs to a live flow runtime.
	ErrFlowAlreadyRegistered = stderrors.New("flow is already registered")
)

type sessionGenerationState struct {
	active int
}

type controlPlaneSessionManagerBinding struct {
	manager *SessionManager
	owned   bool
}

type udpFlowSourceSnapshot struct {
	flows []*UDPFlowRuntime
	// epochCounts tallies held flows per policy epoch. It is rebuilt
	// together with flows (writers already reserialize under mu) so
	// retainedUDPEndpoint can skip its whole O(flows) scan when the
	// current epoch already owns every flow — the steady state between
	// reloads.
	epochCounts map[routing.PolicyEpoch]int
}

// sessionPinnedShardCount sizes the per-key refcount shards. Each key maps to
// one authoritative shard. Adoption and release still serialize generation
// bookkeeping with generationsMu, so sharding must not be treated as an
// end-to-end connection setup concurrency claim.
const sessionPinnedShardCount = 16

type pinnedKeyShard struct {
	mu   sync.Mutex
	keys map[bpfTuplesKey]int
}

type redirectKeyShard struct {
	mu   sync.Mutex
	keys map[bpfRedirectTuple]int
}

// tuplesShardIndex is an allocation-free FNV-1a over the fixed-width tuple.
func tuplesShardIndex(key *bpfTuplesKey) int {
	const (
		fnvOffset uint32 = 2166136261
		fnvPrime  uint32 = 16777619
	)
	h := fnvOffset
	for i := range key.Sip.U6Addr8 {
		h ^= uint32(key.Sip.U6Addr8[i])
		h *= fnvPrime
	}
	for i := range key.Dip.U6Addr8 {
		h ^= uint32(key.Dip.U6Addr8[i])
		h *= fnvPrime
	}
	h ^= uint32(key.Sport)
	h *= fnvPrime
	h ^= uint32(key.Dport)
	h *= fnvPrime
	h ^= uint32(key.L4proto)
	h *= fnvPrime
	return int(h % sessionPinnedShardCount)
}

func redirectShardIndex(key *bpfRedirectTuple) int {
	const (
		fnvOffset uint32 = 2166136261
		fnvPrime  uint32 = 16777619
	)
	h := fnvOffset
	for i := range key.Sip.U6Addr8 {
		h ^= uint32(key.Sip.U6Addr8[i])
		h *= fnvPrime
	}
	for i := range key.Dip.U6Addr8 {
		h ^= uint32(key.Dip.U6Addr8[i])
		h *= fnvPrime
	}
	return int(h % sessionPinnedShardCount)
}

func (s *pinnedKeyShard) pin(key bpfTuplesKey) {
	s.mu.Lock()
	s.keys[key]++
	s.mu.Unlock()
}

func (s *pinnedKeyShard) unpin(key bpfTuplesKey) (dropped bool) {
	s.mu.Lock()
	if refs := s.keys[key]; refs <= 1 {
		delete(s.keys, key)
		dropped = true
	} else {
		s.keys[key] = refs - 1
	}
	s.mu.Unlock()
	return dropped
}

func (s *pinnedKeyShard) has(key bpfTuplesKey) bool {
	s.mu.Lock()
	refs := s.keys[key]
	s.mu.Unlock()
	return refs > 0
}

func (s *redirectKeyShard) pin(key bpfRedirectTuple) {
	s.mu.Lock()
	s.keys[key]++
	s.mu.Unlock()
}

func (s *redirectKeyShard) unpin(key bpfRedirectTuple) {
	s.mu.Lock()
	if refs := s.keys[key]; refs <= 1 {
		delete(s.keys, key)
	} else {
		s.keys[key] = refs - 1
	}
	s.mu.Unlock()
}

// SessionManager owns established flow lifecycles independently of any
// ControlPlane generation. Reload swaps the policy used for new flows while
// existing runtimes retain their original sockets and immutable bindings.
//
// Locking: per-flow registration lives in sync.Maps, while generation
// bookkeeping and lifecycle snapshots serialize setup and teardown with
// generationsMu. Refcount maps are sharded by tuple hash. Established packet
// forwarding does not take these lifecycle locks.
type SessionManager struct {
	udpRecoveryDiagnostics atomic.Pointer[udpRecoveryJournal]
	udpRebuild             atomic.Pointer[udpRebuildLedger]
	resolveDNSRecovery     resolveDNSRecoveryStore
	adminSnapshotID        string
	ctx                    context.Context
	cancel                 context.CancelFunc

	closed atomic.Bool

	// flows holds adopted-but-unfinished TCP flows keyed by ingress conn;
	// udpFlows holds UDP endpoint runtimes keyed by their pool endpoint.
	// Insert uses LoadOrStore so duplicate adoption fails atomically; release
	// removes an entry only when it still points at the same runtime.
	flows    sync.Map // map[net.Conn]*FlowRuntime
	udpFlows sync.Map // map[*UdpEndpoint]*UDPFlowRuntime

	tcpCount atomic.Int64
	udpCount atomic.Int64

	// generationsMu only guards the small epoch-count table plus flows whose
	// PolicyEpoch migrates mid-reload. The per-packet data plane never takes it.
	generationsMu sync.Mutex
	generations   map[routing.PolicyEpoch]*sessionGenerationState

	// pinnedShards/refShards hold process-level eBPF conn_state_map /
	// redirect-map refcounts. The shards isolate map ownership, while
	// generationsMu still serializes lifecycle transactions.
	pinnedShards [sessionPinnedShardCount]pinnedKeyShard
	refShards    [sessionPinnedShardCount]redirectKeyShard

	udpBySource sync.Map // map[netip.AddrPort]*udpFlowSourceSnapshot; writers serialize under generationsMu

	udpStateMu sync.RWMutex
	udpBPF     atomic.Pointer[bpfObjects]
	pinnedUDP  map[bpfTuplesKey]int

	closeOnce sync.Once
	closeErr  error

	nextFlowID atomic.Uint64
	accounting *TrafficAccounting

	// Test-only seam (nil in production) for exercising conn_state closing
	// transitions, map-ID aliasing, and monotonic clock timestamps without privileged BPF maps.
	testConnStateOps   func(*ebpf.Map) bpfConnStateStore
	testConnStateMapID func(*ebpf.Map) (ebpf.MapID, bool)
	testMonotonicNow   func() (uint64, error)
}

type bpfConnStateStore interface {
	LookupConnState(key *bpfTuplesKey, out *bpfConnState) error
	UpdateConnState(key *bpfTuplesKey, val *bpfConnState, flags ebpf.MapUpdateFlags) error
	BatchDeleteConnState(keys []bpfTuplesKey) (int, error)
}

type ebpfConnStateStore struct {
	m *ebpf.Map
}

func (s ebpfConnStateStore) LookupConnState(key *bpfTuplesKey, out *bpfConnState) error {
	return s.m.Lookup(key, out)
}

func (s ebpfConnStateStore) UpdateConnState(key *bpfTuplesKey, val *bpfConnState, flags ebpf.MapUpdateFlags) error {
	return s.m.Update(key, val, flags)
}

func (s ebpfConnStateStore) BatchDeleteConnState(keys []bpfTuplesKey) (int, error) {
	return BpfMapBatchDelete(s.m, keys)
}

func (m *SessionManager) connStateStore(connMap *ebpf.Map) bpfConnStateStore {
	if connMap == nil {
		return nil
	}
	if m != nil && m.testConnStateOps != nil {
		return m.testConnStateOps(connMap)
	}
	return ebpfConnStateStore{m: connMap}
}

func (m *SessionManager) connStateNowNs() (uint64, error) {
	if m != nil && m.testMonotonicNow != nil {
		return m.testMonotonicNow()
	}
	return monotonicNowNano()
}

type tcpEgressRuntimeState struct {
	egress  netproxy.Conn
	binding TcpFlowBinding
	lease   *egressRuntimeLease
}

type migratedConnStatePin struct {
	bpf      *bpfObjects
	keys     [2]bpfTuplesKey
	keyCount uint8
}

// FlowRuntime is the process-owned lifecycle capsule for one established TCP
// flow. Its context is independent from the ControlPlane that selected the
// immutable route and egress binding.
type FlowRuntime struct {
	capture atomic.Pointer[observation.Flow]
	manager *SessionManager

	id                  uint64
	startUnixNano       int64
	replayDialStartNano atomic.Int64
	src                 netip.AddrPort
	dst                 netip.AddrPort
	mac                 [6]uint8
	network             string
	uploadBytes         atomic.Uint64
	downloadBytes       atomic.Uint64
	firstByte           atomic.Bool
	transportErr        atomic.Bool
	offloaded           atomic.Bool
	everOffloaded       atomic.Bool
	offloadMu           sync.Mutex // protects socket lifetime through final offload accounting
	closeReason         atomic.Int32
	closedAccounted     atomic.Bool

	fallbackLeaseMu    sync.RWMutex
	fallbackGroup      string
	fallbackLeaseGen   uint64

	ingress            net.Conn
	egressMu           sync.Mutex
	egressClosed       atomic.Bool
	initialEgressState tcpEgressRuntimeState
	egressState        atomic.Pointer[tcpEgressRuntimeState]

	ctx    context.Context
	cancel context.CancelFunc

	pinKeys        [2]bpfTuplesKey
	pinKeyCount    uint8
	redirectKey    bpfRedirectTuple
	hasRedirectKey bool

	// migratedBpf tracks bpfObjects sets (other than the manager's primary
	// udpBPF) into which this flow's conn_state_map entries were re-pinned,
	// along with the exact keys pinned for each map so releaseFlow unpins
	// symmetrically across arbitrary numbers of consecutive reloads.
	migratedBpf []migratedConnStatePin

	finishOnce sync.Once
	abortOnce  sync.Once
}

// UDPFlowRuntime keeps an established UDP endpoint and its immutable route
// binding alive independently of the ControlPlane that selected it.
type UDPFlowRuntime struct {
	manager  *SessionManager
	endpoint *UdpEndpoint
	binding  UdpFlowBinding

	id              uint64
	startUnixNano   int64
	src             netip.AddrPort
	dst             netip.AddrPort
	mac             [6]uint8
	network         string
	uploadBytes     atomic.Uint64
	downloadBytes   atomic.Uint64
	firstByte       atomic.Bool
	closeReason     atomic.Int32
	closedAccounted atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc

	egressLease *egressRuntimeLease

	finishOnce sync.Once
	abortOnce  sync.Once
}

// NewSessionManager constructs a process-level flow owner. A nil parent uses
// context.Background.
func NewSessionManager(parent context.Context) *SessionManager {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	m := &SessionManager{
		adminSnapshotID: fmt.Sprintf("%d", time.Now().UnixNano()),
		ctx:             ctx,
		cancel:          cancel,
		generations:     make(map[routing.PolicyEpoch]*sessionGenerationState),
		pinnedUDP:       make(map[bpfTuplesKey]int),
		accounting:      NewTrafficAccounting(),
	}
	for i := range m.pinnedShards {
		m.pinnedShards[i].keys = make(map[bpfTuplesKey]int)
	}
	for i := range m.refShards {
		m.refShards[i].keys = make(map[bpfRedirectTuple]int)
	}
	return m
}

// AttachSessionManager installs the process-level session owner used by this
// control plane. It must be called before Serve starts accepting connections.
// Existing constructors remain compatible by creating a private manager lazily
// when no process owner is attached.
func (c *ControlPlane) AttachSessionManager(manager *SessionManager) error {
	if c == nil || manager == nil {
		return fmt.Errorf("attach session manager: manager is required")
	}
	incomingConnectionOwnershipMu.Lock()
	defer incomingConnectionOwnershipMu.Unlock()
	if c.drainTracker != nil && c.drainTracker.Count() != 0 {
		return fmt.Errorf("attach session manager after connection admission")
	}
	if c.udpIngressAdmission.state.Load() != 0 {
		return fmt.Errorf("attach session manager after UDP ingress admission")
	}
	activeIngress := false
	c.inConnections.Range(func(_, _ any) bool {
		activeIngress = true
		return false
	})
	if activeIngress {
		return fmt.Errorf("attach session manager with active ingress")
	}

	c.sessionManagerMu.Lock()
	previous := c.sessionManager
	previousOwned := c.ownsSessionManager
	if previous != nil && previous != manager && previous.ActiveConnections() != 0 {
		c.sessionManagerMu.Unlock()
		return fmt.Errorf("attach session manager with active private flows")
	}
	if err := manager.prepareControlPlane(c); err != nil {
		c.sessionManagerMu.Unlock()
		return err
	}
	c.sessionManager = manager
	c.ownsSessionManager = false
	c.sessionManagerBinding.Store(&controlPlaneSessionManagerBinding{manager: manager})
	c.sessionManagerMu.Unlock()
	if previousOwned && previous != nil && previous != manager {
		return previous.Close()
	}
	return nil
}

func (m *SessionManager) prepareControlPlane(c *ControlPlane) error {
	if m == nil || c == nil {
		return ErrSessionManagerClosed
	}
	if m.closed.Load() {
		return ErrSessionManagerClosed
	}

	if bpf := c.PeekBpf(); bpf != nil {
		m.udpBPF.CompareAndSwap(nil, bpf)
	}
	c.udpReplyDrought.bindDiagnostics(m, c.PolicyEpoch())
	c.udpReplyDrought.bindExecution(c, m)
	return nil
}

func (c *ControlPlane) sessionManagerForFlow(parent context.Context) *SessionManager {
	if c == nil {
		return nil
	}
	if binding := c.sessionManagerBinding.Load(); binding != nil {
		return binding.manager
	}
	c.sessionManagerMu.Lock()
	defer c.sessionManagerMu.Unlock()
	if c.sessionManager == nil {
		c.sessionManager = NewSessionManager(parent)
		c.ownsSessionManager = true
	}
	c.sessionManagerBinding.Store(&controlPlaneSessionManagerBinding{
		manager: c.sessionManager,
		owned:   c.ownsSessionManager,
	})
	c.udpReplyDrought.bindDiagnostics(c.sessionManager, c.PolicyEpoch())
	c.udpReplyDrought.bindExecution(c, c.sessionManager)
	return c.sessionManager
}

func (c *ControlPlane) controlPlaneSessionManager() (*SessionManager, bool) {
	if c == nil {
		return nil, false
	}
	if binding := c.sessionManagerBinding.Load(); binding != nil {
		return binding.manager, binding.owned
	}
	c.sessionManagerMu.Lock()
	manager := c.sessionManager
	owned := c.ownsSessionManager
	if manager != nil {
		c.sessionManagerBinding.Store(&controlPlaneSessionManagerBinding{
			manager: manager,
			owned:   owned,
		})
	}
	c.sessionManagerMu.Unlock()
	return manager, owned
}

func (c *ControlPlane) adoptTCPFlow(
	parent context.Context,
	ownership *incomingConnectionLease,
	ingress net.Conn,
	egress netproxy.Conn,
	binding TcpFlowBinding,
	src netip.AddrPort,
	dst netip.AddrPort,
) (*FlowRuntime, error) {
	takeFailedEgress := func() netproxy.Conn {
		if ownership != nil {
			return ownership.takePendingEgress()
		}
		return egress
	}
	manager := c.sessionManagerForFlow(parent)
	if manager == nil {
		if failedEgress := takeFailedEgress(); failedEgress != nil {
			_ = failedEgress.Close()
		}
		return nil, ErrSessionManagerClosed
	}
	var keys []bpfTuplesKey
	// Explicit proxy inbounds have no transparent kernel flow to pin.
	if binding.Inbound == "" {
		keys = []bpfTuplesKey{
			bpfTuplesKeyFromAddrPorts(src, dst, uint8(unix.IPPROTO_TCP)),
			bpfTuplesKeyFromAddrPorts(dst, src, uint8(unix.IPPROTO_TCP)),
		}
	}
	// Writer-side adoption: the ownership mutex only serializes writers now
	// (adoption, attach, close, abort snapshots); steady-state readers run
	// lock-free with their own gate rechecks. A transfer migrating this lease
	// out concurrently is self-guarding (it revalidates both gates after its
	// swap), while a straggler adopted moments after an abort snapshot ran
	// exits through normal relay error paths bounded by the relay watchdogs.
	incomingConnectionOwnershipMu.Lock()
	if !c.acceptsRoutingEpochExecution() || (ownership != nil && ownership.owner != c) {
		failedEgress := takeFailedEgress()
		incomingConnectionOwnershipMu.Unlock()
		if failedEgress != nil {
			_ = failedEgress.Close()
		}
		return nil, errRoutingEpochOwnerUnavailable
	}
	var runtime *egressRuntime
	if egress != nil {
		runtime = c.egressRuntime
	}
	flow, err := manager.adoptTCP(ingress, egress, binding, runtime, keys, src, dst)
	var drainRelease func()
	var failedEgress netproxy.Conn
	if err == nil && ownership != nil {
		_ = ownership.takePendingEgress()
		drainRelease = ownership.releaseLocked()
	} else if err != nil {
		failedEgress = takeFailedEgress()
	}
	incomingConnectionOwnershipMu.Unlock()
	if drainRelease != nil {
		drainRelease()
	}
	if failedEgress != nil {
		_ = failedEgress.Close()
	}
	return flow, err
}

// Context returns the flow-specific lifetime context.
func (f *FlowRuntime) Context() context.Context {
	if f == nil || f.ctx == nil {
		return context.Background()
	}
	return f.ctx
}

// Ingress returns the accepted transparent connection.
func (f *FlowRuntime) Ingress() net.Conn {
	if f == nil {
		return nil
	}
	return f.ingress
}

// Egress returns the concrete outbound connection selected at establishment
// (or updated after early TLS ClientHello replay). It is nil for locally
// terminated flows such as transparent DNS-over-TCP.
func (f *FlowRuntime) Egress() netproxy.Conn {
	if f == nil {
		return nil
	}
	if state := f.egressState.Load(); state != nil {
		return state.egress
	}
	return nil
}

// Binding returns the current route and concrete egress decision.
func (f *FlowRuntime) Binding() TcpFlowBinding {
	if f == nil {
		return TcpFlowBinding{}
	}
	if state := f.egressState.Load(); state != nil {
		return state.binding
	}
	return TcpFlowBinding{}
}

func (f *FlowRuntime) currentQuality() *outbound.QualityFlow {
	return f.Binding().Egress.Quality
}

func (f *FlowRuntime) releaseCurrentLease() error {
	if f == nil {
		return nil
	}
	f.egressMu.Lock()
	cur := f.egressState.Load()
	if cur == nil || cur.lease == nil {
		f.egressMu.Unlock()
		return nil
	}
	lease := cur.lease
	next := *cur
	next.lease = nil
	f.egressState.Store(&next)
	f.egressMu.Unlock()
	return lease.release()
}

func (f *FlowRuntime) rebindAfterEarlyReplay(
	planeEpoch routing.PolicyEpoch,
	expectedOld netproxy.Conn,
	newConn netproxy.Conn,
	runtime *egressRuntime,
	res *proxyDialResult,
) bool {
	if f == nil || newConn == nil || res == nil {
		return false
	}
	f.egressMu.Lock()
	if f.egressClosed.Load() || f.Context().Err() != nil {
		f.egressMu.Unlock()
		return false
	}
	cur := f.egressState.Load()
	if cur == nil || cur.egress != expectedOld || cur.binding.Route.PolicyEpoch != planeEpoch {
		f.egressMu.Unlock()
		return false
	}
	newLease, retainedOutbound, ok := runtime.acquireEgress(res.Dialer, res.Outbound, res.SelectPath)
	if !ok {
		f.egressMu.Unlock()
		return false
	}
	nextBinding := newTcpFlowBinding(cur.binding.Route.PolicyEpoch, res, cur.binding.Mac)
	nextBinding.Inbound = cur.binding.Inbound
	nextBinding.Process = cur.binding.Process
	nextBinding.Egress.Outbound = retainedOutbound

	cur.binding.Egress.Dialer.LoadFinish()
	nextBinding.Egress.Dialer.LoadStart()
	f.replayDialStartNano.Store(time.Now().UnixNano())
	f.egressState.Store(&tcpEgressRuntimeState{
		egress:  newConn,
		binding: nextBinding,
		lease:   newLease,
	})
	oldLease := cur.lease
	f.egressMu.Unlock()

	if oldLease != nil {
		_ = oldLease.release()
	}
	return true
}

func (f *FlowRuntime) recordUpload(n int64) {
	RecordUploadTraffic(n)
	if f == nil || n <= 0 {
		return
	}
	if state := f.egressState.Load(); state != nil {
		state.binding.Egress.Dialer.LoadBytes(uint64(n), 0)
	}
	f.uploadBytes.Add(uint64(n))
	f.capture.Load().Add(uint64(n), 0)
}

func (f *FlowRuntime) recordDownload(n int64) {
	RecordDownloadTraffic(n)
	if f == nil || n <= 0 {
		return
	}
	f.addDownloadBytes(uint64(n))
	f.observeFirstByte()
}

// recordDownloadLive counts download bytes reported by an offloaded relay's
// periodic tcp_info snapshots. The first report only confirms that a byte
// arrived; see confirmFirstByte.
func (f *FlowRuntime) recordDownloadLive(n int64) {
	RecordDownloadTraffic(n)
	if f == nil || n <= 0 {
		return
	}
	f.addDownloadBytes(uint64(n))
	f.confirmFirstByte()
}

func (f *FlowRuntime) addDownloadBytes(n uint64) {
	if state := f.egressState.Load(); state != nil {
		state.binding.Egress.Dialer.LoadBytes(0, n)
	}
	f.downloadBytes.Add(n)
	f.capture.Load().Add(0, n)
}

// observeFirstByte feeds the time-to-first-byte of the flow to the dialer
// quality trackers, once per flow.
func (f *FlowRuntime) observeFirstByte() {
	f.reportFirstByte(true)
}

// confirmFirstByte records that the first download byte has arrived without
// claiming when. Offloaded relays learn about payload only from periodic
// tcp_info reports, so there is no honest TTFB: measuring at report time (or
// worse, at session end) would turn the whole flow lifetime into a "slow"
// verdict. The flow still counts as a confirmed first-byte success.
func (f *FlowRuntime) confirmFirstByte() {
	f.reportFirstByte(false)
}

func (f *FlowRuntime) markTransportError() {
	if f != nil {
		f.transportErr.Store(true)
	}
}

func (f *FlowRuntime) reportFirstByte(_ bool) {
	if f == nil || f.firstByte.Load() {
		return
	}
	binding := f.Binding()
	if f.firstByte.CompareAndSwap(false, true) && binding.Egress.Dialer != nil && binding.Egress.NetworkType.L4Proto != "" {
		binding.Egress.Quality.FirstByte(false)
		recoveryHandled := binding.Egress.SelectPath.RecoveryFirstByte(false)
		if g := binding.Egress.Outbound; g != nil && !recoveryHandled && !binding.Egress.Quality.ControlsPin() {
			g.PinSiteForNetwork(&binding.Egress.NetworkType, pinSiteSubject(binding.Egress.StickySite, binding.Egress.SniffedDomain), binding.Egress.Dialer)
		}
	}
}

func addUDPFlowUpload(ue *UdpEndpoint, n int) {
	if n <= 0 || ue == nil {
		return
	}
	if rt := ue.sessionRuntime; rt != nil {
		rt.binding.Egress.Dialer.LoadBytes(uint64(n), 0)
		rt.uploadBytes.Add(uint64(n))
	}
}

func addUDPFlowDownload(ue *UdpEndpoint, n int) {
	if n <= 0 || ue == nil {
		return
	}
	if rt := ue.sessionRuntime; rt != nil {
		rt.binding.Egress.Dialer.LoadBytes(0, uint64(n))
		rt.downloadBytes.Add(uint64(n))
		if rt.firstByte.CompareAndSwap(false, true) && rt.binding.Egress.Dialer != nil && rt.binding.Egress.NetworkType.L4Proto != "" {
			recoveryHandled := rt.binding.Egress.SelectPath.RecoveryFirstByte(false)
			if g := rt.binding.Egress.Outbound; g != nil && !recoveryHandled {
				g.PinSiteForNetwork(&rt.binding.Egress.NetworkType, pinSiteSubject(rt.binding.Egress.StickySite, rt.binding.Egress.SniffedDomain), rt.binding.Egress.Dialer)
			}
		}
	}
}

func flowNetworkName(udp bool, addr netip.Addr) string {
	proto := "tcp"
	if udp {
		proto = "udp"
	}
	if addr.Is6() {
		return proto + "6"
	}
	return proto + "4"
}

func (m *SessionManager) adoptTCP(
	ingress net.Conn,
	egress netproxy.Conn,
	binding TcpFlowBinding,
	runtime *egressRuntime,
	pinKeys []bpfTuplesKey,
	src netip.AddrPort,
	dst netip.AddrPort,
) (*FlowRuntime, error) {
	if m == nil {
		return nil, ErrSessionManagerClosed
	}
	if ingress == nil {
		return nil, fmt.Errorf("adopt TCP flow: ingress is required")
	}
	lease, retainedOutbound, ok := runtime.acquireEgress(binding.Egress.Dialer, binding.Egress.Outbound, binding.Egress.SelectPath)
	if !ok {
		return nil, fmt.Errorf("adopt TCP flow: egress runtime is retiring")
	}
	binding.Egress.Outbound = retainedOutbound
	ctx, cancel := context.WithCancel(m.ctx)
	flow := &FlowRuntime{
		manager:       m,
		id:            m.nextFlowID.Add(1),
		startUnixNano: time.Now().UnixNano(),
		src:           src,
		dst:           dst,
		mac:           binding.Mac,
		network:       flowNetworkName(false, src.Addr()),
		ingress:       ingress,
		ctx:           ctx,
		cancel:        cancel,
		initialEgressState: tcpEgressRuntimeState{
			egress:  egress,
			binding: binding,
			lease:   lease,
		},
	}
	flow.egressState.Store(&flow.initialEgressState)
	if len(pinKeys) > len(flow.pinKeys) {
		pinKeys = pinKeys[:len(flow.pinKeys)]
	}
	flow.pinKeyCount = uint8(copy(flow.pinKeys[:], pinKeys))

	if m.closed.Load() {
		cancel()
		_ = lease.release()
		return nil, ErrSessionManagerClosed
	}
	// Registering the flow and bookkeeping its pins/generation must be
	// mutually exclusive with releaseFlow and reload-time snapshots (the
	// old single mutex covered all three; this small critical section keeps
	// the identical happens-before over a much narrower surface).
	binding.Egress.Dialer.LoadStart()
	m.generationsMu.Lock()
	if _, loaded := m.flows.LoadOrStore(ingress, flow); loaded {
		m.generationsMu.Unlock()
		cancel()
		_ = lease.release()
		binding.Egress.Dialer.LoadFinish()
		return nil, ErrFlowAlreadyRegistered
	}
	m.tcpCount.Add(1)
	m.retainGenerationLocked(binding.Route.PolicyEpoch)
	for i := range int(flow.pinKeyCount) {
		shard := &m.pinnedShards[tuplesShardIndex(&flow.pinKeys[i])]
		shard.pin(flow.pinKeys[i])
	}
	if flow.pinKeyCount > 0 {
		flow.redirectKey = redirectTupleForFlow(flow.pinKeys[0])
		flow.hasRedirectKey = true
		refShard := &m.refShards[redirectShardIndex(&flow.redirectKey)]
		refShard.pin(flow.redirectKey)
	}
	m.generationsMu.Unlock()
	return flow, nil
}

func (f *FlowRuntime) finish() {
	if f == nil {
		return
	}
	f.finishOnce.Do(func() {
		f.egressMu.Lock()
		f.egressClosed.Store(true)
		state := f.egressState.Load()
		f.egressMu.Unlock()

		var binding TcpFlowBinding
		if state != nil {
			binding = state.binding
		}
		binding.Egress.Dialer.LoadFinish()
		binding.Egress.Quality.Finish()
		if !f.firstByte.Load() {
			if f.transportErr.Load() {
				binding.Egress.SelectPath.RecoveryFail("relay_error")
			} else {
				binding.Egress.SelectPath.RecoveryAbandonFlow()
			}
		}
		if d := binding.Egress.Dialer; d != nil && binding.Egress.NetworkType.L4Proto != "" {
			elapsed := time.Duration(time.Now().UnixNano() - f.startUnixNano)
			nt := binding.Egress.NetworkType
			upload, download := f.uploadBytes.Load(), f.downloadBytes.Load()
			d.ObserveConnFinished(&nt, elapsed, upload, download)
		}
		if f.manager != nil {
			closed := f.toClosedFlow(time.Now())
			notify := f.manager.recordClosedFlowWithMark(closed, func() {
				f.closedAccounted.Store(true)
			})
			f.manager.releaseFlow(f)
			notify()
			return
		}
		if f.cancel != nil {
			f.cancel()
		}
		_ = f.releaseCurrentLease()
	})
}

func (m *SessionManager) releaseFlow(flow *FlowRuntime) {
	if m == nil || flow == nil {
		return
	}
	deleteKeys := make([]bpfTuplesKey, 0, flow.pinKeyCount)
	migratedMaps := []migratedConnStatePin(nil)
	flowEpoch := flow.Binding().Route.PolicyEpoch

	m.generationsMu.Lock()
	current, loaded := m.flows.LoadAndDelete(flow.ingress)
	if loaded && current == flow {
		// Undo the migrated-map refcount boosts first so the standard
		// refcount <= 1 logic below produces correct deleteKeys for the
		// primary (janitor-scanned) map, mirroring the original ordering.
		for _, entry := range flow.migratedBpf {
			if entry.bpf != nil && entry.bpf.ConnStateMap != nil {
				for i := range int(entry.keyCount) {
					key := entry.keys[i]
					shard := &m.pinnedShards[tuplesShardIndex(&key)]
					shard.unpin(key)
				}
			}
		}

		m.tcpCount.Add(-1)
		m.releaseGenerationLocked(flowEpoch)

		for i := range int(flow.pinKeyCount) {
			key := flow.pinKeys[i]
			shard := &m.pinnedShards[tuplesShardIndex(&key)]
			if shard.unpin(key) {
				deleteKeys = append(deleteKeys, key)
			}
		}
		if flow.hasRedirectKey {
			refShard := &m.refShards[redirectShardIndex(&flow.redirectKey)]
			refShard.unpin(flow.redirectKey)
		}
		migratedMaps = flow.migratedBpf
		flow.migratedBpf = nil
	}
	m.generationsMu.Unlock()

	if len(deleteKeys) > 0 {
		var seenPtrs map[*ebpf.Map]struct{}
		var seenIDs map[ebpf.MapID]struct{}
		var primaryMap *ebpf.Map
		var primaryID ebpf.MapID
		var primaryHasID bool

		m.udpStateMu.RLock()
		if bpf := m.udpBPF.Load(); bpf != nil && bpf.ConnStateMap != nil {
			primaryMap = bpf.ConnStateMap
			m.markConnStateClosingOrDelete(primaryMap, deleteKeys)
		}
		m.udpStateMu.RUnlock()

		// Also scrub or cool down any distinct conn_state_map this flow was
		// migrated into. Always use deleteKeys (unpinned refcounts only) and
		// skip maps aliasing primaryMap (e.g. FreshDatapathState shared-map reload)
		// so a proxied closing entry is never prematurely deleted.
		primaryIDResolved := false
		for _, entry := range migratedMaps {
			bpf := entry.bpf
			if bpf == nil || bpf.ConnStateMap == nil {
				continue
			}
			cm := bpf.ConnStateMap
			if cm == primaryMap {
				continue
			}
			if !primaryIDResolved {
				primaryID, primaryHasID = m.connStateMapID(primaryMap)
				primaryIDResolved = true
			}
			cmID, hasID := m.connStateMapID(cm)
			if primaryHasID && hasID && cmID == primaryID {
				continue
			}
			if seenPtrs == nil {
				seenPtrs = make(map[*ebpf.Map]struct{}, len(migratedMaps))
				seenIDs = make(map[ebpf.MapID]struct{}, len(migratedMaps))
			}
			if _, ok := seenPtrs[cm]; ok {
				continue
			}
			if hasID {
				if _, ok := seenIDs[cmID]; ok {
					continue
				}
				seenIDs[cmID] = struct{}{}
			}
			seenPtrs[cm] = struct{}{}
			m.markConnStateClosingOrDelete(cm, deleteKeys)
		}
	}
	if flow.cancel != nil {
		flow.cancel()
	}
	_ = flow.releaseCurrentLease()
}

func (m *SessionManager) connStateMapID(connMap *ebpf.Map) (ebpf.MapID, bool) {
	if connMap == nil {
		return 0, false
	}
	if m != nil {
		if m.testConnStateMapID != nil {
			return m.testConnStateMapID(connMap)
		}
		if m.testConnStateOps != nil {
			return 0, false
		}
	}
	info, err := connMap.Info()
	if err != nil || info == nil {
		return 0, false
	}
	return info.ID()
}

// markConnStateClosingOrDelete transitions non-direct proxied TCP entries into
// TCP_STATE_CLOSING with a refreshed monotonic timestamp so conn_state_janitor
// retires them after tcpConnStateTimeoutClosing, preventing trailing ACK/FIN/RST
// packets sent immediately after relay teardown from leaking to WAN (dae#1165).
// Unrouted or OUTBOUND_DIRECT entries are deleted immediately to save map space.
func (m *SessionManager) markConnStateClosingOrDelete(connMap *ebpf.Map, keys []bpfTuplesKey) {
	store := m.connStateStore(connMap)
	if store == nil || len(keys) == 0 {
		return
	}
	nowNs, err := m.connStateNowNs()
	hasNow := err == nil

	var directDeleteKeys []bpfTuplesKey
	for _, key := range keys {
		if m.pinnedShards[tuplesShardIndex(&key)].has(key) {
			continue
		}
		var state bpfConnState
		if err := store.LookupConnState(&key, &state); err != nil {
			continue
		}
		if state.Meta.Data.HasRouting != 0 && state.Meta.Data.Outbound != uint8(consts.OutboundDirect) {
			state.State = tcpConnStateClosing
			if hasNow && nowNs > state.LastSeenNs {
				state.LastSeenNs = nowNs
			}
			_ = store.UpdateConnState(&key, &state, ebpf.UpdateExist)
			continue
		}
		directDeleteKeys = append(directDeleteKeys, key)
	}
	if len(directDeleteKeys) > 0 {
		_, _ = store.BatchDeleteConnState(directDeleteKeys)
	}
}

func (m *SessionManager) retainGenerationLocked(epoch routing.PolicyEpoch) {
	state := m.generations[epoch]
	if state == nil {
		state = &sessionGenerationState{}
		m.generations[epoch] = state
	}
	state.active++
}

func (m *SessionManager) releaseGenerationLocked(epoch routing.PolicyEpoch) {
	state := m.generations[epoch]
	if state == nil || state.active == 0 {
		return
	}
	state.active--
	if state.active == 0 {
		delete(m.generations, epoch)
	}
}

func (m *SessionManager) adoptUDP(endpoint *UdpEndpoint, binding UdpFlowBinding, runtime *egressRuntime) (*UDPFlowRuntime, error) {
	if m == nil {
		return nil, ErrSessionManagerClosed
	}
	if endpoint == nil {
		return nil, fmt.Errorf("adopt UDP flow: endpoint is required")
	}
	if binding.Egress.Dialer == nil {
		binding.Egress.Dialer = endpoint.Dialer
	}
	if binding.Egress.Outbound == nil {
		binding.Egress.Outbound = endpoint.Outbound
	}
	lease, retainedOutbound, ok := runtime.acquireEgress(binding.Egress.Dialer, binding.Egress.Outbound, binding.Egress.SelectPath)
	if !ok {
		return nil, fmt.Errorf("adopt UDP flow: egress runtime is retiring")
	}
	binding.Egress.Outbound = retainedOutbound
	endpoint.Outbound = retainedOutbound
	endpoint.setFlowBinding(binding)
	ctx, cancel := context.WithCancel(m.ctx)
	flow := &UDPFlowRuntime{
		manager:       m,
		endpoint:      endpoint,
		binding:       binding,
		id:            m.nextFlowID.Add(1),
		startUnixNano: time.Now().UnixNano(),
		src:           endpoint.poolKey.Src,
		dst:           endpoint.poolKey.Dst,
		mac:           udpFlowMac(endpoint, binding),
		network:       flowNetworkName(true, endpoint.poolKey.Src.Addr()),
		ctx:           ctx,
		cancel:        cancel,
		egressLease:   lease,
	}
	if f := endpoint.replyDrought; f != nil {
		f.observer.bindDiagnostics(m, binding.Route.PolicyEpoch)
	}
	if endpoint.rebuildLineage == 0 {
		endpoint.rebuildLineage = flow.id
	}
	if endpoint.rebuildRevision == 0 {
		endpoint.rebuildRevision = 1
	}

	if m.closed.Load() {
		cancel()
		_ = lease.release()
		return nil, ErrSessionManagerClosed
	}
	binding.Egress.Dialer.LoadStart()
	m.generationsMu.Lock()
	if _, loaded := m.udpFlows.LoadOrStore(endpoint, flow); loaded {
		m.generationsMu.Unlock()
		cancel()
		_ = lease.release()
		binding.Egress.Dialer.LoadFinish()
		return nil, ErrFlowAlreadyRegistered
	}
	if f := endpoint.replyDrought; f != nil {
		f.identity.Store(&udpDroughtIdentity{LineageID: endpoint.rebuildLineage, Revision: endpoint.rebuildRevision, RuntimeID: flow.id, PolicyEpoch: uint64(binding.Route.PolicyEpoch), StartedAtMS: flow.startUnixNano / int64(time.Millisecond)})
	}
	m.udpCount.Add(1)
	m.appendUDPFlowSourceLocked(endpoint.poolKey.Src, flow)
	m.retainGenerationLocked(binding.Route.PolicyEpoch)
	m.generationsMu.Unlock()
	endpoint.sessionRuntime = flow
	return flow, nil
}

func (f *UDPFlowRuntime) finish() {
	if f == nil {
		return
	}
	f.finishOnce.Do(func() {
		f.binding.Egress.Dialer.LoadFinish()
		f.binding.Egress.SelectPath.RecoveryAbandonFlow()
		if d := f.binding.Egress.Dialer; d != nil && f.binding.Egress.NetworkType.L4Proto != "" {
			elapsed := time.Duration(time.Now().UnixNano() - f.startUnixNano)
			nt := f.binding.Egress.NetworkType
			upload, download := f.uploadBytes.Load(), f.downloadBytes.Load()
			d.ObserveConnFinished(&nt, elapsed, upload, download)
		}
		if f.manager != nil {
			closed := f.toClosedFlow(time.Now())
			notify := f.manager.recordClosedFlowWithMark(closed, func() {
				f.closedAccounted.Store(true)
			})
			f.manager.releaseUDPFlow(f)
			notify()
			return
		}
		if f.cancel != nil {
			f.cancel()
		}
		_ = f.egressLease.release()
	})
}

func (m *SessionManager) releaseUDPFlow(flow *UDPFlowRuntime) {
	if m == nil || flow == nil {
		return
	}
	m.generationsMu.Lock()
	current, loaded := m.udpFlows.LoadAndDelete(flow.endpoint)
	if loaded && current == flow {
		m.udpCount.Add(-1)
		m.removeUDPFlowSourceLocked(flow.endpoint.poolKey.Src, flow)
		m.releaseGenerationLocked(flow.binding.Route.PolicyEpoch)
	}
	m.generationsMu.Unlock()
	if flow.cancel != nil {
		flow.cancel()
	}
	_ = flow.egressLease.release()
}

func (f *UDPFlowRuntime) abort() error {
	if f == nil {
		return nil
	}
	var err error
	f.abortOnce.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		if f.endpoint != nil {
			f.endpoint.markDead()
			f.endpoint.selfRemoveFromPool()
			err = f.endpoint.Close()
		}
		f.finish()
	})
	return err
}

func (m *SessionManager) retainedUDPEndpoint(src, dst netip.AddrPort, result *bpfRoutingResult, currentEpoch routing.PolicyEpoch) (*UdpEndpoint, bool) {
	if m == nil {
		return nil, false
	}
	desiredScope := newUdpEndpointRouteScope(result)
	if ue, has := DefaultUdpEndpointPool.rebuildLookup(UdpEndpointKey{Src: src, Dst: dst, RouteScope: desiredScope}); has {
		return ue, ue != nil
	}
	value, ok := m.udpBySource.Load(src)
	if !ok {
		return nil, false
	}
	snapshot, ok := value.(*udpFlowSourceSnapshot)
	if !ok || snapshot == nil {
		return nil, false
	}
	if snapshot.epochCounts[currentEpoch] == len(snapshot.flows) {
		// Every flow for this source already routes under the current
		// epoch: no retained (stale-epoch) endpoint can exist. This keeps
		// the per-packet probe off the O(flows) scan for high-fan-out
		// sources outside reload windows.
		return nil, false
	}
	var selected *UDPFlowRuntime
	selectedScore := -1
	for _, flow := range snapshot.flows {
		if flow == nil || flow.endpoint == nil || flow.binding.Route.PolicyEpoch == currentEpoch {
			continue
		}
		key := flow.endpoint.poolKey
		if flow.endpoint.prepared.Load() || flow.endpoint.detachedRebuildPeer(dst) {
			continue
		}
		if key.Dst.IsValid() && key.Dst != dst {
			continue
		}
		if key.RouteScope != (udpEndpointRouteScope{}) && key.RouteScope != desiredScope {
			continue
		}
		score := 0
		if key.Dst.IsValid() {
			score += 2
		}
		if key.RouteScope == desiredScope {
			score++
		}
		if score > selectedScore {
			selected = flow
			selectedScore = score
		}
	}
	if selected == nil || selected.endpoint.IsDead() {
		return nil, false
	}
	return selected.endpoint, true
}

// appendUDPFlowSourceLocked publishes a new immutable per-source index. The
// caller serializes writers with SessionManager.generationsMu (the same mutex
// that used to guard the old global mu) so same-source snapshots never lose an
// append or removal.
func (m *SessionManager) appendUDPFlowSourceLocked(src netip.AddrPort, flow *UDPFlowRuntime) {
	if m == nil || flow == nil {
		return
	}
	var current []*UDPFlowRuntime
	if value, ok := m.udpBySource.Load(src); ok {
		if snapshot, snapshotOK := value.(*udpFlowSourceSnapshot); snapshotOK && snapshot != nil {
			current = snapshot.flows
		}
	}
	next := make([]*UDPFlowRuntime, len(current)+1)
	copy(next, current)
	next[len(current)] = flow
	m.udpBySource.Store(src, &udpFlowSourceSnapshot{
		flows:       next,
		epochCounts: udpFlowEpochCounts(next),
	})
}

// removeUDPFlowSourceLocked replaces one immutable per-source index. The
// caller serializes writers with SessionManager.generationsMu.
func (m *SessionManager) removeUDPFlowSourceLocked(src netip.AddrPort, flow *UDPFlowRuntime) {
	if m == nil || flow == nil {
		return
	}
	value, ok := m.udpBySource.Load(src)
	if !ok {
		return
	}
	snapshot, ok := value.(*udpFlowSourceSnapshot)
	if !ok || snapshot == nil {
		return
	}
	index := -1
	for i, candidate := range snapshot.flows {
		if candidate == flow {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	if len(snapshot.flows) == 1 {
		m.udpBySource.Delete(src)
		return
	}
	next := make([]*UDPFlowRuntime, len(snapshot.flows)-1)
	copy(next, snapshot.flows[:index])
	copy(next[index:], snapshot.flows[index+1:])
	m.udpBySource.Store(src, &udpFlowSourceSnapshot{
		flows:       next,
		epochCounts: udpFlowEpochCounts(next),
	})
}

// udpFlowEpochCounts tallies the routing epoch of every held flow. The
// snapshot rebuild paths are already O(flows); folding the tally in keeps the
// per-packet retained-endpoint probe O(1) in the steady state.
func udpFlowEpochCounts(flows []*UDPFlowRuntime) map[routing.PolicyEpoch]int {
	counts := make(map[routing.PolicyEpoch]int, 1)
	for _, flow := range flows {
		if flow != nil {
			counts[flow.binding.Route.PolicyEpoch]++
		}
	}
	return counts
}

// ActiveConnections returns all process-owned TCP and UDP flows. The counts
// are lock-free atomics, so the answer is a close-enough eventual snapshot
// under concurrent adoption — matching its status-reporting use.
func (m *SessionManager) ActiveConnections() int {
	if m == nil {
		return 0
	}
	return int(m.tcpCount.Load() + m.udpCount.Load())
}

func (f *FlowRuntime) abort() error {
	if f == nil {
		return nil
	}
	var err error
	f.abortOnce.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		// Cancel first so netpoll and blocked setup writes wake. The relay
		// must finish sampling TCP_INFO before either descriptor is closed.
		f.offloadMu.Lock()
		f.offloadMu.Unlock()
		var errs []error
		if f.ingress != nil {
			if closeErr := f.ingress.Close(); closeErr != nil && !commonerrors.IsClosedConnection(closeErr) {
				errs = append(errs, closeErr)
			}
		}
		if egress := f.Egress(); egress != nil {
			if closeErr := egress.Close(); closeErr != nil && !commonerrors.IsClosedConnection(closeErr) {
				errs = append(errs, closeErr)
			}
		}
		err = stderrors.Join(errs...)
		f.finish()
	})
	return err
}

// migrateWithRuntime transfers a TCP flow from its current generation to a new
// one without closing the underlying kernel sockets. Holding egressMu
// serializes the transfer against early TLS replay so the new lease always
// matches the flow's live dialer.
func (f *FlowRuntime) migrateWithRuntime(
	m *SessionManager,
	oldEpoch, newEpoch routing.PolicyEpoch,
	newBpf *bpfObjects,
	newRuntime *egressRuntime,
) (migrated bool, leaseUnavailable bool) {
	if f == nil {
		return false, false
	}
	f.egressMu.Lock()
	if f.egressClosed.Load() {
		f.egressMu.Unlock()
		return false, false
	}
	cur := f.egressState.Load()
	if cur == nil || cur.binding.Route.PolicyEpoch != oldEpoch {
		f.egressMu.Unlock()
		return false, false
	}
	newLease, retainedGroup := newRuntime.transferLease(cur.lease)
	if newLease == nil {
		f.egressMu.Unlock()
		return false, true
	}

	// Step 1: BPF re-pin. Failures here are non-fatal — the flow can
	// still relay via userspace — so we proceed even if no entries
	// were copied. Successful pins are tracked for cleanup on finish.
	if newBpf != nil {
		f.repinConnStateMapsForRollback(newBpf)
	}

	// Step 2: Bind the new lease before releasing the old one. This
	// keeps the dialer reference count monotonic across the swap.
	next := *cur
	next.lease = newLease
	if retainedGroup != nil {
		next.binding.Egress.Outbound = retainedGroup
	}

	// Step 3: Move the flow from the old generation to the new one.
	// This is the commit point: after this the flow belongs to the
	// new generation for tracking purposes, and the old lease can be
	// released without risking an underflow in the old runtime.
	// generationsMu keeps this swap atomic against AbortGeneration /
	// MigrateGeneration epoch filters and the counter table.
	m.generationsMu.Lock()
	m.releaseGenerationLocked(oldEpoch)
	next.binding.Route.PolicyEpoch = newEpoch
	m.retainGenerationLocked(newEpoch)
	f.egressState.Store(&next)
	m.generationsMu.Unlock()
	f.egressMu.Unlock()

	if cur.lease != nil {
		_ = cur.lease.release()
	}
	return true, false
}

// repinConnStateMapsForRollback is the rollback-aware variant of
// repinConnStateMaps. It returns the keys that were successfully re-pinned
// so the caller can undo the operation if a later step fails.
func (f *FlowRuntime) repinConnStateMapsForRollback(newBpf *bpfObjects) []bpfTuplesKey {
	if f == nil || newBpf == nil || newBpf.ConnStateMap == nil || f.manager == nil {
		return nil
	}
	oldBpf := f.manager.udpBPF.Load()
	if oldBpf == nil || oldBpf.ConnStateMap == nil {
		return nil
	}
	oldStore := f.manager.connStateStore(oldBpf.ConnStateMap)
	newStore := f.manager.connStateStore(newBpf.ConnStateMap)
	if oldStore == nil || newStore == nil {
		return nil
	}

	var rePinned []bpfTuplesKey
	for i := range int(f.pinKeyCount) {
		var value bpfConnState
		if err := oldStore.LookupConnState(&f.pinKeys[i], &value); err != nil {
			continue
		}
		if err := newStore.UpdateConnState(&f.pinKeys[i], &value, ebpf.UpdateAny); err != nil {
			break
		}
		rePinned = append(rePinned, f.pinKeys[i])
	}
	if len(rePinned) > 0 {
		f.manager.generationsMu.Lock()
		existingIdx := -1
		for idx := range f.migratedBpf {
			if f.migratedBpf[idx].bpf != nil && f.migratedBpf[idx].bpf.ConnStateMap == newBpf.ConnStateMap {
				existingIdx = idx
				break
			}
		}
		if existingIdx < 0 {
			f.migratedBpf = append(f.migratedBpf, migratedConnStatePin{bpf: newBpf})
			existingIdx = len(f.migratedBpf) - 1
		}
		entry := &f.migratedBpf[existingIdx]
		for _, key := range rePinned {
			alreadyPinned := false
			for i := range int(entry.keyCount) {
				if entry.keys[i] == key {
					alreadyPinned = true
					break
				}
			}
			if !alreadyPinned && int(entry.keyCount) < len(entry.keys) {
				entry.keys[entry.keyCount] = key
				entry.keyCount++
				shard := &f.manager.pinnedShards[tuplesShardIndex(&key)]
				shard.pin(key)
			}
		}
		f.manager.generationsMu.Unlock()
	}
	return rePinned
}

// ActiveTCPConnections returns the number of process-owned TCP flows.
func (m *SessionManager) ActiveTCPConnections() int {
	if m == nil {
		return 0
	}
	return int(m.tcpCount.Load())
}

// AbortGeneration closes every flow established under one policy epoch.
// The manager remains open for flows created by other or future generations.
func (m *SessionManager) AbortGeneration(epoch routing.PolicyEpoch) error {
	if m == nil {
		return nil
	}
	// generationsMu keeps epoch reads mutually exclusive with the migrate()
	// commit that moves a flow between epochs, exactly like the old global mu.
	flows := make([]*FlowRuntime, 0)
	udpFlows := make([]*UDPFlowRuntime, 0)
	m.generationsMu.Lock()
	m.flows.Range(func(_, v any) bool {
		flow := v.(*FlowRuntime)
		if flow.Binding().Route.PolicyEpoch == epoch {
			flows = append(flows, flow)
		}
		return true
	})
	m.udpFlows.Range(func(_, v any) bool {
		flow := v.(*UDPFlowRuntime)
		if flow.binding.Route.PolicyEpoch == epoch {
			udpFlows = append(udpFlows, flow)
		}
		return true
	})
	m.generationsMu.Unlock()
	var errs []error
	for _, flow := range flows {
		if err := flow.abort(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, flow := range udpFlows {
		if err := flow.abort(); err != nil {
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

// MigrateGeneration attempts to transfer TCP flows established under the old
// epoch to the new generation without closing the underlying kernel sockets.
// Each flow keeps its relay goroutines alive and re-pins its conn_state_map
// entries into newBpf so the fresh BPF datapath can bypass userspace for
// subsequent packets. Flows that cannot be migrated (e.g. the new runtime
// does not hold a matching dialer reference) are left untouched and should
// be aborted or drained by the caller.
//
// Returns the count of successfully migrated flows and the count of flows
// that could not be migrated.
func (m *SessionManager) MigrateGeneration(
	oldEpoch, newEpoch routing.PolicyEpoch,
	newBpf *bpfObjects,
	newRuntime *egressRuntime,
) (migrated int, remaining int) {
	if m == nil {
		return 0, 0
	}
	// Hold generationsMu while collecting so a concurrent migrate() cannot
	// move a flow's epoch between the filter and the commit — the same
	// exclusion the old global mu provided.
	m.generationsMu.Lock()
	var flows []*FlowRuntime
	m.flows.Range(func(_, v any) bool {
		flow := v.(*FlowRuntime)
		if flow.Binding().Route.PolicyEpoch == oldEpoch {
			flows = append(flows, flow)
		}
		return true
	})
	m.generationsMu.Unlock()

	for _, flow := range flows {
		ok, leaseMiss := flow.migrateWithRuntime(m, oldEpoch, newEpoch, newBpf, newRuntime)
		if ok {
			migrated++
		} else if leaseMiss {
			remaining++
		}
	}
	return migrated, remaining
}

// AbortAll closes every established flow without closing the manager.
func (m *SessionManager) AbortAll() error {
	return m.abortAllWithReason(flowCloseReload)
}

func (m *SessionManager) abortAllWithReason(reason int32) error {
	if m == nil {
		return nil
	}
	flows := make([]*FlowRuntime, 0, 16)
	udpFlows := make([]*UDPFlowRuntime, 0, 16)
	m.flows.Range(func(_, v any) bool {
		flows = append(flows, v.(*FlowRuntime))
		return true
	})
	m.udpFlows.Range(func(_, v any) bool {
		udpFlows = append(udpFlows, v.(*UDPFlowRuntime))
		return true
	})
	var errs []error
	for _, flow := range flows {
		flow.closeReason.CompareAndSwap(flowCloseNormal, reason)
		if err := flow.abort(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, flow := range udpFlows {
		flow.closeReason.CompareAndSwap(flowCloseNormal, reason)
		if err := flow.abort(); err != nil {
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

// Close prevents new adoption and aborts all process-owned flows.
func (m *SessionManager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		m.cancel()
		m.closeErr = m.abortAllWithReason(flowCloseShutdown)
	})
	return m.closeErr
}

func (m *SessionManager) recordClosedFlow(flow AdminClosedFlow) {
	m.recordClosedFlowWithMark(flow, nil)()
}

func (m *SessionManager) recordClosedFlowWithMark(flow AdminClosedFlow, onRecorded func()) func() {
	if m == nil || m.accounting == nil {
		if onRecorded != nil {
			onRecorded()
		}
		return func() {}
	}
	return m.accounting.RecordClosedWithMark(flow, onRecorded)
}

// CloseConnectionByID terminates one active TCP or UDP flow matching id ("tcp:<n>" or "udp:<n>").
func (m *SessionManager) CloseConnectionByID(id string) bool {
	if m == nil || id == "" {
		return false
	}
	if raw, ok := strings.CutPrefix(id, "tcp:"); ok {
		wantID, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return false
		}
		var target *FlowRuntime
		m.flows.Range(func(_, value any) bool {
			if flow := value.(*FlowRuntime); flow != nil && flow.id == wantID {
				target = flow
				return false
			}
			return true
		})
		if target != nil {
			target.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
			_ = target.abort()
			return true
		}
		return false
	}
	if raw, ok := strings.CutPrefix(id, "udp:"); ok {
		wantID, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return false
		}
		var target *UDPFlowRuntime
		m.udpFlows.Range(func(_, value any) bool {
			if flow := value.(*UDPFlowRuntime); flow != nil && flow.id == wantID {
				target = flow
				return false
			}
			return true
		})
		if target != nil {
			target.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
			_ = target.abort()
			return true
		}
		return false
	}
	return false
}

// CloseConnectionsWhere terminates all active TCP/UDP flows satisfying match.
func (m *SessionManager) CloseConnectionsWhere(match func(AdminConnection) bool) int {
	if m == nil {
		return 0
	}
	now := time.Now()
	tcp, udp := m.snapshotFlowRuntimes()
	var abortTCP []*FlowRuntime
	var abortUDP []*UDPFlowRuntime
	for _, flow := range tcp {
		if match == nil || match(adminConnectionFromTCPAt(flow, now)) {
			abortTCP = append(abortTCP, flow)
		}
	}
	for _, flow := range udp {
		if match == nil || match(adminConnectionFromUDPAt(flow, now)) {
			abortUDP = append(abortUDP, flow)
		}
	}
	for _, flow := range abortTCP {
		flow.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
		_ = flow.abort()
	}
	for _, flow := range abortUDP {
		flow.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
		_ = flow.abort()
	}
	return len(abortTCP) + len(abortUDP)
}

// CloseConnections terminates all active TCP/UDP flows matching filter.
func (m *SessionManager) CloseConnections(filter AdminConnectionFilter) int {
	filter = filter.normalized()
	if filter.IsEmpty() {
		return m.CloseConnectionsWhere(nil)
	}
	return m.CloseConnectionsWhere(func(item AdminConnection) bool {
		return item.matches(filter)
	})
}

// CloseConnectionsByTuple aborts any active userspace flow matching the 5-tuple.
func (m *SessionManager) CloseConnectionsByTuple(proto uint8, src, dst netip.AddrPort) int {
	if m == nil || !src.IsValid() || !dst.IsValid() {
		return 0
	}
	norm := func(a netip.AddrPort) netip.AddrPort {
		return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	}
	wantSrc := norm(src)
	wantDst := norm(dst)
	closed := 0
	tcp, udp := m.snapshotFlowRuntimes()
	if proto == 6 {
		for _, flow := range tcp {
			if flow != nil && norm(flow.src) == wantSrc && norm(flow.dst) == wantDst {
				flow.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
				_ = flow.abort()
				closed++
			}
		}
		return closed
	}
	if proto == 17 {
		for _, flow := range udp {
			if flow != nil {
				fSrc, fDst := udpFlowAddrs(flow)
				if norm(fSrc) == wantSrc && norm(fDst) == wantDst {
					flow.closeReason.CompareAndSwap(flowCloseNormal, flowCloseAborted)
					_ = flow.abort()
					closed++
				}
			}
		}
	}
	return closed
}

func (c *ControlPlane) recordClosedFlow(flow AdminClosedFlow) {
	c.recordClosedFlowWithMark(flow, nil)()
}

func (c *ControlPlane) recordClosedFlowWithMark(flow AdminClosedFlow, onRecorded func()) func() {
	if c == nil {
		if onRecorded != nil {
			onRecorded()
		}
		return func() {}
	}
	if manager, _ := c.controlPlaneSessionManager(); manager != nil {
		return manager.recordClosedFlowWithMark(flow, onRecorded)
	}
	if onRecorded != nil {
		onRecorded()
	}
	return func() {}
}

func (c *ControlPlane) SetClosedFlowObserver(fn func(AdminClosedFlow)) {
	if c == nil {
		return
	}
	if manager, _ := c.controlPlaneSessionManager(); manager != nil && manager.accounting != nil {
		manager.accounting.SetClosedFlowObserver(fn)
	}
}

func (c *ControlPlane) AdminClosedFlows(limit int, filter AdminConnectionFilter) AdminClosedFlowsSnapshot {
	return c.AdminClosedFlowsAfter(limit, filter, 0)
}

func (c *ControlPlane) AdminClosedFlowsAfter(limit int, filter AdminConnectionFilter, afterSeq uint64) AdminClosedFlowsSnapshot {
	if c == nil {
		return AdminClosedFlowsSnapshot{Flows: []AdminClosedFlow{}}
	}
	manager, _ := c.controlPlaneSessionManager()
	if manager == nil || manager.accounting == nil {
		return AdminClosedFlowsSnapshot{Flows: []AdminClosedFlow{}}
	}
	return manager.accounting.SnapshotClosedAfter(limit, filter, afterSeq)
}

func (c *ControlPlane) allActiveAdminConnections() []AdminConnection {
	if c == nil {
		return nil
	}
	var out []AdminConnection
	if manager, _ := c.controlPlaneSessionManager(); manager != nil {
		out = manager.allActiveAdminConnections()
	}
	if inbound := activeInboundManager.Load().accountingUDPConnections(); len(inbound) > 0 {
		out = append(out, inbound...)
	}
	return out
}

func (c *ControlPlane) AdminTrafficSummary(topN int) AdminTrafficSummary {
	if c == nil {
		return NewTrafficAccounting().Summary(nil, topN)
	}
	manager, _ := c.controlPlaneSessionManager()
	if manager == nil || manager.accounting == nil {
		return NewTrafficAccounting().Summary(nil, topN)
	}
	return manager.accounting.SummaryWithCollector(c.allActiveAdminConnections, topN)
}

func (c *ControlPlane) AdminResetTrafficSummary() {
	if c == nil {
		return
	}
	manager, _ := c.controlPlaneSessionManager()
	if manager == nil || manager.accounting == nil {
		return
	}
	manager.accounting.ResetWithCollector(c.allActiveAdminConnections)
}

func (c *ControlPlane) AdminCloseConnection(id string) bool {
	if c == nil || id == "" {
		return false
	}
	if manager, _ := c.controlPlaneSessionManager(); manager != nil {
		if manager.CloseConnectionByID(id) {
			return true
		}
	}
	return activeInboundManager.Load().CloseUDPConnectionByID(id)
}

func (c *ControlPlane) AdminCloseConnections(filter AdminConnectionFilter) int {
	if c == nil {
		return 0
	}
	closed := 0
	if manager, _ := c.controlPlaneSessionManager(); manager != nil {
		closed += manager.CloseConnections(filter)
	}
	closed += activeInboundManager.Load().CloseUDPConnections(filter)
	return closed
}

// AdminCloseGroupOtherConnections terminates active connections routed through
// groupName that do not belong to keepMember.
func (c *ControlPlane) AdminCloseGroupOtherConnections(groupName, keepMember string) int {
	groupName = strings.TrimSpace(groupName)
	keepMember = strings.TrimSpace(keepMember)
	if c == nil || groupName == "" || keepMember == "" {
		return 0
	}
	var group *outbound.DialerGroup
	for _, g := range c.outbounds {
		if g != nil && g.Name == groupName {
			group = g
			break
		}
	}
	var child *outbound.DialerGroup
	if group != nil {
		child = group.NestedGroupNamed(keepMember)
	}
	var childLeaves map[string]struct{}
	if child != nil {
		leafNames := child.MemberLeafNames()
		childLeaves = make(map[string]struct{}, len(leafNames))
		for _, leaf := range leafNames {
			childLeaves[strings.ToLower(leaf)] = struct{}{}
		}
	}
	shouldClose := func(item AdminConnection) bool {
		if !strings.EqualFold(item.Outbound, groupName) {
			return false
		}
		if child != nil {
			if len(item.Chain) >= 3 {
				return !strings.EqualFold(item.Chain[1], keepMember)
			}
			_, ok := childLeaves[strings.ToLower(item.Dialer)]
			return !ok
		}
		return !strings.EqualFold(item.Dialer, keepMember)
	}
	closed := 0
	if manager, _ := c.controlPlaneSessionManager(); manager != nil {
		closed += manager.CloseConnectionsWhere(shouldClose)
	}
	closed += activeInboundManager.Load().CloseUDPConnectionsWhere(shouldClose)
	return closed
}

func (f *FlowRuntime) setFallbackDirectLease(groupName string, gen uint64) {
	if f == nil || gen == 0 {
		return
	}
	f.fallbackLeaseMu.Lock()
	f.fallbackGroup = groupName
	f.fallbackLeaseGen = gen
	f.fallbackLeaseMu.Unlock()
}

func (f *FlowRuntime) matchesFallbackDirectLease(groupName string, minValidGen uint64) bool {
	if f == nil || minValidGen == 0 {
		return false
	}
	f.fallbackLeaseMu.RLock()
	match := f.fallbackLeaseGen > 0 && f.fallbackLeaseGen < minValidGen && f.fallbackGroup == groupName
	f.fallbackLeaseMu.RUnlock()
	return match
}

// RetireFallbackDirectSessions closes active TCP sessions that were opened
// under a degraded fallback-to-DIRECT lease older than minValidGen for
// groupName. Genuine direct sessions (fallbackLeaseGen == 0) are untouched.
func (m *SessionManager) RetireFallbackDirectSessions(groupName string, minValidGen uint64) int {
	if m == nil || groupName == "" || minValidGen == 0 {
		return 0
	}
	var targets []*FlowRuntime
	m.flows.Range(func(_, v any) bool {
		flow, ok := v.(*FlowRuntime)
		if ok && flow.matchesFallbackDirectLease(groupName, minValidGen) {
			targets = append(targets, flow)
		}
		return true
	})
	for _, flow := range targets {
		_ = flow.abort()
	}
	return len(targets)
}
