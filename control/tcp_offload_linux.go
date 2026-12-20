//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"structs"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// tcpOffloadEpollWaitCap caps each epoll wait so the idle watchdog and the
	// half-close timer stay responsive.
	tcpOffloadEpollWaitCap = 1 * time.Second
	// relayPassWriteTimeout bounds a userspace-fallback write to a congested
	// peer socket so one stalled direction cannot wedge the session loop.
	relayPassWriteTimeout = 5 * time.Second
)

var errTCPRelayOffloadUnavailable = errors.New("tcp relay eBPF offload unavailable")

// epollCtlAddIgnoreExist adds fd to epfd. EEXIST means the fd is already a
// member (fuse recovery re-ADD); that is not a fatal error.
func epollCtlAddIgnoreExist(epfd int, fd int, event *unix.EpollEvent) error {
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, fd, event); err != nil && err != unix.EEXIST {
		return err
	}
	return nil
}

// tcpRelayOffloadSession wires one relay pair into the fast_sock SOCKHASH.
//
// Keying convention (shared with tcp_offload_redirect in tproxy.c): a socket
// is registered under its reversed four-tuple
// (sip=remote, dip=local, sport=remote_port, dport=local_port) and the value
// stored is the peer socket's fd. When the sk_skb stream-verdict program runs
// on received data it computes the same key and redirects to the peer's
// egress path, so the peer socket transmits the data.
type tcpRelayOffloadSession struct {
	fastSock *ebpf.Map
	pauseMap *ebpf.Map
	sentMap  *ebpf.Map
	stateMap *ebpf.Map
	ctrlMap  *ebpf.Map
	statsMap *ebpf.Map
	coord    *tcpOffloadCoordinator
	log      *logrus.Logger

	left    *net.TCPConn
	right   *net.TCPConn
	leftFD  int
	rightFD int

	leftKey  bpfTuplesKey
	rightKey bpfTuplesKey

	// Baseline tcp_info receive counters at registration, for final accounting.
	leftRxBase   uint64
	rightRxBase  uint64
	txBase       [2]uint64
	finSent      uint8
	terminalDebt [2]tcpTerminalDebtObservation

	// finalLeftRx/finalRightRx capture the accounting deltas before the
	// sockets are force-closed: tcp_info is unreadable after close, and most
	// exit paths (half-close timeout, idle, backlog guard, ctx cancellation)
	// close the sockets themselves.
	finalLeftRx  int64
	finalRightRx int64
	accounted    atomic.Bool

	// fused marks the backlog fuse as engaged: the verdict program passes
	// data through (pause map) and the userspace fallback forwards it.
	fused bool
	// fusePassBytes records userspace-fallback traffic for relay accounting
	// checks only; it is not part of the backlog calculation.
	fusePassBytes uint64
	// fallbackReady is the terminal forwarding state: both pause keys stay
	// installed and epoll drives userspace reads until this session closes.
	// Returning to redirection could overtake a queued SK_PASS tail.
	fallbackReady bool
	// reportedBacklog is this session's current contribution to coord.globalBacklog.
	reportedBacklog uint64
	fuseReason      uint8

	// live, when set, receives tcp_info receive deltas while the session runs
	// so an offloaded flow's byte counters (flow list, global rate) advance
	// during the transfer instead of jumping once at close. reportedLeftRx
	// and reportedRightRx are what live has already been given; they are only
	// touched by the Run goroutine and by the caller after Run returns.
	live            *tcpOffloadLiveAccounting
	reportedLeftRx  int64
	reportedRightRx int64

	forceCloseOnce sync.Once
	closeOnce      sync.Once
}

// reportLive pushes the tcp_info receive growth since the previous report to
// the live recorders. It reads two getsockopt(TCP_INFO) from the control
// plane only; the kernel redirect path is untouched. Once the sockets are
// force-closed the final snapshot owns accounting and this is a no-op.
func (s *tcpRelayOffloadSession) reportLive() {
	if s.live == nil || s.accounted.Load() {
		return
	}
	l, r, err := s.rxDeltas()
	if err != nil {
		return
	}
	if d := l - s.reportedLeftRx; d > 0 {
		s.reportedLeftRx = l
		s.live.Upload(d) // left (client) received => upload
	}
	if d := r - s.reportedRightRx; d > 0 {
		s.reportedRightRx = r
		s.live.Download(d) // right (egress) received => download
	}
}

// recordFinal records what Run returned (session totals) minus what live
// reports already covered, so no byte is counted twice. With live reporting
// the remainder goes through the same recorders as the live reports: the
// full download recorder would measure TTFB against the flow lifetime.
func (s *tcpRelayOffloadSession) recordFinal(leftRx, rightRx int64, leftRecord, rightRecord func(int64)) {
	if s.live != nil {
		leftRecord, rightRecord = s.live.Download, s.live.Upload
	}
	if d := leftRx - s.reportedLeftRx; d > 0 {
		rightRecord(d) // left (client) received => upload
	}
	if d := rightRx - s.reportedRightRx; d > 0 {
		leftRecord(d) // right (egress) received => download
	}
}

func (c *ControlPlane) prepareTCPRelayOffload() *tcpRelayOffloadRuntime {
	if c == nil || c.core == nil || !c.core.tcpSockmapOffloadReady.Load() {
		return nil
	}
	core := c.core
	core.mu.Lock()
	defer core.mu.Unlock()
	if !core.tcpSockmapOffloadReady.Load() {
		return nil
	}
	bpf := core.bpf.Load()
	if bpf == nil {
		return nil
	}
	r, err := acquireTCPOffloadRuntime(bpf)
	if err != nil {
		return nil
	}
	r.log = c.log
	return r
}

func (c *ControlPlane) tryOffloadTCPRelay(ctx context.Context, left, right netproxy.Conn, leftRecord, rightRecord func(int64), live *tcpOffloadLiveAccounting) (bool, string, error) {
	r := c.prepareTCPRelayOffload()
	defer r.close()
	return r.run(ctx, left, right, leftRecord, rightRecord, live)
}

func (r *tcpRelayOffloadRuntime) coordinator() *tcpOffloadCoordinator {
	if r != nil && r.coord != nil {
		return r.coord
	}
	return getDefaultTCPOffloadCoordinator()
}

func (s *tcpRelayOffloadSession) coordinator() *tcpOffloadCoordinator {
	if s != nil && s.coord != nil {
		return s.coord
	}
	return getDefaultTCPOffloadCoordinator()
}

func (r *tcpRelayOffloadRuntime) run(ctx context.Context, left, right netproxy.Conn, leftRecord, rightRecord func(int64), live *tcpOffloadLiveAccounting) (offloaded bool, reason string, err error) {
	if r == nil {
		return false, "offload disabled", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, "canceled", err
	}
	// Check admission before prefix/early-data consumption so rejected flows
	// fall back cleanly to the userspace relay with intact buffered prefixes.
	if r.maps.fastSock != nil {
		if ok, rejectReason := r.coordinator().allowAdmission(r.maps.ctrl); !ok {
			return false, rejectReason, nil
		}
	}
	// Cancellation also has to interrupt prefix and early-data writes
	// before Run installs its poll waiter.
	stop := context.AfterFunc(ctx, func() {
		now := time.Now()
		_ = left.SetWriteDeadline(now)
		_ = right.SetWriteDeadline(now)
	})
	session, err := newTCPRelayOffloadSessionWithMaps(r.log, r.maps, r.coord, left, right, leftRecord, rightRecord)
	stop()
	if err != nil {
		if errors.Is(err, errTCPRelayOffloadUnavailable) {
			return false, tcpRelayOffloadReason(err), nil
		}
		return false, "", err
	}
	defer func() { _ = session.Close() }()
	session.live = live
	if session.live != nil && session.live.SetOffloaded != nil {
		session.live.SetOffloaded(true)
		defer session.live.SetOffloaded(false)
	}

	if r.log != nil && r.log.IsLevelEnabled(logrus.DebugLevel) {
		r.log.Debugf("TCP relay eBPF offload: %v <-> %v", session.left.RemoteAddr(), session.right.RemoteAddr())
	}

	leftRx, rightRx, err := session.Run(ctx)
	session.recordFinal(leftRx, rightRx, leftRecord, rightRecord)
	return true, "", err
}

func newTCPRelayOffloadSession(log *logrus.Logger, fastSock, pauseMap, sentMap *ebpf.Map, left, right netproxy.Conn, leftRecord, rightRecord func(int64)) (*tcpRelayOffloadSession, error) {
	return newTCPRelayOffloadSessionWithMaps(log, tcpOffloadMaps{
		fastSock: fastSock,
		pause:    pauseMap,
		sent:     sentMap,
	}, nil, left, right, leftRecord, rightRecord)
}

func newTCPRelayOffloadSessionWithMaps(log *logrus.Logger, maps tcpOffloadMaps, coord *tcpOffloadCoordinator, left, right netproxy.Conn, leftRecord, rightRecord func(int64)) (*tcpRelayOffloadSession, error) {
	leftTCP, ok := unwrapRelayTCPConn(left)
	if !ok {
		return nil, fmt.Errorf("%w: left connection cannot be unwrapped to *net.TCPConn", errTCPRelayOffloadUnavailable)
	}
	rightTCP, ok := unwrapRelayTCPConn(right)
	if !ok {
		return nil, fmt.Errorf("%w: right connection cannot be unwrapped to *net.TCPConn", errTCPRelayOffloadUnavailable)
	}
	if !tcpConnSupportsEBPFRedirect(leftTCP) {
		return nil, fmt.Errorf("%w: left connection is not ipv4/ipv6 tcp", errTCPRelayOffloadUnavailable)
	}
	if !tcpConnSupportsEBPFRedirect(rightTCP) {
		return nil, fmt.Errorf("%w: right connection is not ipv4/ipv6 tcp", errTCPRelayOffloadUnavailable)
	}

	// Do not consume any prefix until both sockets qualify. Record successful
	// bytes even when the final write fails. A consumed but unwritten suffix
	// cannot be reconstructed by restarting the userspace relay.
	prefixN, err := tcpOffloadFlushLeftPrefix(left, right)
	if prefixN > 0 {
		rightRecord(int64(prefixN))
	}
	if err != nil {
		return nil, fmt.Errorf("flush offload prefix: %w", err)
	}
	if err := drainOffloadDirection(leftTCP, rightTCP, rightRecord); err != nil {
		return nil, err
	}
	if err := drainOffloadDirection(rightTCP, leftTCP, leftRecord); err != nil {
		return nil, err
	}

	leftPending, err := tcpConnHasPendingReadData(leftTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect left receive queue: %v", errTCPRelayOffloadUnavailable, err)
	}
	if leftPending {
		return nil, fmt.Errorf("%w: left receive queue already has data", errTCPRelayOffloadUnavailable)
	}
	rightPending, err := tcpConnHasPendingReadData(rightTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect right receive queue: %v", errTCPRelayOffloadUnavailable, err)
	}
	if rightPending {
		return nil, fmt.Errorf("%w: right receive queue already has data", errTCPRelayOffloadUnavailable)
	}

	leftKey, err := tcpConnTuplesKey(leftTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: left tuple: %v", errTCPRelayOffloadUnavailable, err)
	}
	rightKey, err := tcpConnTuplesKey(rightTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: right tuple: %v", errTCPRelayOffloadUnavailable, err)
	}

	leftFD, err := tcpConnFD(leftTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: left fd: %v", errTCPRelayOffloadUnavailable, err)
	}
	rightFD, err := tcpConnFD(rightTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: right fd: %v", errTCPRelayOffloadUnavailable, err)
	}

	leftRxBase, leftTxBase, err := tcpOffloadBaseline(leftTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: left baseline: %v", errTCPRelayOffloadUnavailable, err)
	}
	rightRxBase, rightTxBase, err := tcpOffloadBaseline(rightTCP)
	if err != nil {
		return nil, fmt.Errorf("%w: right baseline: %v", errTCPRelayOffloadUnavailable, err)
	}

	session := &tcpRelayOffloadSession{
		fastSock:    maps.fastSock,
		pauseMap:    maps.pause,
		sentMap:     maps.sent,
		stateMap:    maps.state,
		ctrlMap:     maps.ctrl,
		statsMap:    maps.stats,
		coord:       coord,
		log:         log,
		left:        leftTCP,
		right:       rightTCP,
		leftFD:      leftFD,
		rightFD:     rightFD,
		leftKey:     leftKey,
		rightKey:    rightKey,
		leftRxBase:  leftRxBase,
		txBase:      [2]uint64{leftTxBase, rightTxBase},
		rightRxBase: rightRxBase,
	}
	if err := session.register(); err != nil {
		return nil, err
	}
	return session, nil
}

func (s *tcpRelayOffloadSession) register() error {
	coord := s.coordinator()
	coord.syncCtrl(s.ctrlMap, true)
	if s.pauseMap != nil {
		_ = s.pauseMap.Delete(&s.leftKey)
		_ = s.pauseMap.Delete(&s.rightKey)
	}
	if s.stateMap != nil {
		leftState := bpfTcpOffloadStateVal{
			TxBase:     s.txBase[1],
			LimitBytes: coord.policy.PerFlowCap,
		}
		if err := s.stateMap.Update(&s.leftKey, &leftState, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("%w: init left state: %v", errTCPRelayOffloadUnavailable, err)
		}
		rightState := bpfTcpOffloadStateVal{
			TxBase:     s.txBase[0],
			LimitBytes: coord.policy.PerFlowCap,
		}
		if err := s.stateMap.Update(&s.rightKey, &rightState, ebpf.UpdateAny); err != nil {
			_ = s.stateMap.Delete(&s.leftKey)
			return fmt.Errorf("%w: init right state: %v", errTCPRelayOffloadUnavailable, err)
		}
	}
	if err := s.fastSock.Update(&s.leftKey, uint64(s.rightFD), ebpf.UpdateAny); err != nil {
		if s.stateMap != nil {
			_ = s.stateMap.Delete(&s.leftKey)
			_ = s.stateMap.Delete(&s.rightKey)
		}
		return fmt.Errorf("%w: register left socket: %v", errTCPRelayOffloadUnavailable, err)
	}
	if err := s.fastSock.Update(&s.rightKey, uint64(s.leftFD), ebpf.UpdateAny); err != nil {
		_ = s.fastSock.Delete(&s.leftKey)
		if s.stateMap != nil {
			_ = s.stateMap.Delete(&s.leftKey)
			_ = s.stateMap.Delete(&s.rightKey)
		}
		return fmt.Errorf("%w: register right socket: %v", errTCPRelayOffloadUnavailable, err)
	}
	return nil
}

// Close unregisters the pair from fast_sock and clears the fuse maps.
// Sockets are closed by the caller.
func (s *tcpRelayOffloadSession) Close() error {
	var errs []error
	s.closeOnce.Do(func() {
		if s.fastSock != nil {
			if err := s.fastSock.Delete(&s.leftKey); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("delete left fast_sock key: %w", err))
			}
			if err := s.fastSock.Delete(&s.rightKey); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				errs = append(errs, fmt.Errorf("delete right fast_sock key: %w", err))
			}
		}
		if !s.fused {
			if reason := s.detectBPFPause(); reason != tcpOffloadPauseNone && reason != tcpOffloadPauseGo {
				recordTCPOffloadFuseReason(reason)
			}
		}
		// Clear fuse state so a future connection reusing the same tuples
		// starts with a clean backlog baseline and no residual pause.
		if s.pauseMap != nil {
			_ = s.pauseMap.Delete(&s.leftKey)
			_ = s.pauseMap.Delete(&s.rightKey)
		}
		if s.stateMap != nil {
			_ = s.stateMap.Delete(&s.leftKey)
			_ = s.stateMap.Delete(&s.rightKey)
		}
		if s.sentMap != nil {
			_ = s.sentMap.Delete(&s.leftKey)
			_ = s.sentMap.Delete(&s.rightKey)
		}
	})
	return errors.Join(errs...)
}

// offloadBacklog measures input consumed by the relay but not yet accepted by
// the opposite TCP send path. Entry-probe counters include failed attempts and
// must never control the fuse. Pending source data is still flow-controlled by
// TCP: exclude it so SK_PASS data cannot prevent userspace fallback from starting.
func (s *tcpRelayOffloadSession) offloadBacklog() (uint64, error) {
	conns := [2]*net.TCPConn{s.left, s.right}
	bases := [2]uint64{s.leftRxBase, s.rightRxBase}
	var backlog uint64
	for i, src := range conns {
		// Read pending first: a concurrent arrival may overestimate debt, but
		// must not make already redirected data look drained.
		pending, err := tcpConnPendingBytes(src)
		if err != nil {
			return 0, err
		}
		srcInfo, err := tcpConnInfo(src)
		if err != nil {
			return 0, err
		}
		rx := srcInfo.Bytes_received
		// bytes_received includes an orderly FIN sequence byte, even while
		// SK_PASS payload is still queued. Baselines precede FIN. A reset
		// during a disarmed drain must retire the session, not wait forever.
		switch srcInfo.State {
		case 8, 9, 11, 6: // CLOSE_WAIT, LAST_ACK, CLOSING, TIME_WAIT
			if rx == 0 {
				return 0, fmt.Errorf("missing offload FIN sequence byte")
			}
			rx--
		case 7: // TCP_CLOSE
			// Our earlier CloseWrite can make a source reach CLOSE before
			// its redirected tail drains (early response + upload). Preserve
			// that tail; CLOSE alone does not mean the destination is dead.
			if s.finSent == 0 {
				return 0, net.ErrClosed
			}
			if rx == 0 {
				return 0, fmt.Errorf("missing offload FIN sequence byte")
			}
			rx--
		}
		dst := conns[1-i]
		info, err := tcpConnInfo(dst)
		if err != nil {
			return 0, err
		}
		// Read ACKed before OUTQ, as in propagateFIN. Concurrent ACKs can
		// temporarily undercount acceptance, never falsely prove drain.
		queued, err := tcpConnOutQueue(dst)
		if err != nil {
			return 0, err
		}
		if pending < 0 || queued < 0 {
			return 0, fmt.Errorf("invalid offload queue counters")
		}
		accepted := info.Bytes_acked + uint64(queued)
		if rx < bases[i] {
			return 0, fmt.Errorf("offload receive counter moved backwards")
		}
		received := rx - bases[i]
		if received <= uint64(pending) {
			continue
		}
		consumed := received - uint64(pending)
		var sent uint64
		if accepted > s.txBase[1-i] {
			sent = accepted - s.txBase[1-i]
		}
		// Clamp each direction separately: an ACK/read race on one side
		// must not cancel real backlog on the other. Accepted bytes already
		// include userspace fallback writes; do not subtract those twice.
		if consumed > sent {
			if info.State == 7 { // a closed destination cannot accept this tail
				return 0, net.ErrClosed
			}
			backlog += consumed - sent
		}
	}
	return backlog, nil
}

func (s *tcpRelayOffloadSession) detectBPFPause() uint8 {
	if s.stateMap != nil {
		var st bpfTcpOffloadStateVal
		if err := s.stateMap.Lookup(&s.leftKey, &st); err == nil && st.Paused != tcpOffloadPauseNone {
			return st.Paused
		}
		st = bpfTcpOffloadStateVal{}
		if err := s.stateMap.Lookup(&s.rightKey, &st); err == nil && st.Paused != tcpOffloadPauseNone {
			return st.Paused
		}
	}
	if s.pauseMap != nil {
		var paused uint8
		if err := s.pauseMap.Lookup(&s.leftKey, &paused); err == nil && paused != 0 {
			return tcpOffloadPauseGo
		}
		paused = 0
		if err := s.pauseMap.Lookup(&s.rightKey, &paused); err == nil && paused != 0 {
			return tcpOffloadPauseGo
		}
	}
	return tcpOffloadPauseNone
}

func (s *tcpRelayOffloadSession) engageSessionFuse(reason uint8, backlog uint64) error {
	one := uint8(1)
	if err := s.pauseMap.Update(&s.leftKey, &one, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("pause left redirect: %w", err)
	}
	if err := s.pauseMap.Update(&s.rightKey, &one, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("pause right redirect: %w", err)
	}
	s.fused = true
	s.fuseReason = reason
	recordTCPOffloadFuseReason(reason)
	if s.log != nil && s.log.IsLevelEnabled(logrus.DebugLevel) {
		s.log.Debugf("TCP relay eBPF offload fuse engaged (reason=%d backlog=%d): %v <-> %v", reason, backlog, s.left.RemoteAddr(), s.right.RemoteAddr())
	}
	return nil
}

// fuseStep stops new redirects, then enables userspace forwarding only after
// every old redirected byte has entered the destination TCP send queue.
// The pause keys remain installed until Close: this transition is one-way.
func (s *tcpRelayOffloadSession) fuseStep() (engage, startFallback bool, err error) {
	if s.fastSock == nil || s.fallbackReady {
		return false, false, nil
	}
	backlog, err := s.offloadBacklog()
	if err != nil {
		return false, false, err
	}
	coord := s.coordinator()
	globalBacklog := coord.updateSessionBacklog(s.reportedBacklog, backlog)
	s.reportedBacklog = backlog
	memPressure := coord.refreshMemPressure(time.Now())
	coord.syncCtrl(s.ctrlMap, false)
	if s.fused {
		if backlog == 0 {
			s.fallbackReady = true
			if s.log != nil && s.log.IsLevelEnabled(logrus.DebugLevel) {
				s.log.Debugf("TCP relay eBPF offload tail drained; userspace fallback: %v <-> %v", s.left.RemoteAddr(), s.right.RemoteAddr())
			}
			return false, true, nil
		}
		return false, false, nil
	}
	var reason uint8
	if detected := s.detectBPFPause(); detected != tcpOffloadPauseNone {
		reason = detected
	} else if backlog > coord.policy.PerFlowCap {
		reason = tcpOffloadFuseReasonGoFlow
	} else if coord.policy.GlobalBudget > 0 && globalBacklog >= coord.policy.GlobalBudget && backlog > tcpOffloadFastPollBacklogThreshold {
		reason = tcpOffloadFuseReasonGoGlobal
	} else if memPressure && backlog > tcpOffloadMemPressureBacklogFloor {
		reason = tcpOffloadFuseReasonGoMem
	}
	if reason != tcpOffloadPauseNone {
		if err := s.engageSessionFuse(reason, backlog); err != nil {
			return false, false, err
		}
		return true, false, nil
	}
	return false, false, nil
}

// Run blocks until both relay sockets are closed (or close their pair on
// half-close timeout / idle timeout / context cancellation) and returns the
// bytes received on each side since registration for traffic accounting.
// The counters mirror what the user-space relay would have recorded: the
// left/right record callbacks count bytes written to the peer, which equals
// the bytes received on the corresponding socket.
func (s *tcpRelayOffloadSession) Run(ctx context.Context) (int64, int64, error) {
	return s.runWithTimeouts(ctx, relayIdleTimeout, relayHalfCloseTimeout)
}

func (s *tcpRelayOffloadSession) runWithTimeouts(ctx context.Context, idleTimeout, halfTimeout time.Duration) (leftRx, rightRx int64, err error) {
	tcpOffloadActive.Add(1)
	defer tcpOffloadActive.Add(-1)
	coord := s.coordinator()
	coord.sessionStart()
	defer func() {
		coord.sessionEnd(s.reportedBacklog, s.ctrlMap)
		s.reportedBacklog = 0
	}()
	finPending := false
	defer func() {
		if finPending {
			tcpOffloadFINPending.Add(-1)
		}
	}()
	defer func() {
		// Prefer the snapshot taken before a force-close; fall back to a live
		// read when the sockets are still open (graceful double-close exit).
		if l, r, ok := s.accountedDeltas(); ok {
			leftRx, rightRx = l, r
			return
		}
		l, r, aerr := s.rxDeltas()
		if aerr == nil {
			leftRx, rightRx = l, r
		}
	}()

	if ctx == nil {
		ctx = context.Background()
	}

	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return 0, 0, fmt.Errorf("epoll_create1: %w", err)
	}
	// The epoll descriptor is pollable: wait in Go netpoll instead of
	// occupying one OS thread per established offload session.
	if err := unix.SetNonblock(epfd, true); err != nil {
		unix.Close(epfd)
		return 0, 0, err
	}
	pollFile := os.NewFile(uintptr(epfd), "tcp-offload-epoll")
	defer pollFile.Close()
	// The epoll fd is already registered with Go netpoll. Expiring its read
	// deadline wakes the waiter without another descriptor per flow.
	stopWake := context.AfterFunc(ctx, func() {
		now := time.Now()
		_ = pollFile.SetReadDeadline(now)
		_ = s.left.SetDeadline(now)
		_ = s.right.SetDeadline(now)
	})
	defer stopWake()
	if err := pollFile.SetReadDeadline(time.Time{}); err != nil {
		return 0, 0, err
	}
	rawPoll, err := pollFile.SyscallConn()
	if err != nil {
		return 0, 0, err
	}

	poller := tcpOffloadPoller{epfd: epfd, fds: [2]int{s.leftFD, s.rightFD}}
	if err := poller.arm(); err != nil {
		s.forceClose()
		return 0, 0, err
	}

	var (
		events         [2]unix.EpollEvent
		lastProgress   = time.Now()
		lastGuard      = time.Now()
		lastLiveReport = time.Now()
		lastRxTotal    = s.leftRxBase + s.rightRxBase
	)

	for {
		if err := ctx.Err(); err != nil {
			// Generation retirement: force-close both sides. This is a normal
			// exit, mirroring how relayCore unblocks via SetReadDeadline.
			s.forceClose()
			return 0, 0, nil
		}

		if err := s.propagateFIN(poller.closed); err != nil {
			s.forceClose()
			if errors.Is(err, net.ErrClosed) {
				return 0, 0, nil
			}
			return 0, 0, err
		}
		if s.finSent == 3 {
			return 0, 0, nil
		}

		// Backlog fuse guard: compute the egress retry-queue backlog
		// (consumed input minus accepted TCP output), engage
		// the pause or start permanent userspace forwarding. Checked at the
		// top of every iteration (throttled) so a busy event stream cannot
		// starve it. Poll faster only while backlog/pressure/drain is active.
		guardInterval := tcpOffloadEpollWaitCap
		if !s.fallbackReady && ((s.fused) || s.reportedBacklog > tcpOffloadFastPollBacklogThreshold || coord.underPressure()) {
			guardInterval = tcpOffloadActiveBacklogPollInterval
		}
		now := time.Now()
		liveDue := now.Sub(lastLiveReport) >= tcpOffloadEpollWaitCap
		guardDue := now.Sub(lastGuard) >= guardInterval
		if liveDue {
			lastLiveReport = now
			s.reportLive()
		}
		if guardDue {
			lastGuard = now
			engage, startFallback, err := s.fuseStep()
			if err != nil {
				s.forceClose()
				if errors.Is(err, net.ErrClosed) {
					return 0, 0, nil
				}
				return 0, 0, fmt.Errorf("offload fallback transition: %w", err)
			}
			if engage {
				// Drop the fds from epoll while the kernel drains the
				// already-redirected skbs; level-triggered IN would
				// busy-loop otherwise.
				if err := poller.disarm(); err != nil {
					s.forceClose()
					return 0, 0, err
				}
			} else if startFallback {
				if err := poller.arm(); err != nil {
					s.forceClose()
					return 0, 0, err
				}
			}
		}

		guardInterval = tcpOffloadEpollWaitCap
		if !s.fallbackReady && (s.fused || s.reportedBacklog > tcpOffloadFastPollBacklogThreshold || coord.underPressure()) {
			guardInterval = tcpOffloadActiveBacklogPollInterval
		}
		waitMs := int(guardInterval.Milliseconds())
		pending := poller.closed != s.finSent
		if pending != finPending {
			if pending {
				tcpOffloadFINPending.Add(1)
			} else {
				tcpOffloadFINPending.Add(-1)
			}
			finPending = pending
		}
		if poller.closed != s.finSent {
			// The kernel retry queue has no userspace completion event. Only
			// while a FIN is waiting for its tail, resample promptly instead
			// of adding the normal one-second maintenance wait to the reply.
			waitMs = 10
		}
		timeout := idleTimeout
		if poller.closed != 0 && halfTimeout > 0 && (timeout <= 0 || halfTimeout < timeout) {
			timeout = halfTimeout
		}
		if timeout > 0 {
			// Redirected traffic does not generate EPOLLIN. Sample only at
			// maintenance ticks or an expiring deadline, never per event.
			if liveDue || time.Since(lastProgress) >= timeout {
				if rx, ok := s.rxTotalOK(); ok && rx != lastRxTotal {
					lastRxTotal = rx
					lastProgress = time.Now()
				}
			}
			remaining := timeout - time.Since(lastProgress)
			if remaining <= 0 {
				s.forceClose()
				return 0, 0, nil
			}
			waitMs = min(waitMs, max(1, int(remaining.Milliseconds())))
		}

		if err := pollFile.SetReadDeadline(time.Now().Add(time.Duration(waitMs) * time.Millisecond)); err != nil {
			return 0, 0, err
		}
		// Cancellation may have fired immediately before the deadline reset.
		if ctx.Err() != nil {
			continue
		}
		var n int
		var waitErr error
		err := rawPoll.Read(func(fd uintptr) bool {
			n, waitErr = unix.EpollWait(int(fd), events[:], 0)
			if waitErr == syscall.EINTR {
				return false
			}
			return n > 0 || waitErr != nil
		})
		if errors.Is(err, os.ErrDeadlineExceeded) {
			err = nil
			n = 0
		} else if err == nil {
			err = waitErr
		}

		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			s.forceClose()
			return 0, 0, fmt.Errorf("epoll_wait: %w", err)
		}

		if n == 0 || ctx.Err() != nil {
			continue
		}
		// Ordering invariant: if BPF latched a pause key and returned SK_PASS,
		// EPOLLIN fires immediately while previously redirected skbs may still
		// sit on the peer's retry queue. Disarm epoll and verify backlog == 0
		// before reading/forwarding any SK_PASS bytes in userspace.
		if s.fastSock != nil && !s.fallbackReady {
			if s.fused {
				if err := poller.disarm(); err != nil {
					s.forceClose()
					return 0, 0, err
				}
				lastGuard = time.Time{}
				continue
			}
			if reason := s.detectBPFPause(); reason != tcpOffloadPauseNone {
				if err := s.engageSessionFuse(reason, s.reportedBacklog); err != nil {
					s.forceClose()
					return 0, 0, fmt.Errorf("offload fallback transition: %w", err)
				}
				if err := poller.disarm(); err != nil {
					s.forceClose()
					return 0, 0, err
				}
				lastGuard = time.Time{}
				continue
			}
		}
		wasOpen := poller.closed == 0
		needFuseDrain := false
		for i := 0; i < n; i++ {
			index := events[i].Fd
			if poller.closed&(1<<uint(index)) != 0 {
				continue
			}
			// RDHUP can arrive with more than one buffer of queued data.
			// Keep reading until EOF, rather than retiring on the event flag.
			if events[i].Events&(unix.EPOLLIN|unix.EPOLLRDHUP|unix.EPOLLHUP|unix.EPOLLERR) == 0 {
				continue
			}
			// Strict ordering invariant: while kernel redirection is active
			// (fastSock != nil && !fallbackReady), never read payload from src
			// until offloadBacklog() == 0 proves all prior redirected skbs
			// have entered dst's TCP send queue. Any pending bytes on src must
			// have arrived via SK_PASS; engage fuse and drain first.
			if s.fastSock != nil && !s.fallbackReady {
				src := s.left
				if index == 1 {
					src = s.right
				}
				if reason := s.detectBPFPause(); reason != tcpOffloadPauseNone {
					if err := s.engageSessionFuse(reason, s.reportedBacklog); err != nil {
						s.forceClose()
						return 0, 0, fmt.Errorf("offload fallback transition: %w", err)
					}
					needFuseDrain = true
					break
				}
				pending, perr := tcpConnPendingBytes(src)
				if perr == nil && pending > 0 {
					reason := s.detectBPFPause()
					if reason == tcpOffloadPauseNone {
						reason = tcpOffloadPauseGo
					}
					if err := s.engageSessionFuse(reason, s.reportedBacklog); err != nil {
						s.forceClose()
						return 0, 0, fmt.Errorf("offload fallback transition: %w", err)
					}
					needFuseDrain = true
					break
				}
				if perr == nil && pending == 0 && events[i].Events&(unix.EPOLLRDHUP|unix.EPOLLHUP|unix.EPOLLERR) == 0 {
					if srcInfo, ierr := tcpConnInfo(src); ierr == nil && srcInfo.State == 1 {
						continue
					}
				}
			}
			closed, err := s.relayPassData(ctx, index, &lastProgress)
			if err != nil {
				s.forceClose()
				return 0, 0, fmt.Errorf("relay pass data: %w", err)
			}
			if closed {
				// EOF remains level-triggered forever. Remove only this read
				// watcher; the socket still receives writes from its peer.
				if err := poller.closeRead(index); err != nil {
					s.forceClose()
					return 0, 0, err
				}
			}
		}
		if needFuseDrain {
			if err := poller.disarm(); err != nil {
				s.forceClose()
				return 0, 0, err
			}
			lastGuard = time.Time{}
			continue
		}

		if err := s.propagateFIN(poller.closed); err != nil {
			s.forceClose()
			if errors.Is(err, net.ErrClosed) {
				return 0, 0, nil
			}
			return 0, 0, err
		}
		if s.finSent == 3 {
			return 0, 0, nil
		}
		if wasOpen && poller.closed != 0 {
			lastProgress = time.Now()
			if halfTimeout > 0 || idleTimeout > 0 {
				if rx, ok := s.rxTotalOK(); ok {
					lastRxTotal = rx
				}
			}
		}
	}
}

// relayPassData forwards SK_PASS data sitting in one relay socket's receive
// queue to the peer socket. The verdict program declines to redirect when the
// session's pause key is installed (backlog fuse) or the peer's send
// path is congested; forwarded bytes are already counted by the tcp_info
// receive baselines used for final accounting.
// The first return value reports a read EOF (peer half-close); a non-nil
// error is a read/write failure that should end the session.
func (s *tcpRelayOffloadSession) relayPassData(ctx context.Context, index int32, lastProgress *time.Time) (bool, error) {
	src, dst := s.left, s.right
	if index == 1 {
		src, dst = s.right, s.left
	}
	bufPtr := relayCopyBufferPool.Get().(*[]byte)
	buf := *bufPtr
	defer relayCopyBufferPool.Put(bufPtr)

	_ = src.SetReadDeadline(time.Now().Add(relayPassWriteTimeout))
	defer func() { _ = src.SetReadDeadline(time.Time{}) }()
	_ = dst.SetWriteDeadline(time.Now().Add(relayPassWriteTimeout))
	defer func() { _ = dst.SetWriteDeadline(time.Time{}) }()
	if ctx.Err() != nil {
		return false, nil
	}
	n, err := src.Read(buf)
	if err != nil && errors.Is(err, os.ErrDeadlineExceeded) {
		return false, nil // transiently empty; level-triggered epoll re-reports
	}
	if n > 0 {
		written, werr := dst.Write(buf[:n])
		if werr != nil {
			return false, werr
		}
		if written != n {
			return false, io.ErrShortWrite
		}
		s.fusePassBytes += uint64(n)
		*lastProgress = time.Now()
	}
	if err != nil {
		// Only EOF is an orderly read-half close. Reset/write failures must
		// terminate the session instead of retiring the wrong direction.
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func (s *tcpRelayOffloadSession) forceClose() {
	s.forceCloseOnce.Do(func() {
		l, r, aerr := s.rxDeltas()
		if aerr == nil {
			s.finalLeftRx, s.finalRightRx = l, r
		}
		s.accounted.Store(true)
	})
	_ = s.left.Close()
	_ = s.right.Close()
}

func (s *tcpRelayOffloadSession) accountedDeltas() (int64, int64, bool) {
	if !s.accounted.Load() {
		return 0, 0, false
	}
	return s.finalLeftRx, s.finalRightRx, true
}

func (s *tcpRelayOffloadSession) rxTotalOK() (uint64, bool) {
	l, err := tcpConnRxBytes(s.left)
	if err != nil {
		return 0, false
	}
	r, err := tcpConnRxBytes(s.right)
	if err != nil {
		return 0, false
	}
	return l + r, true
}

func (s *tcpRelayOffloadSession) rxDeltas() (int64, int64, error) {
	l, err := tcpConnRxBytes(s.left)
	if err != nil {
		return 0, 0, err
	}
	r, err := tcpConnRxBytes(s.right)
	if err != nil {
		return 0, 0, err
	}
	return int64(l - s.leftRxBase), int64(r - s.rightRxBase), nil
}

func tcpOffloadFlushLeftPrefix(left, right netproxy.Conn) (int, error) {
	var segs [][]byte
	if ss, ok := left.(relaySegmentSource); ok {
		segs = relayNonEmptySegments(ss.TakeRelaySegments())
	} else if ps, ok := left.(relayPrefixSource); ok {
		if p := ps.TakeRelayPrefix(); len(p) > 0 {
			segs = [][]byte{p}
		}
	}
	if len(segs) == 0 {
		return 0, nil
	}
	return relayGatherWriteTo(right, segs)
}

func tcpConnSupportsEBPFRedirect(conn *net.TCPConn) bool {
	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	remoteAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	localIP := common.ConvergeAddrPort(localAddr.AddrPort()).Addr()
	remoteIP := common.ConvergeAddrPort(remoteAddr.AddrPort()).Addr()
	return (localIP.Is4() || localIP.Is6()) && (remoteIP.Is4() || remoteIP.Is6())
}

func tcpConnTuplesKey(conn *net.TCPConn) (bpfTuplesKey, error) {
	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return bpfTuplesKey{}, fmt.Errorf("unexpected local addr type %T", conn.LocalAddr())
	}
	remoteAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return bpfTuplesKey{}, fmt.Errorf("unexpected remote addr type %T", conn.RemoteAddr())
	}
	return makeTuplesKey(
		common.ConvergeAddrPort(remoteAddr.AddrPort()),
		common.ConvergeAddrPort(localAddr.AddrPort()),
		consts.IPPROTO_TCP,
	), nil
}

// makeTuplesKey builds the fast_sock key for a socket: sip=src (remote),
// dip=dst (local), with ports in network byte order. tcp_offload_redirect
// builds the identical layout from the skb context.
func makeTuplesKey(src, dst netip.AddrPort, l4proto uint8) bpfTuplesKey {
	return bpfTuplesKey{
		Sip:     bpfIp6FromAddr(src.Addr()),
		Dip:     bpfIp6FromAddr(dst.Addr()),
		Sport:   common.Htons(src.Port()),
		Dport:   common.Htons(dst.Port()),
		L4proto: l4proto,
	}
}

func bpfIp6FromAddr(addr netip.Addr) (out struct {
	_       structs.HostLayout
	U6Addr8 [16]uint8
}) {
	out.U6Addr8 = addr.As16()
	return out
}

func tcpConnFD(conn *net.TCPConn) (int, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var fd int
	if err := rawConn.Control(func(fileDesc uintptr) {
		fd = int(fileDesc)
	}); err != nil {
		return 0, err
	}
	return fd, nil
}

const (
	tcpOffloadQueueDrainMaxIter = 16
	tcpOffloadQueueDrainMaxByte = 512 << 10
)

// Only pre-read failures allow fallback. Once data leaves the receive queue,
// a failed write must terminate the flow, even if zero bytes were accepted.
func drainOffloadDirection(src *net.TCPConn, dst io.Writer, record func(int64)) error {
	raw, err := src.SyscallConn()
	if err != nil {
		return fmt.Errorf("%w: drain fd: %v", errTCPRelayOffloadUnavailable, err)
	}
	total := 0
	for i := 0; i < tcpOffloadQueueDrainMaxIter; i++ {
		pending, err := tcpConnPendingBytes(src)
		if err != nil {
			return fmt.Errorf("%w: drain queue: %v", errTCPRelayOffloadUnavailable, err)
		}
		if pending <= 0 {
			return nil
		}
		if pending > tcpOffloadQueueDrainMaxByte-total {
			return fmt.Errorf("%w: kernel queue too large (%d pending)", errTCPRelayOffloadUnavailable, pending)
		}
		buf := make([]byte, pending)
		var n int
		var readErr error
		if err := raw.Control(func(fd uintptr) { n, readErr = unix.Read(int(fd), buf) }); err != nil {
			return fmt.Errorf("%w: drain read: %v", errTCPRelayOffloadUnavailable, err)
		}
		if readErr == unix.EAGAIN {
			continue
		}
		if readErr != nil {
			return fmt.Errorf("%w: drain read: %v", errTCPRelayOffloadUnavailable, readErr)
		}
		if n == 0 {
			return nil
		}
		written, err := dst.Write(buf[:n])
		if written > 0 {
			record(int64(written))
		}
		if err != nil {
			return fmt.Errorf("offload early data write: %w", err)
		}
		if written != n {
			return io.ErrShortWrite
		}
		total += n
	}
	return nil
}

// tcpConnPendingBytes reports the byte count in the socket's kernel receive
// queue via TIOCINQ.
func tcpConnPendingBytes(conn *net.TCPConn) (int, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		pending int
		ctrlErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		pending, ctrlErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
	}); err != nil {
		return 0, err
	}
	return pending, ctrlErr
}

// tcpInfoProbe carries one TCP_INFO read through RawConn.Control. The closure
// escapes through the interface call, so a per-call closure would heap-allocate
// the 232-byte tcp_info on every poll (the offload fuse polls it constantly);
// pooling the probe and its bound callback makes the read allocation-free.
type tcpInfoProbe struct {
	info  unix.TCPInfo
	errno syscall.Errno
	fn    func(fd uintptr)
}

var tcpInfoProbePool = sync.Pool{New: func() any {
	p := &tcpInfoProbe{}
	p.fn = p.read
	return p
}}

func (p *tcpInfoProbe) read(fd uintptr) {
	size := uint32(unsafe.Sizeof(p.info))
	_, _, p.errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_TCP, unix.TCP_INFO,
		uintptr(unsafe.Pointer(&p.info)), uintptr(unsafe.Pointer(&size)), 0)
}

func tcpConnInfo(conn *net.TCPConn) (unix.TCPInfo, error) {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return unix.TCPInfo{}, err
	}
	p := tcpInfoProbePool.Get().(*tcpInfoProbe)
	defer tcpInfoProbePool.Put(p)
	p.info, p.errno = unix.TCPInfo{}, 0
	if err := rawConn.Control(p.fn); err != nil {
		return unix.TCPInfo{}, err
	}
	if p.errno != 0 {
		return unix.TCPInfo{}, p.errno
	}
	return p.info, nil
}

func tcpConnRxBytes(conn *net.TCPConn) (uint64, error) {
	info, err := tcpConnInfo(conn)
	if err != nil {
		return 0, err
	}
	return info.Bytes_received, nil
}

func tcpRelayOffloadReason(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if errors.Is(err, errTCPRelayOffloadUnavailable) {
		prefix := errTCPRelayOffloadUnavailable.Error()
		msg = msg[len(prefix):]
		msg = strings.TrimPrefix(msg, ":")
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return "unavailable"
		}
	}
	return msg
}

// tcpOffloadBaseline snapshots consumed input and accepted output before map
// registration. If arrival/ACK races the snapshot, ordinary relay remains the
// safe fallback. No traffic is redirected yet, so we need not wait or poll.
func tcpOffloadBaseline(conn *net.TCPConn) (received, accepted uint64, err error) {
	first, err := tcpConnInfo(conn)
	if err != nil {
		return 0, 0, err
	}
	pending, err := tcpConnPendingBytes(conn)
	if err != nil {
		return 0, 0, err
	}
	out, err := tcpConnOutQueue(conn)
	if err != nil {
		return 0, 0, err
	}
	last, err := tcpConnInfo(conn)
	if err != nil {
		return 0, 0, err
	}
	if first.State != 1 || last.State != 1 || first.Bytes_received != last.Bytes_received || first.Bytes_acked != last.Bytes_acked || pending < 0 || uint64(pending) > first.Bytes_received {
		return 0, 0, fmt.Errorf("socket changed during offload baseline")
	}
	return first.Bytes_received - uint64(pending), first.Bytes_acked + uint64(out), nil
}

func tcpConnOutQueue(conn *net.TCPConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n int
	var callErr error
	if err := raw.Control(func(fd uintptr) { n, callErr = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ) }); err != nil {
		return 0, err
	}
	return n, callErr
}

// propagateFIN uses accepted TCP bytes, not the skb_send_sock entry counter:
// that counter includes failed/retried attempts and cannot prove queue drain.
// Linux SIOCOUTQ is write_seq-snd_una. Reading bytes_acked BEFORE it yields
// a lower bound on accepted bytes if an ACK races the two reads. Once all
// input has reached the destination send queue, TCP itself orders FIN after it.
func (s *tcpRelayOffloadSession) propagateFIN(readClosed uint8) error {
	conns := [2]*net.TCPConn{s.left, s.right}
	bases := [2]uint64{s.leftRxBase, s.rightRxBase}
	for index, src := range conns {
		bit := uint8(1 << index)
		if readClosed&bit == 0 || s.finSent&bit != 0 {
			continue
		}
		dst := conns[1-index]
		if s.fastSock != nil {
			srcInfo, err := tcpConnInfo(src)
			if err != nil {
				return err
			}
			info, err := tcpConnInfo(dst)
			if err != nil {
				return err
			}
			// Reset / terminal TCP sockets can retain an unaccepted tail.
			// Their counters will never converge, and EOF may already have
			// removed both readiness watchers. Do not wait forever on an
			// empty epoll instance or send FIN to a transport that is gone.
			// A CLOSED source may still have a redirected tail awaiting the
			// destination: normal bidirectional FIN can close that source
			// before the reverse payload has drained. Do not discard it.
			if info.State == 7 { // TCP_CLOSE on the destination
				tcpOffloadTerminalReaped.Add(1)
				return net.ErrClosed
			}
			received := srcInfo.Bytes_received
			queued, err := tcpConnOutQueue(dst)
			if err != nil {
				return err
			}
			// Linux bytes_received includes the orderly FIN sequence byte.
			// Baselines are taken only in ESTABLISHED, before this FIN.
			if received == 0 {
				return fmt.Errorf("missing offload EOF sequence byte")
			}
			received--
			if queued < 0 || received < bases[index] {
				return fmt.Errorf("invalid offload close counters")
			}
			accepted := info.Bytes_acked + uint64(queued)
			if accepted < s.txBase[1-index] || accepted-s.txBase[1-index] < received-bases[index] {
				terminal := readClosed == 3 && srcInfo.State == 7 &&
					s.finSent&(1<<uint(1-index)) != 0 && queued == 0 && info.Unacked == 0
				if terminal {
					pending, err := tcpConnPendingBytes(src)
					if err != nil {
						return err
					}
					terminal = pending == 0
				}
				if s.terminalDebt[index].observe(time.Now(), terminal, received, accepted) {
					tcpOffloadTerminalReaped.Add(1)
					return net.ErrClosed
				}
				continue
			}
			s.terminalDebt[index] = tcpTerminalDebtObservation{}
		}
		if err := dst.CloseWrite(); err != nil {
			return fmt.Errorf("offload FIN direction %d: %w", index, err)
		}
		s.finSent |= bit
	}
	return nil
}

// This window applies only to terminal, empty transports with an outstanding
// counter deficit. It is not a half-close timeout for live connections.
type tcpTerminalDebtObservation struct {
	since              time.Time
	received, accepted uint64
}

func (o *tcpTerminalDebtObservation) observe(now time.Time, terminal bool, received, accepted uint64) bool {
	if !terminal {
		*o = tcpTerminalDebtObservation{}
		return false
	}
	if o.since.IsZero() || o.received != received || o.accepted != accepted {
		*o = tcpTerminalDebtObservation{since: now, received: received, accepted: accepted}
		return false
	}
	return now.Sub(o.since) >= time.Second
}
