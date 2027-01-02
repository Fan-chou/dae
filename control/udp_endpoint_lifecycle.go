/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/errors"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	quic "github.com/olicesx/quic-go"
	"github.com/sirupsen/logrus"
)

// sameUdpConnStateOwner compares owner identities without panicking when an
// implementation contains a non-comparable value. Such values cannot provide
// a stable equality identity and are treated as distinct owners.
func sameUdpConnStateOwner(left, right udpConnStateOwner) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftType := reflect.TypeOf(left)
	if leftType != reflect.TypeOf(right) || !leftType.Comparable() {
		return false
	}
	return left == right
}

// FlowBinding returns the immutable route and egress selections made when the
// endpoint was created. Production code reads only Route.Mark (via
// replySoMark); the full binding is a verification surface for tests.
func (ue *UdpEndpoint) FlowBinding() UdpFlowBinding {
	if ue == nil || !ue.flowBindingSet {
		return UdpFlowBinding{}
	}
	return UdpFlowBinding{
		Route: ue.flowRouteBinding,
		Egress: UdpEgressBinding{
			Dialer:        ue.Dialer,
			Outbound:      ue.Outbound,
			Target:        ue.DialTarget,
			Network:       ue.flowNetwork,
			NetworkType:   ue.endpointNetworkType,
			SniffedDomain: ue.SniffedDomain,
			IsDialIp:      ue.flowBindingDialIP,
		},
	}
}

func (ue *UdpEndpoint) replySoMark() uint32 {
	if ue != nil && ue.flowBindingSet {
		return ue.flowRouteBinding.Mark
	}
	return soMarkFromDae.Load()
}

func (ue *UdpEndpoint) setFlowBinding(binding UdpFlowBinding) {
	if ue == nil || binding == (UdpFlowBinding{}) {
		return
	}
	ue.flowRouteBinding = binding.Route
	ue.flowNetwork = binding.Egress.Network
	ue.flowBindingDialIP = binding.Egress.IsDialIp
	ue.flowBindingSet = true
}

func (ue *UdpEndpoint) reportStickyFailure(reason string) {
	if ue == nil || !ue.stickyFailed.CompareAndSwap(false, true) {
		return
	}
	if rt := ue.sessionRuntime; rt != nil {
		selectPath := rt.binding.Egress.SelectPath
		selectPath.RecoveryFail(reason)
		if rt.binding.Egress.Outbound != nil && rt.binding.Egress.Dialer != nil {
			rt.binding.Egress.Outbound.FailSitePath(
				pinSiteSubject(rt.binding.Egress.StickySite, rt.binding.Egress.SniffedDomain),
				rt.binding.Egress.Dialer,
				selectPath,
			)
		}
		return
	}
	if ue.Outbound != nil && ue.Dialer != nil && ue.SniffedDomain != "" {
		ue.Outbound.FailSiteForNetwork(&ue.endpointNetworkType, ue.SniffedDomain, ue.Dialer)
	}
}

func (ue *UdpEndpoint) TrackUdpConnStateTuplePair(src, dst netip.AddrPort) {
	if ue == nil || !src.IsValid() || !dst.IsValid() {
		return
	}
	if ue.detachedRebuildPeer(dst) || ue.detachedRebuildPeer(src) {
		return
	}
	if ue.udpConnStateLastPair.Load().matches(src, dst) {
		return
	}

	forward := bpfTuplesKeyFromAddrPorts(src, dst, uint8(syscall.IPPROTO_UDP))
	reverse := bpfTuplesKeyFromAddrPorts(dst, src, uint8(syscall.IPPROTO_UDP))

	ue.udpConnStateMu.Lock()
	defer ue.udpConnStateMu.Unlock()

	if ue.udpConnStateClosed || ue.udpConnStateOwner == nil || ue.detachedRebuildPeer(dst) || ue.detachedRebuildPeer(src) {
		return
	}
	if ue.udpConnStateTuples == nil {
		ue.udpConnStateTuples = make(map[bpfTuplesKey]struct{}, 4)
	}
	forwardNew := false
	if _, ok := ue.udpConnStateTuples[forward]; !ok {
		ue.udpConnStateTuples[forward] = struct{}{}
		forwardNew = true
	}
	reverseNew := false
	if _, ok := ue.udpConnStateTuples[reverse]; !ok {
		ue.udpConnStateTuples[reverse] = struct{}{}
		reverseNew = true
	}
	if forwardNew || reverseNew {
		switch {
		case forwardNew && reverseNew:
			newKeys := [2]bpfTuplesKey{forward, reverse}
			ue.udpConnStateOwner.RetainUdpConnStateTuples(newKeys[:])
		case forwardNew:
			ue.udpConnStateOwner.RetainUdpConnStateTuples([]bpfTuplesKey{forward})
		default:
			ue.udpConnStateOwner.RetainUdpConnStateTuples([]bpfTuplesKey{reverse})
		}
		ue.udpConnStateLastPair.Store(&udpConnStateTuplePairSnapshot{src: src, dst: dst})
	}
}

func (ue *UdpEndpoint) releaseTrackedUdpConnState() {
	if ue == nil {
		return
	}

	ue.udpConnStateMu.Lock()
	owner := ue.udpConnStateOwner
	if ue.udpConnStateClosed {
		ue.udpConnStateMu.Unlock()
		return
	}
	ue.udpConnStateClosed = true
	ue.udpConnStateLastPair.Store(nil)
	if owner == nil || len(ue.udpConnStateTuples) == 0 {
		ue.udpConnStateMu.Unlock()
		return
	}
	keys := make([]bpfTuplesKey, 0, len(ue.udpConnStateTuples))
	for key := range ue.udpConnStateTuples {
		keys = append(keys, key)
	}
	ue.udpConnStateTuples = nil
	ue.udpConnStateMu.Unlock()

	if err := owner.ReleaseUdpConnStateTuples(keys); err != nil &&
		ue.log != nil && ue.log.IsLevelEnabled(logrus.DebugLevel) {
		ue.log.WithError(err).Debug("[UdpEndpoint] Failed to release tracked UDP conn-state tuples")
	}
}

func isProxyBackedDialer(d *dialer.Dialer) bool {
	if d == nil {
		return false
	}
	property := d.Property()
	return property != nil && property.Address != ""
}

func isStatelessProxyBackedUdpProtocol(d *dialer.Dialer) bool {
	if !isProxyBackedDialer(d) {
		return false
	}
	property := d.Property()
	if property == nil {
		return false
	}
	switch strings.ToLower(property.Protocol) {
	case "shadowsocks", "shadowsocksr", "socks4", "socks5":
		return true
	default:
		return false
	}
}

func proxyBackedUdpNatTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return requested
	}
	// Proxy-backed UDP sessions are multiplexed over a longer-lived transport.
	// Recreating them too aggressively causes avoidable session churn and log
	// spam for interactive traffic such as games.
	if requested < QuicNatTimeout {
		return QuicNatTimeout
	}
	return requested
}

func effectiveUdpEndpointNatTimeout(d *dialer.Dialer, requested time.Duration) time.Duration {
	if !isProxyBackedDialer(d) || isStatelessProxyBackedUdpProtocol(d) {
		return requested
	}
	return proxyBackedUdpNatTimeout(requested)
}

func isTransientLocalUdpDialCreateError(err error) bool {
	if err == nil {
		return false
	}
	if stderrors.Is(err, syscall.EADDRINUSE) ||
		stderrors.Is(err, syscall.EADDRNOTAVAIL) ||
		stderrors.Is(err, syscall.EAGAIN) ||
		stderrors.Is(err, syscall.ENOBUFS) ||
		stderrors.Is(err, syscall.EMFILE) ||
		stderrors.Is(err, syscall.ENFILE) {
		return true
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "bind: address already in use") ||
		strings.Contains(errStr, "cannot assign requested address")
}

func udpEndpointIgnoresDialerHealth(ue *UdpEndpoint) bool {
	return ue != nil &&
		ue.Outbound != nil &&
		ue.Outbound.GetSelectionPolicy() == consts.DialerSelectionPolicy_Fixed
}

func (ue *UdpEndpoint) logEndpointExit(err error, msg string) {
	if ue.log == nil {
		return
	}
	natTimeout := ue.natTimeout()
	fields := logrus.Fields{
		"lAddr":       ue.lAddr.String(),
		"dialer":      ue.dialerName(),
		"proxy_addr":  ue.DialTarget,
		"sniffed":     ue.SniffedDomain,
		"nat_timeout": natTimeout.String(),
	}
	entry := ue.log.WithFields(fields).WithError(err)
	if err == nil || errors.IsUDPEndpointNormalClose(err) {
		entry.Debugln("UdpEndpoint " + msg + " closed normally")
	} else {
		if opErr, ok := err.(*net.OpError); ok {
			fields["op"] = opErr.Op
			fields["err_type"] = fmt.Sprintf("%T", err)
		}
		entry.WithFields(fields).Warnln("UdpEndpoint " + msg + " exited with error")
	}
}

func (ue *UdpEndpoint) shouldRetireOnReadError(err error) bool {
	if err == nil {
		return false
	}
	// Connection-refused class errors must still retire the endpoint so proxy IP
	// failure handling can evict the bad upstream target immediately.
	if ue.isConnectionRefused(err) {
		return true
	}
	if !errors.IsUDPEndpointNormalClose(err) {
		return true
	}
	// Delegate the "normal close" policy to the lifecycle model so all UDP
	// session managers use the same rule.
	if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
		return lifecycle.shouldRetireOnNormalClose(err)
	}
	return false
}

// isConnectionRefused checks if the error indicates connection was refused.
// Uses typed syscall matching first (handles kernel ICMP errors), then falls
// back to string matching for wrapped errors from SOCKS5 and other proxy protocols.
func (ue *UdpEndpoint) isConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	// Fast path: typed syscall errors from kernel ICMP responses.
	if stderrors.Is(err, syscall.ECONNREFUSED) || stderrors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var sysErr *os.SyscallError
	if stderrors.As(err, &sysErr) {
		if stderrors.Is(sysErr.Err, syscall.ECONNREFUSED) || stderrors.Is(sysErr.Err, syscall.EHOSTUNREACH) {
			return true
		}
	}
	// Slow path: string matching for proxy-protocol wrapped errors (e.g. SOCKS5 replies).
	// containsFoldASCII is allocation-free and equivalent to ToLower+Contains.
	errStr := err.Error()
	return containsFoldASCII(errStr, "connection refused") ||
		containsFoldASCII(errStr, "port unreachable") ||
		containsFoldASCII(errStr, "host unreachable")
}

// handleProxyServerFailure is called when the proxy server refuses the connection.
// It invalidates the cached proxy IP so that subsequent connections can try a different IP.
func (ue *UdpEndpoint) handleProxyServerFailure() {
	if ue.Dialer == nil {
		return
	}

	property := ue.Dialer.Property()
	if property == nil || property.Address == "" {
		return
	}

	// Notify the dialer about the proxy server failure.
	// This invalidates the failed UDP family cache so retries can pivot immediately.
	networkType := udpEndpointNetworkType(ue)
	ue.Dialer.NotifyProxyFailure(property.Address, &networkType)

	if ue.log != nil && ue.log.IsLevelEnabled(logrus.DebugLevel) {
		ue.log.WithFields(logrus.Fields{
			"proxy_addr": property.Address,
			"dialer":     property.Name,
		}).Debug("[UdpEndpoint] Proxy server UDP connection refused - invalidated cached IP")
	}
}

// containsFoldASCII reports whether s contains substr under ASCII
// case-insensitive comparison. It is allocation-free on the ASCII path and is
// byte-for-byte equivalent to strings.Contains(strings.ToLower(s), substr):
//   - Pure-ASCII s: inline 'A'-'Z' folding matches strings.ToLower exactly.
//   - Any non-ASCII byte in s: falls back to strings.ToLower+Contains to
//     preserve full Unicode correctness (avoids divergence on chars like
//     U+212A KELVIN SIGN whose Unicode lowercase is ASCII 'k'). Proxy and
//     syscall error messages are ASCII in practice, so the fallback branch is
//     effectively never hit in production but guarantees identical behavior.
//
// substr MUST be ASCII lowercase (true for all current call sites).
func containsFoldASCII(s, substr string) bool {
	if len(substr) == 0 {
		return true
	}
	if len(substr) > len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return strings.Contains(strings.ToLower(s), substr)
		}
	}
	n := len(s) - len(substr)
	for i := 0; i <= n; i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != substr[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// selfRemoveFromPool performs a best-effort CAS delete of this endpoint from
// its owning pool. It is called by the read loop on exit so that the dead entry
// is evicted immediately — before any writer goroutine has a chance to observe
// it and be forced through the slower dead-check recovery path.
func (ue *UdpEndpoint) selfRemoveFromPool() {
	if ue.poolRef == nil {
		return
	}
	shard := ue.poolRef.shardFor(ue.poolKey)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if v, ok := shard.pool[ue.poolKey]; ok && v == ue {
		ue.poolRef.deleteShardEntryLocked(shard, ue.poolKey)
	}
}

func (ue *UdpEndpoint) markDeadIfOwnedBy(owner udpConnStateOwner) bool {
	if ue == nil || owner == nil {
		return false
	}

	ue.udpConnStateMu.Lock()
	defer ue.udpConnStateMu.Unlock()
	if ue.udpConnStateClosed || !sameUdpConnStateOwner(ue.udpConnStateOwner, owner) {
		return false
	}
	ue.markDead()
	ue.expiresAtNano.Store(1)
	return true
}

func (ue *UdpEndpoint) rememberFlowIdentityOnRetire() {
	if ue == nil {
		return
	}
	if ue.prepared.Load() {
		return
	}
	if p := ue.pinnedTarget; p != nil {
		p.flow.mu.Lock()
		defer p.flow.mu.Unlock()
	}
	ue.rememberFlowIdentityOnRetireLocked()
}

// The scoped DNS owner holds flow.mu. Administrative close writes its final
// memory and closes the pin under that same lock, so delayed retirement cannot
// overwrite a new flow's memory or extend an idle-expired identity.
func (ue *UdpEndpoint) rememberFlowIdentityOnRetireLocked() {
	if p := ue.pinnedTarget; p != nil {
		if p.flow.owner != ue || p.flow.revoked.Load() || ue.dead.Load() || ue.resolveDNSState.phase.Load() != udpDNSPinCurrent {
			return
		}
		if ue.poolRef != nil {
			// Reset/expiry can remove a live endpoint before Close runs. Never
			// write for that removed owner or race publication on this key.
			// TryRLock avoids inverting publication's pool -> identity order.
			shard := ue.poolRef.shardFor(ue.poolKey)
			if !shard.mu.TryRLock() {
				return
			}
			defer shard.mu.RUnlock()
			if shard.pool[ue.poolKey] != ue {
				return
			}
		}
	}
	now := time.Now().UnixNano()
	identified := ue.identifiedQuic()
	domain := strings.TrimSuffix(ue.SniffedDomain, ".")
	if domain != "" && isIPLikeDomain(domain) {
		domain = ""
	}
	if !identified && domain == "" {
		return
	}
	remember := func(src, dst netip.AddrPort) {
		if !src.IsValid() || !dst.IsValid() || dst.Port() == 0 {
			return
		}
		key := NewUdpFlowKey(src, dst)
		if identified {
			defaultQuicRejectMemory.rememberIdentified(key, now)
		}
		if domain != "" {
			defaultQuicRejectMemory.rememberDomain(key, now, domain)
		}
	}
	src := ue.lAddr
	if src.IsValid() && ue.poolKey.Dst.IsValid() {
		remember(src, ue.poolKey.Dst)
	}
	if pair := ue.udpConnStateLastPair.Load(); pair != nil {
		remember(pair.src, pair.dst)
	}
}

func (ue *UdpEndpoint) retire() {
	if ue.resolveDNSState != nil {
		ue.resolveDNSState.store.save(ue)
	}
	ue.rememberFlowIdentityOnRetire()
	ue.markDead()
	ue.expiresAtNano.Store(1)
	ue.selfRemoveFromPool()
	_ = ue.closePreservingFlowIdentity(true)
}

// markRetiredFromReceiver is the push-mode equivalent of retire() for a
// goroutine that already owns the reply-sender lifecycle. Close() waits for
// replyQueueDone, which only the sender itself closes, so calling retire()
// from handleReceivedPacket or replySender would deadlock on <-done.
func (ue *UdpEndpoint) markRetiredFromReceiver() {
	if ue.resolveDNSState != nil {
		ue.resolveDNSState.store.save(ue)
	}
	ue.rememberFlowIdentityOnRetire()
	ue.markDead()
	ue.expiresAtNano.Store(1)
	ue.selfRemoveFromPool()
	// The conn still has to be released, and after selfRemoveFromPool nobody
	// else references the endpoint: pool scans and Remove(key, ...) can no
	// longer find it. Run Close() on a fresh goroutine — never on the sender
	// or transport-callback stack — so it may wait for this sender to drain
	// and exit before closing the conn.
	go func() { _ = ue.closePreservingFlowIdentity(true) }()
}

// udpEndpointWriteTimeout bounds one write's wait. Reliable ordered carriers
// retire on write timeout; independently cancellable datagram carriers drop
// only that datagram. This is a stall bound, not a game packet-age policy.
const udpEndpointWriteTimeout = 10 * time.Second

// writeSoftErrorThreshold bounds consecutive tolerated transport write errors
// before the endpoint retires. A genuinely dead transport is still surfaced by
// the read loop (EOF/error), so the threshold only guards a write-only flow
// against lingering on a transport that accepts no writes.
const writeSoftErrorThreshold = 3

// udpEndpointWriteToleratedError wraps a transient transport write error that
// the endpoint absorbed without retiring. Callers must drop the datagram and
// keep the session alive instead of removing/redialing it.
type udpEndpointWriteToleratedError struct{ err error }

func (e *udpEndpointWriteToleratedError) Error() string { return e.err.Error() }
func (e *udpEndpointWriteToleratedError) Unwrap() error { return e.err }

func isUdpEndpointWriteTolerated(err error) bool {
	var tolerated *udpEndpointWriteToleratedError
	return stderrors.As(err, &tolerated)
}

// activeDialTarget returns the passively pinned remote IP:port if observed,
// otherwise the endpoint's initial DialTarget.
func (ue *UdpEndpoint) activeDialTarget() string {
	if ue == nil {
		return ""
	}
	if ps := ue.passivePin; ps != nil {
		if p := ps.pinned.Load(); p != nil {
			return p.target
		}
	}
	return ue.DialTarget
}

// dialTargetForWrite returns the string form of the datagram's upstream
// destination for WriteTo. Symmetric endpoints (non-zero Dst in the pool
// key) have a fixed dial target stored once at creation, so the per-packet
// netip.AddrPort.String() allocation is skipped; FullCone endpoints
// (zero Dst) serve multiple destinations and must format per call.
func (ue *UdpEndpoint) dialTargetForWrite(realDst netip.AddrPort) string {
	if ue != nil && ue.poolKey.Dst.IsValid() {
		return ue.activeDialTarget()
	}
	if ue != nil && ue.crossFamily != nil {
		if real, alias, err := ue.crossFamily.decode(realDst); alias && err == nil {
			return real.String()
		}
	}
	return realDst.String()
}

func (ue *UdpEndpoint) supportsIndependentWriteDeadline() bool {
	c, ok := ue.conn.(interface{ SupportsIndependentPacketWriteDeadline() bool })
	return ok && c.SupportsIndependentPacketWriteDeadline()
}

func (ue *UdpEndpoint) armWriteDeadline(now time.Time) {
	// Legacy QUIC wrappers close the session on deadline. Arm only wrappers
	// that explicitly support independent write cancellation.
	if endpointTransportDoneChannel(ue) != nil && !ue.supportsIndependentWriteDeadline() {
		return
	}
	last := ue.writeDeadlineArmedAtNano.Load()
	if now.UnixNano()-last < int64(udpEndpointWriteTimeout/2) {
		return
	}
	if !ue.writeDeadlineArmedAtNano.CompareAndSwap(last, now.UnixNano()) {
		// Another writer is re-arming this window.
		return
	}
	_ = ue.conn.SetWriteDeadline(now.Add(udpEndpointWriteTimeout))
}

func (ue *UdpEndpoint) WriteTo(b []byte, addr string) (int, error) {
	return ue.writeTo(b, addr, false, netip.AddrPort{})
}

func (ue *UdpEndpoint) writeObserved(b []byte, addr string, visible netip.AddrPort) (int, error) {
	return ue.writeTo(b, addr, false, visible)
}

func (ue *UdpEndpoint) writeToRebuildPeer(b []byte, addr string, peers udpRebuildPeerMap, visible netip.AddrPort) (int, error, bool) {
	peer, err := netip.ParseAddrPort(addr)
	if err != nil {
		return 0, nil, false
	}
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	s := peers[peer]
	if s == nil {
		if f := ue.replyDrought; f != nil && f.observer.policy.Enforce && !f.observer.closed.Load() {
			ue.prepareDroughtWriteVisible(addr, visible)
			s = ue.rebuildPeer(peer)
		}
		if s == nil {
			return 0, nil, false
		}
	}
	ctx := context.Background()
	if ue.sessionRuntime != nil {
		ctx = ue.sessionRuntime.ctx
	}
	owner, err := s.claim(ctx, len(b) > 0)
	if err != nil {
		return 0, err, true
	}
	defer s.release()
	target := addr
	if owner != ue {
		if l := s.manager.udpRebuild.Load(); l != nil {
			l.count("claim_retry")
		}
		owner.TrackUdpConnStateTuplePair(owner.poolKey.Src, s.original)
		target = owner.dialTargetForWrite(peer)
	}
	n, err := owner.writeTo(b, target, true, netip.AddrPort{})
	if owner != ue && err != nil && !isUdpEndpointWriteTolerated(err) {
		// Actual I/O and retirement belong to the successor. The ingress caller
		// still holds the shared ancestor pointer and must only drop this packet.
		owner.reportLocalWriteFailure(err)
		return n, &udpEndpointWriteToleratedError{err: err}, true
	}
	return n, err, true
}

func (ue *UdpEndpoint) writeTo(b []byte, addr string, claimed bool, visible netip.AddrPort) (int, error) {
	if !claimed {
		peers := ue.rebuildPeers.Load()
		if peers == nil {
			if f := ue.replyDrought; f != nil && f.observer.policy.Enforce && !f.observer.closed.Load() {
				ue.prepareDroughtWriteVisible(addr, visible)
				peers = ue.rebuildPeers.Load()
			}
		}
		if peers != nil {
			if n, err, ok := ue.writeToRebuildPeer(b, addr, peers.byPeer, visible); ok {
				return n, err
			}
		}
	}
	if ue.prepared.Load() {
		return 0, &udpEndpointWriteToleratedError{err: net.ErrClosed}
	}
	// Fast dead check: avoid work on an already-dead endpoint.
	if ue.dead.Load() {
		return 0, net.ErrClosed
	}
	if !ue.hasSent.Load() && !ue.hasReply.Load() {
		// Publish pending intent before taking the mutex. Pool lookups use this
		// atomic state while holding shard locks, so they can preserve a first
		// write without waiting for it to complete.
		ue.initialWritesPending.Add(1)
		defer ue.initialWritesPending.Add(-1)
		ue.initialWriteMu.Lock()
		defer ue.initialWriteMu.Unlock()
		if ue.dead.Load() {
			return 0, net.ErrClosed
		}
	}

	if !ue.hasReply.Load() {
		ue.rememberPendingReplyPeer(addr)
	}

	// Refresh TTL on write to keep endpoint alive for active connections
	ue.RefreshTtl()

	// Silence alone does not prove a remote UDP session has expired. Keep its
	// identity across pauses until the NAT lease expires or real I/O fails.
	ue.armWriteDeadline(time.Now())

	if ue.writeBatch != nil {
		// Aggregated path: copy into the batch buffer and return immediately;
		// the flush (batched syscall) happens when the batch fills or after
		// udpWriteBatchWindow. Write errors are classified asynchronously by
		// handleWriteError with the same retirement policy as below, so the
		// caller still sees a successful submission for accepted datagrams.
		if err := ue.writeBatch.Append(b, addr); err != nil {
			if !stderrors.Is(err, errUDPWriteBatchOversized) {
				// Aggregator closed: propagate like a closed conn.
				return 0, err
			}
			// Oversized datagram: fall through to the direct path.
		} else {
			// Do not refresh hasSent/lastSendNano here. Append only
			// queues the datagram; flush() is the sole writer of
			// those fields after WriteBatch actually succeeds. A
			// premature stamp would misreport a later failed flush as activity.
			addUDPFlowUpload(ue, len(b))
			return len(b), nil
		}
	}

	// Check again - endpoint may have died.
	// The underlying conn.WriteTo is thread-safe; we accept a small race window
	// for performance. Write errors will mark the endpoint dead for cleanup.
	writeStarted := udpWriteWait.start()
	carrier := &udpWriteByCarrier[udpCarrierIndex(ue)]
	carrierStarted := carrier.start()
	ue.prepareDroughtWriteVisible(addr, visible)
	n, err := ue.conn.WriteTo(b, addr)
	udpWriteWait.finish(writeStarted)
	recordUDPSlowWrite(ue, addr, carrier.finish(carrierStarted), err)
	if err != nil {
		if ue.replyDrought != nil {
			ue.replyDrought.invalidate(time.Now())
		}
		return n, ue.handleWriteError(err)
	}
	ue.writeSoftErrorCount.Store(0)
	// UDP datagrams are atomic: a successful WriteTo either wrote the whole
	// encapsulated datagram or returned an error. Some protocol dialers
	// (e.g. shadowsocks AEAD, vmess) legitimately return the encapsulated
	// packet size (len(b) + overhead) rather than the payload length, so only
	// a short write (n < len(b)) is a real failure. Treating n > len(b) as a
	// short write would retire healthy endpoints and drop packets.
	if n < len(b) {
		if ue.replyDrought != nil {
			ue.replyDrought.invalidate(time.Now())
		}
		ue.retire()
		return n, fmt.Errorf("%w: udp endpoint wrote %d/%d bytes to %s", io.ErrShortWrite, n, len(b), addr)
	}
	ue.hasSent.Store(true)
	now := time.Now()
	ue.lastSendNano.Store(now.UnixNano())
	ue.observeDroughtWrite(addr, len(b), now)
	// Local send completed. This is not peer reachability: only break the
	// consecutive write-fail streak, never recover Degraded.
	ue.reportLocalWriteSuccess()
	addUDPFlowUpload(ue, len(b))
	return n, nil
}

// handleWriteError distinguishes a dropped datagram from a failed session.
func (ue *UdpEndpoint) handleWriteError(err error) error {
	// Connection-refused is a hard failure: evict the bad upstream now.
	if ue.isConnectionRefused(err) {
		ue.retire()
		ue.handleProxyServerFailure()
		return err
	}
	// A full shared queue does not prove that this session or transport died.
	// Independent datagram deadlines likewise abandon only the current packet.
	datagramDeadline := stderrors.Is(err, os.ErrDeadlineExceeded) &&
		ue.supportsIndependentWriteDeadline() && ue.Dialer != nil &&
		ue.Dialer.UdpForwardMode().AllowsUnreliableDatagram()
	if stderrors.Is(err, quic.ErrDatagramQueueFullTimeout) || datagramDeadline {
		if done := endpointTransportDoneChannel(ue); done != nil {
			select {
			case <-done:
				ue.retire()
				return err
			default:
			}
		}
		return &udpEndpointWriteToleratedError{err: err}
	}
	if stderrors.Is(err, os.ErrDeadlineExceeded) {
		ue.retire()
		return err
	}
	// Tolerate transient write errors up to a threshold so brief transport
	// backpressure does not retire a healthy long-lived session. A closed
	// conn and a genuinely dead transport are still retired promptly: the
	// former by this threshold, the latter by the read loop (EOF/error).
	if ue.writeSoftErrorCount.Add(1) <= writeSoftErrorThreshold &&
		!stderrors.Is(err, net.ErrClosed) {
		return &udpEndpointWriteToleratedError{err: err}
	}
	ue.retire()
	return err
}

func (ue *UdpEndpoint) reportLocalWriteSuccess() {
	if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
		lifecycle.reportWriteSuccess()
	}
}

func (ue *UdpEndpoint) reportLocalWriteFailure(err error) {
	if err == nil || isUdpEndpointWriteTolerated(err) {
		return
	}
	if errors.IsUDPEndpointNormalClose(err) {
		return
	}
	if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
		lifecycle.reportUnavailable(fmt.Errorf("udp endpoint write failed: %w", err))
	}
}

func (ue *UdpEndpoint) Close() error {
	// Administrative close ends a DNS pin even if a concurrent retire already
	// saved it or won closeOnce. A prepared candidate cannot discard a live pin.
	ue.closeDNSPin(true)
	return ue.closePreservingFlowIdentity(true)
}

// closeIdleExpired tears down a NAT-timeout endpoint without refreshing
// QUIC/domain memory. The 4-tuple is then free for reuse; extending identity
// another quicRejectRememberTTL would mis-apply block_quic and resolve_dns.
func (ue *UdpEndpoint) closeIdleExpired() error {
	ue.closeDNSPin(false)
	return ue.closePreservingFlowIdentity(false)
}

func (ue *UdpEndpoint) closeDNSPin(keepIdentity bool) {
	if ue.resolveDNSState == nil {
		return
	}
	if p := ue.pinnedTarget; p != nil {
		// Complete final memory and revoke cache authority before dead allows
		// the next ingress packet to create a replacement on the same key.
		ue.rebuildLifecycleMu.Lock()
		defer ue.rebuildLifecycleMu.Unlock()
		p.flow.mu.Lock()
		defer p.flow.mu.Unlock()
		if keepIdentity && !ue.prepared.Load() {
			ue.rememberFlowIdentityOnRetireLocked()
		}
		ue.resolveDNSState.store.discard(ue)
		ue.dead.Store(true)
		return
	}
	ue.markDead()
	ue.resolveDNSState.store.discard(ue)
}

func (ue *UdpEndpoint) closePreservingFlowIdentity(keepIdentity bool) error {
	ue.closeOnce.Do(func() {
		ue.markDead()
		ue.replyDrought.Close()
		// Reset/Abort/Remove/write-failure call Close() without retire().
		// Save QUIC identity and sniffed domain before lastPair is cleared.
		// Natural NAT expiry uses closeIdleExpired() so a dead flow is not
		// renewed for another 5 minutes.
		if keepIdentity {
			ue.rememberFlowIdentityOnRetire()
		}
		ue.endRebuildOwnership()
		// Released only when this endpoint's I/O ends, including a cancelled
		// prepared successor and a superseded ancestor.
		ue.releaseFakeIPLease()
		ue.expiresAtNano.Store(0)
		ue.stopTransportReceiver()
		ue.releaseCachedResponseConns()
		if ue.poolRef != nil {
			ue.poolRef.unregisterEndpoint(ue)
		}

		ue.routingMu.Lock()
		ue.hasRoutingCache = false
		ue.routingMu.Unlock()
		ue.releaseTrackedUdpConnState()

		// conn is nil for negatively-cached failure entries; guard against panic.
		if ue.writeBatch != nil {
			// A direct batch can be blocked inside lazy DNS resolution. Cancel
			// writes before waiting for the batch; closing the socket afterwards
			// is too late to unblock that wait. Other transports retain their
			// existing drain behavior.
			if canceler, ok := ue.conn.(interface{ CancelPendingPacketWrites() }); ok {
				canceler.CancelPendingPacketWrites()
			}
			ue.writeBatch.Close()
		}
		if ue.conn != nil {
			ue.closeErr = ue.conn.Close()
		}

		ue.udpConnStateMu.Lock()
		drainRelease := ue.drainRelease
		ue.drainRelease = nil
		ue.drainTracker = nil
		ue.udpConnStateMu.Unlock()
		if drainRelease != nil {
			drainRelease()
		}
		if ue.sessionRuntime != nil {
			ue.sessionRuntime.finish()
		}
	})
	return ue.closeErr
}

// RefreshTtl updates the expiration time. Uses throttling to reduce atomic
// store overhead.
func (ue *UdpEndpoint) RefreshTtl() {
	ue.RefreshTtlWithTime(0)
}

func (ue *UdpEndpoint) natTimeout() time.Duration {
	ue.natTimeoutMu.Lock()
	defer ue.natTimeoutMu.Unlock()
	return ue.NatTimeout
}

// requiresInitialReplyGuard reports whether dae needs to verify the first
// upstream reply itself before promoting the endpoint to established state.
// Proxy-backed PacketConn implementations already demultiplex packets by
// protocol session, so an extra address-based guard here is redundant and can
// incorrectly strand valid flows whose first reply address is rewritten by the
// proxy layer.
func (ue *UdpEndpoint) requiresInitialReplyGuard() bool {
	if ue != nil && ue.crossFamily != nil && !ue.poolKey.Dst.IsValid() {
		return false
	}
	return ue == nil || !isProxyBackedDialer(ue.Dialer)
}

// markReplied promotes the endpoint from probing to established state.
// Once a reply has been observed, the normal sliding NAT timeout applies.
func (ue *UdpEndpoint) markReplied(nowNano int64) {
	if nowNano == 0 {
		nowNano = time.Now().UnixNano()
	}
	ue.lastReplyNano.Store(nowNano)
	if !ue.hasReply.Swap(true) {
		ue.clearPendingReplyPeers()
		ue.lastRefreshNano.Store(nowNano)
		ue.expiresAtNano.Store(nowNano + int64(ue.natTimeout()))
		return
	}
	ue.RefreshTtlWithTime(nowNano)
}

// observePassiveReplyPeer locks an eligible stateless UDP endpoint (such as
// Shadowsocks/SOCKS5 on an optimistic cold miss) onto the first valid remote
// peer IP observed in a reply, and seeds the pin cache when not yet populated.
func (ue *UdpEndpoint) observePassiveReplyPeer(peer netip.AddrPort) {
	if ue == nil {
		return
	}
	ps := ue.passivePin
	if ps == nil || ps.pinned.Load() != nil {
		return
	}
	if !peer.IsValid() || peer.Port() == 0 {
		return
	}
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	addr := peer.Addr()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return
	}
	if expectedPort := ue.poolKey.Dst.Port(); expectedPort != 0 && peer.Port() != expectedPort {
		return
	}
	if ps.fakeStore != nil && ps.fakeStore.Contains(addr) {
		return
	}
	if ue.crossFamily != nil && ue.crossFamily.store != nil && ue.crossFamily.store.Contains(addr) {
		return
	}
	if !ps.pinned.CompareAndSwap(nil, &udpPassivePin{addr: peer, target: peer.String()}) {
		return
	}
	if ps.cache != nil {
		ps.cache.metrics.passivePins.Add(1)
		if ps.key != "" {
			ps.cache.storeIfUnset(ps.key, addr, time.Now(), consts.ResolveDNSCacheTTLMin)
		}
	}
}

func (ue *UdpEndpoint) rememberPendingReplyPeer(addr string) {
	addrPort, err := netip.ParseAddrPort(addr)
	if err != nil || !addrPort.IsValid() {
		return
	}

	ue.pendingReplyMu.Lock()
	defer ue.pendingReplyMu.Unlock()

	for i := 0; i < ue.pendingReplyPeerCount; i++ {
		if ue.pendingReplyPeers[i] == addrPort {
			return
		}
	}

	if ue.pendingReplyPeerCount < len(ue.pendingReplyPeers) {
		ue.pendingReplyPeers[ue.pendingReplyPeerCount] = addrPort
		ue.pendingReplyPeerCount++
		return
	}

	ue.pendingReplyPeers[ue.pendingReplyPeerNext] = addrPort
	ue.pendingReplyPeerNext = (ue.pendingReplyPeerNext + 1) % len(ue.pendingReplyPeers)
}

func (ue *UdpEndpoint) clearPendingReplyPeers() {
	ue.pendingReplyMu.Lock()
	defer ue.pendingReplyMu.Unlock()

	ue.pendingReplyPeerCount = 0
	ue.pendingReplyPeerNext = 0
	for i := range ue.pendingReplyPeers {
		ue.pendingReplyPeers[i] = netip.AddrPort{}
	}
}

func (ue *UdpEndpoint) canonicalReplyFrom(from netip.AddrPort) netip.AddrPort {
	if ue == nil {
		return from
	}
	dst := ue.poolKey.Dst
	if dst.IsValid() && dst.Port() != 0 {
		return dst
	}
	return from
}

func (ue *UdpEndpoint) acceptsInitialReplyFrom(from netip.AddrPort) bool {
	if !from.IsValid() {
		return false
	}
	if !ue.requiresInitialReplyGuard() {
		return true
	}

	ue.pendingReplyMu.Lock()
	defer ue.pendingReplyMu.Unlock()

	if ue.pendingReplyPeerCount == 0 {
		return ue.poolKey.Dst.IsValid() && from == ue.poolKey.Dst
	}

	allowSameIPFallback := ue.poolKey.Dst.Port() == 0
	for i := 0; i < ue.pendingReplyPeerCount; i++ {
		expected := ue.pendingReplyPeers[i]
		if from == expected {
			return true
		}
		if allowSameIPFallback && from.Addr() == expected.Addr() {
			return true
		}
	}

	if ue.poolKey.Dst.IsValid() && from == ue.poolKey.Dst {
		return true
	}
	return false
}

func (ue *UdpEndpoint) setExpiry(deadlineNano int64, refreshCachedResponseConns bool) {
	ue.expiresAtNano.Store(deadlineNano)
	if refreshCachedResponseConns {
		ue.refreshCachedResponseConnsWithTime(deadlineNano)
	}
}

// RefreshTtlWithTime updates the expiration time using a pre-calculated
// timestamp (Unix nanoseconds). If nowNano is 0, time.Now() is used.
func (ue *UdpEndpoint) RefreshTtlWithTime(nowNano int64) {
	ue.refreshTtl(ue.natTimeout(), nowNano)
}

func (ue *UdpEndpoint) refreshTtl(timeout time.Duration, nowNano int64) {
	if timeout <= 0 {
		return
	}
	if nowNano == 0 {
		nowNano = time.Now().UnixNano()
	}
	last := ue.lastRefreshNano.Load()
	// Throttle: skip if refreshed recently.
	// For long TTLs, use TTL/50 as interval; for short TTLs, use minimum.
	minInterval := ttlRefreshMinInterval
	if ttlNano := int64(timeout); ttlNano > 10*ttlRefreshMinInterval {
		minInterval = ttlNano / 50
	}
	if nowNano-last < minInterval {
		return
	}
	// CAS to avoid thundering herd on the same connection.
	if ue.lastRefreshNano.CompareAndSwap(last, nowNano) {
		deadlineNano := nowNano + int64(timeout)
		ue.setExpiry(deadlineNano, true)
		// Keep cached reply sockets alive as long as the endpoint is alive.
		// Without this, Anyfrom entries can expire before the owning UDP
		// endpoint does, forcing a bind syscall on a later reply and causing
		// a latency spike for active proxy-backed sessions whose
		// server->client traffic is sparse on a given source address.
	}
}

// UpdateNatTimeout updates the NAT timeout and refreshes TTL with the new timeout.
// This allows the timeout to adapt to changing forwarding state (e.g., QUIC upgrade, fixed policy).
func (ue *UdpEndpoint) UpdateNatTimeout(timeout time.Duration) {
	ue.updateNatTimeoutAt(timeout, 0)
}

func (ue *UdpEndpoint) updateNatTimeoutAt(timeout time.Duration, now int64) {
	if timeout <= 0 {
		return
	}
	ue.natTimeoutMu.Lock()
	changed := ue.NatTimeout != timeout
	if changed {
		ue.NatTimeout = timeout
	}
	ue.natTimeoutMu.Unlock()
	if !changed {
		ue.refreshTtl(timeout, now)
		return
	}
	now = time.Now().UnixNano()
	// Force immediate refresh on timeout change (bypass throttling).
	ue.lastRefreshNano.Store(now)
	ue.setExpiry(now+int64(timeout), true)
}

func (ue *UdpEndpoint) IsExpired(nowNano int64) bool {
	expiresAt := ue.expiresAtNano.Load()
	return expiresAt > 0 && nowNano >= expiresAt
}

// IsDead returns true if the endpoint's read loop has exited and should not be reused.
func (ue *UdpEndpoint) IsDead() bool {
	return ue.dead.Load()
}

// GetBoundRoutingResult returns the route handoff bound to this endpoint for
// one original destination. Unlike the short-lived cache accessor, a bound
// result remains valid for the endpoint lifetime so ordinary flow packets do
// not re-read the BPF handoff map after their initial policy evaluation.
func (ue *UdpEndpoint) GetBoundRoutingResult(dst netip.AddrPort, l4proto uint8) (*bpfRoutingResult, bool) {
	if ue.prepared.Load() || ue.detachedRebuildPeer(dst) {
		return nil, false
	}
	ue.routingMu.RLock()
	defer ue.routingMu.RUnlock()
	if !ue.hasRoutingCache || ue.routingCacheProto != l4proto || ue.routingCacheDst != dst {
		return nil, false
	}
	result := ue.routingCache
	return &result, true
}

func (ue *UdpEndpoint) UpdateCachedRoutingResult(dst netip.AddrPort, l4proto uint8, result *bpfRoutingResult) {
	if result == nil {
		return
	}

	ue.routingMu.Lock()
	if ue.detachedRebuildPeer(dst) {
		ue.routingMu.Unlock()
		return
	}
	ue.routingCacheDst = dst
	ue.routingCacheProto = l4proto
	ue.routingCache = *result
	ue.hasRoutingCache = true
	ue.routingMu.Unlock()
}

// endpointSurvivesDialerInvalidation reports whether an endpoint should remain
// reusable after its dialer transitions to not alive.
//
// Control-plane health is an admission signal for new selections, not a hard
// kill switch for live sessions. Once an endpoint has successfully forwarded at
// least one packet, proactively retiring it based only on health probes causes
// avoidable redials and session churn. Real failures are still surfaced by
// WriteTo/ReadFrom errors, transport lifecycle end, or NAT timeout expiry.
func (p *UdpEndpointPool) endpointSurvivesDialerInvalidation(ue *UdpEndpoint) bool {
	return ue != nil && ue.survivesDialerHealthInvalidation()
}

func (ue *UdpEndpoint) survivesDialerHealthInvalidation() bool {
	if ue.hasSent.Load() || ue.hasReply.Load() || ue.initialWritesPending.Load() != 0 {
		return true
	}
	return ue.writeBatch != nil && ue.writeBatch.hasUnflushedFirst()
}

// retireIfUnforwardedForDialerHealth retires only an endpoint that is still
// probing. The initial-write handshake makes a health transition race-safe:
// an in-flight first write either establishes the endpoint or fails and
// retires it itself.
func (ue *UdpEndpoint) retireIfUnforwardedForDialerHealth() bool {
	if ue == nil || ue.dead.Load() || ue.survivesDialerHealthInvalidation() {
		return false
	}

	ue.initialWriteMu.Lock()
	defer ue.initialWriteMu.Unlock()
	if ue.dead.Load() || ue.survivesDialerHealthInvalidation() {
		return false
	}
	ue.retire()
	return true
}
