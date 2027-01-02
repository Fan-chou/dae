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
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/errors"
	ob "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/sniffing"
	"github.com/daeuniverse/outbound/pool"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

func shouldTryRawUDPFallback(err error, from, realTo netip.AddrPort) bool {
	if err == nil {
		return false
	}
	fromAddr := from.Addr()
	toAddr := realTo.Addr()
	if (fromAddr.Is4() || fromAddr.Is4In6()) != (toAddr.Is4() || toAddr.Is4In6()) {
		return false
	}
	// Keep fallback scope narrow: only DNS responses (source port 53).
	if from.Port() != 53 {
		return false
	}
	if stderrors.Is(err, ErrAnyfromBindFailed) {
		return true
	}
	if stderrors.Is(err, unix.EADDRINUSE) || stderrors.Is(err, unix.EADDRNOTAVAIL) {
		return true
	}
	// Some net stack paths wrap errno and lose Is(err, errno) matching.
	// Match common bind/send failures conservatively.
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "address already in use") ||
		strings.Contains(errStr, "cannot assign requested address")
}

func tryRawUDPFallback(log *logrus.Logger, data []byte, from, realTo netip.AddrPort, soMark uint32, debugEnabled, errorEnabled bool, reason string, err error) bool {
	if !shouldTryRawUDPFallback(err, from, realTo) {
		return false
	}
	var fallbackErr error
	if from.Addr().Is4() || from.Addr().Is4In6() {
		fallbackErr = sendUDPv4RawInDaeNetns(data, from, realTo, soMark)
	} else {
		fallbackErr = sendUDPv6RawInDaeNetns(data, from, realTo, soMark)
	}
	if fallbackErr == nil {
		if debugEnabled {
			log.WithFields(logrus.Fields{
				"from":   from.String(),
				"to":     realTo.String(),
				"reason": reason,
			}).Debug("sendPkt: used raw UDP fallback")
		}
		return true
	}
	if errorEnabled {
		log.WithFields(logrus.Fields{
			"from":     from.String(),
			"to":       realTo.String(),
			"reason":   reason,
			"trigger":  err.Error(),
			"fallback": fallbackErr.Error(),
		}).Error("sendPkt: raw UDP fallback failed")
	}
	return false
}

var (
	// DefaultNatTimeout is the default NAT timeout for UDP connections.
	// Reduced from 3 minutes to 30 seconds for faster resource cleanup.
	// Most DNS queries complete within seconds, and long-lived connections
	// (like QUIC) can use longer timeouts via QuicNatTimeout.
	DefaultNatTimeout = 30 * time.Second
	// QuicNatTimeout bounds long-lived UDP sessions (QUIC, proxy-backed game
	// flows). 5 minutes absorbs loading screens and menu phases that exceed
	// the 2-minute value; sessions still idle longer are reaped by the pool
	// janitor, and the eBPF conn-state backstop (UDP_CONN_STATE_TIMEOUT_NS)
	// must stay aligned with this constant.
	QuicNatTimeout = 5 * time.Minute
)

const (
	DnsNatTimeout  = 17 * time.Second // RFC 5452
	AnyfromTimeout = 5 * time.Second  // Do not cache too long.
	MaxRetry       = 2

	connectionErrorLogInterval = 5 * time.Second
)

func udpEndpointNetworkType(ue *UdpEndpoint) dialer.NetworkType {
	if ue != nil && ue.endpointNetworkType.L4Proto != "" {
		networkType := ue.endpointNetworkType
		if networkType.IpVersion == "" && ue.lAddr.IsValid() {
			networkType.IpVersion = consts.IpVersionFromAddr(ue.lAddr.Addr())
		}
		if networkType.L4Proto == consts.L4ProtoStr_UDP {
			networkType.IsDns = false
			if networkType.UdpHealthDomain == dialer.UdpHealthDomainUnset {
				networkType.UdpHealthDomain = dialer.UdpHealthDomainData
			}
		}
		return networkType
	}
	return dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       consts.IpVersionFromAddr(ue.lAddr.Addr()),
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
}

func shouldRejectNewUdpDialSelection(res *proxyDialResult) bool {
	if res == nil || res.Dialer == nil {
		return false
	}
	networkType := res.SelectionNetworkTypeObj
	if res.AdmissionNetworkTypeObj != nil {
		networkType = res.AdmissionNetworkTypeObj
	}
	if networkType == nil || networkType.L4Proto != consts.L4ProtoStr_UDP {
		return false
	}
	if res.Outbound != nil && res.Outbound.GetSelectionPolicy() == consts.DialerSelectionPolicy_Fixed {
		return false
	}
	return !res.Dialer.MustGetAlive(networkType)
}

func (c *ControlPlane) checkUdpEndpointHealth(ue *UdpEndpoint, isFastPath bool) bool {
	if ue == nil || ue.Dialer == nil || ue.IsDead() {
		return false
	}
	if ue.Outbound != nil && ue.Outbound.GetSelectionPolicy() == consts.DialerSelectionPolicy_Fixed {
		return true
	}
	if ue.survivesDialerHealthInvalidation() {
		// Once an endpoint has forwarded real traffic, treat it as a live session.
		// Control-plane health should gate only new dial selection; existing UDP
		// sessions must be retired by actual data-plane failures or timeout, not
		// by probe jitter.
		return true
	}
	networkType := udpEndpointNetworkType(ue)

	// Only endpoints that have never forwarded a packet are safe to cull based
	// on health probes alone.
	if !ue.Dialer.MustGetAlive(&networkType) {
		if !ue.retireIfUnforwardedForDialerHealth() {
			return !ue.IsDead()
		}
		if c.log.IsLevelEnabled(logrus.DebugLevel) {
			path := "UDP"
			if isFastPath {
				path = "fast-path UDP"
			}
			c.log.WithFields(logrus.Fields{
				"dialer": ue.dialerName(),
				"alive":  ue.Dialer.MustGetAlive(&networkType),
			}).Debugf("Re-selecting outbound for existing %s endpoint due to dialer health.", path)
		}
		return false
	}
	return true
}

func (c *ControlPlane) allowConnectionErrorLog(now time.Time) bool {
	nowNano := now.UnixNano()
	for {
		last := c.lastConnectionErrorLogTime.Load()
		if nowNano-last < int64(connectionErrorLogInterval) {
			return false
		}
		if c.lastConnectionErrorLogTime.CompareAndSwap(last, nowNano) {
			return true
		}
	}
}

type DialOption struct {
	ResolveDNSPinned         bool
	ResolveDNSOriginalNative bool
	ResolveDNSInitial        PacketSnifferKey
	PassiveReplyPin          bool
	ResolveDNSPinKey         string
	ResolveDNSPinCache       *proxyResolveDNSPinCache
	Target                   string
	Dialer                   *dialer.Dialer
	Outbound                 *ob.DialerGroup
	Network                  string
	NetworkType              *dialer.NetworkType
	SniffedDomain            string
	StickySite               string
	IsDialIp                 bool
	SelectPath               ob.SelectPath
	Excluded                 *dialer.Dialer
	Binding                  UdpFlowBinding
	// NowNano is an optional pre-calculated timestamp to avoid calling time.Now()
	// in the hot path. If 0, time.Now() will be used.
	NowNano int64
	// FakeIPName is the DNS mapping name of a FakeIP destination at flow
	// creation; it can differ from a sniffed domain.
	FakeIPName     string
	FakeIPStore    *FakeIPStore
	RuleMatchIndex   uint16
	Rule             *RoutingRuleMeta
	FallbackGroup    string
	FallbackLeaseGen uint64
}

// dnsFastPathPermitted reports whether port-53 traffic may be absorbed into
// the DNS controller. A must_rules verdict (Must > 0) reserves the flow for
// the routing result's outbound: the kernel already decided, and userspace
// must forward the flow as plain traffic, matching the pre-fast-path
// semantics where Must forces isDns=false.
func dnsFastPathPermitted(routingResult *bpfRoutingResult) bool {
	return routingResult == nil || routingResult.Must == 0
}

func ChooseNatTimeout(data []byte, sniffDns bool) (dmsg *dnsmessage.Msg, timeout time.Duration) {
	if sniffDns {
		var dnsmsg dnsmessage.Msg
		if err := dnsmsg.Unpack(data); err == nil && !dnsmsg.Response && dnsmsg.Rcode == dnsmessage.RcodeSuccess {
			// log.Printf("DEBUG: lookup %v", dnsmsg.Question[0].Name)
			return &dnsmsg, DnsNatTimeout
		}
	}
	return nil, DefaultNatTimeout
}

func normalizeSendPktAddrFamily(from, realTo netip.AddrPort) (bindAddr, writeAddr netip.AddrPort) {
	bindAddr = from
	writeAddr = realTo

	// Pre-compute address types once for performance (avoid repeated method calls).
	// This ensures idempotency - multiple calls with same inputs produce same output.
	fromAddr := from.Addr()
	toAddr := realTo.Addr()

	fromIs4 := fromAddr.Is4()
	fromIs4In6 := fromAddr.Is4In6()
	toIs4 := toAddr.Is4()
	toIs4In6 := toAddr.Is4In6()
	fromIs6 := fromAddr.Is6() && !fromIs4In6
	toIs6 := toAddr.Is6() && !toIs4In6

	// Optimization 1: When both addresses are IPv4-compatible (pure or mapped),
	// unmap to pure IPv4 for better performance. AF_INET sockets are faster
	// than AF_INET6 and have lower overhead.
	if (fromIs4 || fromIs4In6) && (toIs4 || toIs4In6) {
		if fromIs4In6 {
			bindAddr = netip.AddrPortFrom(fromAddr.Unmap(), from.Port())
		}
		if toIs4In6 {
			writeAddr = netip.AddrPortFrom(toAddr.Unmap(), realTo.Port())
		}
		// Both addresses are now pure IPv4 - no further conversion needed.
		return bindAddr, writeAddr
	}

	// Case 2: IPv4 bind with IPv6 target → IPv6 wildcard.
	// Using IPv6 wildcard [::] instead of IPv4-mapped ensures:
	// - AnyfromPool creates a proper dual-stack socket
	// - Multiple IPv4 servers can share the same pool entry
	// - Better compatibility with multi-server scenarios
	if (fromIs4 || fromIs4In6) && toIs6 {
		bindAddr = netip.AddrPortFrom(netip.IPv6Unspecified(), from.Port())
		return bindAddr, writeAddr
	}

	// Case 3: IPv6 bind with IPv4 target → IPv4-mapped writeAddr.
	// This allows the AF_INET6 socket to send to IPv4 destinations.
	if fromIs6 && (toIs4 || toIs4In6) {
		writeAddr = netip.AddrPortFrom(netip.AddrFrom16(toAddr.As16()), realTo.Port())
		return bindAddr, writeAddr
	}

	// Fast path: same-family or already optimal.
	// No conversion needed - return as-is.
	return bindAddr, writeAddr
}

type udpEndpointReplySender func(log *logrus.Logger, data []byte, from netip.AddrPort, realTo netip.AddrPort, slot udpEndpointResponseConnSlot) error

func swapPinnedAnyfrom(slot **Anyfrom, next *Anyfrom) {
	if slot == nil {
		return
	}
	current := *slot
	if current == next {
		return
	}
	if next != nil {
		next.Pin()
	}
	*slot = next
	if current != nil {
		current.Unpin()
	}
}

func sendPktWithResponseConnSlot(log *logrus.Logger, data []byte, from netip.AddrPort, realTo netip.AddrPort, soMark uint32, slot udpEndpointResponseConnSlot, cache udpEndpointResponseConnCache) (err error) {
	return sendPktWithReplyObservation(log, data, from, realTo, soMark, slot, cache, nil)
}

func sendPktWithReplyObservation(log *logrus.Logger, data []byte, from netip.AddrPort, realTo netip.AddrPort, soMark uint32, slot udpEndpointResponseConnSlot, cache udpEndpointResponseConnCache, ue *UdpEndpoint) (err error) {
	ue.observeReplyStage(udpReplySocketLookup)

	// Proxy chain support: Use original 'from' address as bindAddr to ensure
	// each server response gets its own UDP socket. This prevents response mixing
	// when multiple IPv6 servers would otherwise share [::]:port (wildcard binding).
	//
	// Cross-family handling ensures socket type matches write address family:
	// - IPv6->IPv4: Convert writeAddr to IPv4-mapped IPv6 for dual-stack socket
	// - IPv4->IPv6: Convert bindAddr to IPv4-mapped IPv6 to create IPv6 socket
	bindAddr, writeAddr := normalizeSendPktAddrFamily(from, realTo)
	traceEnabled := log != nil && log.IsLevelEnabled(logrus.TraceLevel)
	debugEnabled := log != nil && log.IsLevelEnabled(logrus.DebugLevel)
	errorEnabled := log != nil && log.IsLevelEnabled(logrus.ErrorLevel)

	if traceEnabled {
		log.WithFields(logrus.Fields{
			"from":       from.String(),
			"to":         realTo.String(),
			"bind_addr":  bindAddr.String(),
			"write_addr": writeAddr.String(),
			"data_size":  len(data),
		}).Trace("sendPkt: preparing to send UDP packet")
	}

	// Try cached socket first (for Symmetric NAT sessions)
	if slot != nil {
		if cached := slot.Load(); cached != nil {
			if cached.soMark != soMark || cached.bindAddr != bindAddr {
				slot.CompareAndSwap(cached, nil)
				if debugEnabled {
					log.WithFields(logrus.Fields{
						"cached_mark": cached.soMark,
						"reply_mark":  soMark,
						"cached_bind": cached.bindAddr.String(),
						"reply_bind":  bindAddr.String(),
					}).Debug("sendPkt: discarded cached socket with mismatched mark or bind address")
				}
			} else {
				ue.observeReplyStage(udpReplySocketWrite)
				if _, err = cached.WriteToUDPAddrPort(data, writeAddr); err == nil {
					if traceEnabled {
						log.WithFields(logrus.Fields{
							"to":         realTo.String(),
							"write_addr": writeAddr.String(),
							"cached":     true,
						}).Trace("sendPkt: sent via cached socket")
					}
					return nil
				}
				// Cached socket is stale or broken; clear the cache slot immediately
				// so the next call doesn't waste time retrying a dead socket.
				slot.CompareAndSwap(cached, nil)
				if debugEnabled {
					log.WithFields(logrus.Fields{
						"error": err.Error(),
					}).Debug("sendPkt: cached socket failed, getting new socket from pool")
				}
			}
		}
	}

	ue.observeReplyStage(udpReplySocketLookup)
	if cache != nil {
		if cached := cache.CachedResponseConn(bindAddr); cached != nil {
			if cached.soMark != soMark {
				cache.ClearCachedResponseConn(bindAddr, cached)
				if debugEnabled {
					log.WithFields(logrus.Fields{
						"bind_addr":   bindAddr.String(),
						"cached_mark": cached.soMark,
						"reply_mark":  soMark,
					}).Debug("sendPkt: discarded bind-address cached socket with mismatched mark")
				}
			} else {
				ue.observeReplyStage(udpReplySocketWrite)
				if _, err = cached.WriteToUDPAddrPort(data, writeAddr); err == nil {
					if traceEnabled {
						log.WithFields(logrus.Fields{
							"to":         realTo.String(),
							"write_addr": writeAddr.String(),
							"cached":     true,
							"cache_kind": "bind_addr",
						}).Trace("sendPkt: sent via bind-address cached socket")
					}
					return nil
				}
				cache.ClearCachedResponseConn(bindAddr, cached)
				if debugEnabled {
					log.WithFields(logrus.Fields{
						"bind_addr": bindAddr.String(),
						"error":     err.Error(),
					}).Debug("sendPkt: bind-address cached socket failed, getting new socket from pool")
				}
			}
		}
	}

	ue.observeReplyStage(udpReplySocketLookup)
	uConn, isNew, err := DefaultAnyfromPool.getOrCreateWithMark(bindAddr, soMark, AnyfromTimeout)
	if err != nil {
		ue.observeReplyStage(udpReplySocketWrite)
		if tryRawUDPFallback(log, data, from, realTo, soMark, debugEnabled, errorEnabled, "get-or-create", err) {
			return nil
		}
		if stderrors.Is(err, ErrAnyfromBindFailed) {
			// Return the error instead of silently dropping. The caller decides
			// whether the packet loss is acceptable (reply path) or must be retried.
			return err
		}
		if errorEnabled {
			log.WithFields(logrus.Fields{
				"bind_addr": bindAddr.String(),
				"error":     err.Error(),
			}).Error("sendPkt: failed to get or create socket from pool")
		}
		return err
	}
	if traceEnabled {
		log.WithFields(logrus.Fields{
			"bind_addr":  bindAddr.String(),
			"new_socket": isNew,
		}).Trace("sendPkt: got socket from pool")
	}

	ue.observeReplyStage(udpReplySocketWrite)
	_, err = uConn.WriteToUDPAddrPort(data, writeAddr)
	if err != nil {
		if tryRawUDPFallback(log, data, from, realTo, soMark, debugEnabled, errorEnabled, "write-to-udp", err) {
			return nil
		}
		if errorEnabled {
			log.WithFields(logrus.Fields{
				"write_addr": writeAddr.String(),
				"data_size":  len(data),
				"error":      err.Error(),
			}).Error("sendPkt: WriteToUDPAddrPort failed")
		}
		return err
	}

	if traceEnabled {
		log.WithFields(logrus.Fields{
			"to":         realTo.String(),
			"write_addr": writeAddr.String(),
			"data_size":  len(data),
		}).Trace("sendPkt: successfully sent packet")
	}

	// Update caller's cached socket so future calls skip the pool lookup
	if slot != nil && err == nil {
		slot.Swap(uConn)
	}
	if cache != nil && err == nil {
		cache.StoreCachedResponseConn(bindAddr, uConn)
	}
	return err
}

// sendPkt sends a UDP packet to the destination.
// Parameters:
//   - log: logger to use
//   - data: packet data to send
//   - from: source address of the packet (for logging/metadata only)
//   - realTo: destination address where the packet should be sent
//   - afp: optional cached Anyfrom socket for Symmetric NAT sessions
//
// udpReplyReinjectionDrops counts reply packets dropped by local reinjection
// failures. Dropping is deliberate (the endpoint stays alive to avoid rebuild
// storms), but the drop rate is otherwise invisible to operators.
var udpReplyReinjectionDrops atomic.Uint64

func forwardUdpEndpointReplyToClient(log *logrus.Logger, ue *UdpEndpoint, data []byte, from netip.AddrPort, clientAddr netip.AddrPort, send udpEndpointReplySender, recordDownload func(int64)) error {
	ue.observeReplyStage(udpReplyMapping)
	defer ue.observeReplyStage(udpReplyIdle)
	if ue != nil && ue.crossFamily != nil {
		mapped, err := ue.crossFamily.reply(from, clientAddr)
		if err != nil {
			udpReplyReinjectionDrops.Add(1)
			if log != nil && ue.crossFamily.allowErrorLog() {
				log.WithError(err).Warn("UDP peer reply mapping failed")
			}
			return nil
		}
		from = mapped
	}
	recordDownload = normalizeTrafficRecord(recordDownload)
	var cacheSlot udpEndpointResponseConnSlot
	var cacheProvider udpEndpointResponseConnCache
	replySoMark := ue.replySoMark()
	if ue != nil {
		cacheSlot = ue.responseConnSlot()
		cacheProvider = ue
	}
	// Local reply reinjection failures do not mean the upstream proxy session is
	// broken. Keeping the endpoint alive avoids recreating a fresh UDP session
	// for every subsequent client packet after a transient local send failure.
	if send == nil {
		if err := sendPktWithReplyObservation(log, data, from, clientAddr, replySoMark, cacheSlot, cacheProvider, ue); err != nil {
			udpReplyReinjectionDrops.Add(1)
			if log != nil && log.IsLevelEnabled(logrus.DebugLevel) {
				log.WithFields(logrus.Fields{
					"from":      from.String(),
					"to":        clientAddr.String(),
					"data_size": len(data),
					"error":     err.Error(),
				}).Debug("forwardUdpEndpointReplyToClient: reply to client failed (packet dropped)")
			}
			return nil
		}
		recordDownload(int64(len(data)))
		addUDPFlowDownload(ue, len(data))
		return nil
	}
	if err := send(log, data, from, clientAddr, cacheSlot); err != nil {
		udpReplyReinjectionDrops.Add(1)
		if log != nil && log.IsLevelEnabled(logrus.DebugLevel) {
			log.WithFields(logrus.Fields{
				"from":      from.String(),
				"to":        clientAddr.String(),
				"data_size": len(data),
				"error":     err.Error(),
			}).Debug("forwardUdpEndpointReplyToClient: reply to client failed (packet dropped)")
		}
		return nil
	}
	recordDownload(int64(len(data)))
	addUDPFlowDownload(ue, len(data))
	return nil
}

func (c *ControlPlane) handleRetainedUDPEndpoint(data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision) (bool, error) {
	if _, _, err := c.udpCrossFamily.decode(realDst); err != nil {
		return true, err
	}
	manager, _ := c.controlPlaneSessionManager()
	if manager == nil {
		return false, nil
	}
	ue, ok := manager.retainedUDPEndpoint(src, realDst, routingResult, c.PolicyEpoch())
	if !ok {
		return false, nil
	}
	// A retained source-only endpoint predating FakeIP destination isolation
	// cannot preserve this client's synthetic destination on writes/replies.
	if c.destIsFakeIP(realDst.Addr()) && ue.poolKey.Dst != realDst {
		return false, nil
	}
	identified := quicIdentifiedFromEndpoint(c.isQuicBlockCandidate(flowDecision, data), ue)
	if identified {
		c.rememberIdentifiedQuic(src, realDst)
	}
	if !c.checkUdpEndpointHealth(ue, true) {
		c.preserveIdentifiedQuic(ue, identified, src, realDst)
		ue.retire()
		return true, nil
	}
	if c.rejectEndpointQuic(ue, data, src, realDst, identified) {
		return true, nil
	}
	if identified || flowDecision.HasConfirmedQuicState() || ue.SniffedDomain != "" {
		ue.UpdateNatTimeout(QuicNatTimeout)
	}
	dialTarget := ue.dialTargetForWrite(realDst)
	ue.TrackUdpConnStateTuplePair(src, realDst)
	c.maybeSendUDPPmtudHint(ue, data, src, realDst, dialTarget, 0)
	_, err := flowDecision.writeToVisible(ue, data, dialTarget, realDst)
	if err != nil {
		if isUdpEndpointWriteTolerated(err) {
			// Transient write failure: drop the datagram, keep the session.
			return true, nil
		}
		if lifecycle, lifecycleOK := newUdpSessionLifecycleContext(ue, ""); lifecycleOK && c.shouldPenalizeUdpEndpointWriteError(err) {
			lifecycle.reportUnavailable(fmt.Errorf("retained UDP endpoint write failed: %w", err))
		}
		c.preserveIdentifiedQuic(ue, identified, src, realDst)
		ue.retire()
		if c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
			c.log.WithFields(logrus.Fields{
				"from": src.String(),
				"to":   realDst.String(),
			}).WithError(err).Debug("Retired process-owned UDP endpoint after write failure")
		}
		return true, nil
	}
	c.recordUploadTraffic(int64(len(data)))
	return true, nil
}

func currentPolicyUDPRoutingResult(stale *bpfRoutingResult) *bpfRoutingResult {
	result := &bpfRoutingResult{
		Outbound:         uint8(consts.OutboundControlPlaneRouting),
		RoutingEpochSlot: bpfRoutingEpochSlotUnknown,
	}
	if stale == nil {
		return result
	}
	result.Mac = stale.Mac
	result.Pname = stale.Pname
	result.Pid = stale.Pid
	result.Dscp = stale.Dscp
	return result
}

func (c *ControlPlane) prepareUnownedUDPCurrentPolicyFallback(src, dst netip.AddrPort, stale *bpfRoutingResult) (*bpfRoutingResult, bool, error) {
	// Any generation that still admits work may re-route stale-attribution
	// packets. During a staged reload the retiring listener's in-flight
	// packets would otherwise be dropped once the cut-over moves the active
	// epoch away, even though this generation's outbound runtime is still
	// alive until Close. Closed generations keep the conservative drop path.
	if c == nil || !c.acceptsRoutingEpochExecution() {
		return nil, false, nil
	}
	manager, _ := c.controlPlaneSessionManager()
	retired, err := manager.retireUnpinnedUDPConnState(src, dst)
	if !retired {
		return nil, false, err
	}
	return currentPolicyUDPRoutingResult(stale), true, err
}

func (c *ControlPlane) handlePktWithPrefetch(lConn *net.UDPConn, data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision, skipSniffing bool, prefetched *UdpEndpoint, prefetchKey UdpEndpointKey, prefetchOK bool) (err error) {
	if flowDecision.IsQuicInitial && DefaultUdpEndpointPool.hasPinnedDNSRebuild.Load() && c.checkPinnedDNSInitial(routingResult, &flowDecision) {
		prefetched, prefetchOK = nil, false
		routingResult = currentPolicyUDPRoutingResult(routingResult)
	}
	if handled, retainedErr := c.handleRetainedUDPEndpoint(data, src, realDst, routingResult, flowDecision); handled {
		return retainedErr
	}
	owner, release, ownerErr := c.acquireRoutingEpochExecutionOwner(routingResult)
	if ownerErr != nil {
		if stderrors.Is(ownerErr, errRoutingEpochOwnerUnavailable) {
			if fallbackResult, fallback, retireErr := c.prepareUnownedUDPCurrentPolicyFallback(src, realDst, routingResult); fallback {
				if retireErr != nil && c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithError(retireErr).Debug("Failed to remove unowned stale UDP conn-state before current-policy fallback")
				}
				return c.handlePktOwned(
					lConn,
					data,
					src,
					realDst,
					fallbackResult,
					flowDecision,
					skipSniffing,
					nil,
					UdpEndpointKey{},
					false,
				)
			}
		}
		return fmt.Errorf("select UDP routing epoch owner: %w", ownerErr)
	}
	if release != nil {
		defer release()
	}
	if owner != c {
		return owner.handlePktOwned(lConn, data, src, realDst, routingResult, flowDecision, skipSniffing, prefetched, prefetchKey, prefetchOK)
	}
	return c.handlePktOwned(lConn, data, src, realDst, routingResult, flowDecision, skipSniffing, prefetched, prefetchKey, prefetchOK)
}

func (c *ControlPlane) handlePktOwned(lConn *net.UDPConn, data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision, skipSniffing bool, prefetched *UdpEndpoint, prefetchKey UdpEndpointKey, prefetchOK bool) (err error) {
	var realSrc netip.AddrPort
	var domain string
	var ueKey UdpEndpointKey
	var excludedDialer *dialer.Dialer
	var recoveryForRetry *resolveDNSRecovery
	now := time.Now()
	nowNano := now.UnixNano()
	realSrc = src
	var alias bool
	routingResult, alias, err = c.routeUDPAlias(src, realDst, routingResult)
	if err != nil {
		return err
	}
	if alias {
		prefetched = nil
		prefetchOK = false
	}
	routeScope := udpEndpointRouteScope{}
	forceSymmetricKey := false
	if c.udpRouteScopeSensitive {
		routeScope = newUdpEndpointRouteScope(routingResult)
		forceSymmetricKey = udpRouteScopeNeedsDestinationAffinity(routingResult)
	}
	if _, has := DefaultUdpEndpointPool.rebuildOverride(flowDecision.SymmetricNatEndpointKeyWithScope(routeScope)); has {
		forceSymmetricKey = true
	}

	// DNS FakeIP identity is destination-specific even without metadata rules.
	// Decide this before any source-only reuse; resolving the name here is a
	// local reverse lookup, not a real DNS query. Keep sniffing available so
	// an observed SNI may still take precedence over the DNS name.
	var fakeDomain string
	fakeDestination := c.destIsFakeIP(realDst.Addr())
	originalNative := !fakeDestination && !alias
	if fakeDestination {
		fakeDomain, err = c.resolveFakeIPDomain("", realDst.Addr())
		if err != nil {
			return err
		}
		forceSymmetricKey = true
		prefetched = nil
		prefetchOK = false
	}

	// Valid DNS to port 53 is answered by the ingress fast path before it
	// reaches here, unless the routing verdict carries must (see
	// dnsFastPathPermitted). Those flows are ordinary UDP: the kernel already
	// chose the outbound, and userspace must not absorb them into the DNS
	// controller. Port-53 packets that are not valid DNS also take this path.

	var ue *UdpEndpoint
	var ueExists bool
	var replayPackets []pool.PB
	defer func() {
		for _, pkt := range replayPackets {
			pkt.Put()
		}
	}()

	// Determine the correct endpoint key for initial lookup based on flow classification.
	// This avoids double sync.Map lookups by pre-selecting the appropriate key:
	// - Symmetric NAT (Src+Dst) for confirmed QUIC/sniffing sessions on sniff-eligible UDP
	// - Full-Cone NAT (Src-only) for other UDP traffic
	isQuicInitial := flowDecision.IsQuicInitial
	quicIdentified := c.isQuicBlockCandidate(flowDecision, data)
	var quicSnifferKey PacketSnifferKey
	failedQuicDcidKnown := false
	if isQuicInitial {
		quicSnifferKey = flowDecision.PacketSnifferKey()
		failedQuicDcidKnown = IsQuicDcidFailedAt(quicSnifferKey, now)
	}
	ueKey, ue, ueExists = lookupUdpEndpointForFlowWithPrefetch(flowDecision, routeScope, forceSymmetricKey, realDst, quicIdentified, prefetched, prefetchKey, prefetchOK)
	if ueExists {
		quicIdentified = quicIdentifiedFromEndpoint(quicIdentified, ue)
	}
	if ueExists && c.rejectEndpointQuic(ue, data, realSrc, realDst, quicIdentified) {
		return nil
	}
	if ueExists {
		switch {
		case ue.SniffedDomain == "" && isQuicInitial:
			snifferObserved := false
			snifferChanged := false
			// Same-flow QUIC packets are serialized by ordered ingress, so a quick
			// flow-family presence check safely avoids the expensive global scan
			// when no active sniffing state exists for this 4-tuple family.
			if DefaultPacketSnifferSessionMgr.HasFlowFamilySession(quicSnifferKey) {
				snifferObserved, snifferChanged = DefaultPacketSnifferSessionMgr.ObserveFlowFamilyQuicInitial(quicSnifferKey, data)
			}

			// With sniffing restricted to explicit QUIC ports, the only remaining
			// reset guard we need is "same QUIC Initial must not retrigger reset".
			// Keep reuse when the active sniffer family still matches the same
			// connection ID, and only tear down the probing endpoint when the
			// current Initial conflicts with an already-observed QUIC session.
			shouldResetForQuicInitial := quicSnifferKey.HasCacheableDcid() && snifferChanged
			if shouldResetForQuicInitial {
				removedSniffers := DefaultPacketSnifferSessionMgr.RemoveFlowFamilySessions(quicSnifferKey)
				if c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithFields(logrus.Fields{
						"src":              realSrc,
						"dst":              realDst,
						"failed_dcid":      failedQuicDcidKnown,
						"sniffer_observed": snifferObserved,
						"sniffers_removed": removedSniffers,
					}).Debug("Removed trapped domain-less UdpEndpoint for new QUIC Initial packet after flow-family mismatch")
				}
				quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
				_ = DefaultUdpEndpointPool.Remove(ueKey, ue)
				ue = nil
				ueExists = false
				break
			}
			if !c.checkUdpEndpointHealth(ue, false) {
				quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
				ue = nil
				ueExists = false
			}
		case ue.SniffedDomain != "":
			// It is quic ...
			// Fast path.
			domain = ue.SniffedDomain
			dialTarget := ue.dialTargetForWrite(realDst)

			if !c.checkUdpEndpointHealth(ue, true) {
				quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
				ue = nil
				ueExists = false
			} else {
				// Update NAT timeout for QUIC connections to ensure proper timeout
				// based on the actual forwarding state (QUIC needs longer timeout)
				ue.updateNatTimeoutAt(QuicNatTimeout, nowNano)

				if c.log.IsLevelEnabled(logrus.TraceLevel) {
					fields := logrus.Fields{
						"network":  "udp(fp)",
						"outbound": ue.Outbound.Name,
						"policy":   ue.Outbound.GetSelectionPolicy(),
						"dialer":   ue.dialerName(),
						"sniffed":  domain,
						"ip":       RefineAddrPortToShow(realDst),
						"pid":      routingResult.Pid,
						"dscp":     routingResult.Dscp,
						"pname":    ProcessName2String(routingResult.Pname[:]),
						"mac":      Mac2String(routingResult.Mac[:]),
					}
					c.log.WithFields(fields).Tracef("%v <-> %v", RefineSourceToShow(realSrc, realDst.Addr()), dialTarget)
				}

				ue.TrackUdpConnStateTuplePair(realSrc, realDst)
				c.maybeSendUDPPmtudHint(ue, data, realSrc, realDst, dialTarget, nowNano)
				_, err = flowDecision.writeToVisible(ue, data, dialTarget, realDst)
				if err == nil {
					c.recordUploadTraffic(int64(len(data)))
					return nil
				}
				if isUdpEndpointWriteTolerated(err) {
					// Transient write failure: drop the datagram, keep the session.
					return nil
				}
				if c.log.IsLevelEnabled(logrus.DebugLevel) {
					c.log.WithFields(logrus.Fields{
						"to":      realDst.String(),
						"domain":  domain,
						"pid":     routingResult.Pid,
						"dscp":    routingResult.Dscp,
						"pname":   ProcessName2String(routingResult.Pname[:]),
						"mac":     Mac2String(routingResult.Mac[:]),
						"from":    realSrc.String(),
						"network": "udp(fp)",
						"err":     err.Error(),
					}).Debugln("Failed to write UDP fast-path packet. Remove stale endpoint and rebuild.")
				}
				if c.shouldPenalizeUdpEndpointWriteError(err) {
					if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
						lifecycle.reportUnavailable(fmt.Errorf("udp endpoint write failed: %w", err))
					}
					excludedDialer = ue.Dialer
				}
				quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
				recoveryForRetry = ue.resolveDNSTargetForRetry(flowDecision)
				_ = DefaultUdpEndpointPool.removeForRetry(ueKey, ue)
				ue = nil
				ueExists = false
			}
		default:
			// Non-fast-path existing endpoint. Check health.
			if !c.checkUdpEndpointHealth(ue, false) {
				quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
				ue = nil
				ueExists = false
			}
		}
	}

	// To keep consistency with kernel program, we only sniff DNS request sent to 53.
	var natTimeout time.Duration
	if domain == "" && !skipSniffing && !ueExists && c.sniffingTimeout > 0 {
		// Fast path: only sniff-eligible QUIC Initial packets should enter sniffing.
		// All other UDP traffic should be forwarded immediately without blocking.
		if !isQuicInitial {
			// Not a QUIC Initial packet - skip sniffing entirely.
			// Even if there's an existing sniffer session, non-QUIC packets
			// should not be delayed by the sniffing process.
			goto afterSniffing
		}

		// Create sniffer key with DCID for QUIC connections.
		// Each DCID is like a different bus - passengers (packets) wait
		// for their specific bus to depart (complete sniffing).
		// Check if this DCID has failed sniffing before.
		// Failed DCIDs bypass sniffing entirely and use IP routing directly.
		// This prevents blocking when a previous sniffing attempt timed out.
		key := quicSnifferKey
		if failedQuicDcidKnown {
			goto afterSniffing
		}

		// Get or create sniffer for this DCID.
		_sniffer, _ := DefaultPacketSnifferSessionMgr.GetOrCreate(key, nil)
		_sniffer.Mu.Lock()
		sniffer := DefaultPacketSnifferSessionMgr.Get(key)
		if _sniffer == sniffer {

			if sniffer == nil || sniffer.Sniffer == nil {
				if sniffer != nil {
					sniffer.Mu.Unlock()
				} else {
					_sniffer.Mu.Unlock()
				}
				goto afterSniffing
			}

			// Check if we've hit the bypass threshold for this DCID.
			// After consecutive failures, fall back to IP routing to avoid
			// indefinitely blocking QUIC connections waiting for sniffing completion.
			if sniffer.ShouldBypassSniff(now) {
				// Mark this DCID as failed - subsequent packets will bypass sniffing.
				MarkQuicDcidFailed(key, quicDcidFailureReasonSoftBypass)
				sniffer.Mu.Unlock()
				goto afterSniffing
			}

			// Safe sniffing: wrap in a function to allow recover() from potential
			// sniffer panics (e.g., malformed packets or internal logic errors).
			holdForMore := false
			func() {
				held := true
				unlock := func() {
					if held {
						held = false
						sniffer.Mu.Unlock()
					}
				}
				defer func() {
					if r := recover(); r != nil {
						if c.log.IsLevelEnabled(logrus.ErrorLevel) {
							c.log.WithFields(logrus.Fields{
								"src":   realSrc,
								"dst":   realDst,
								"panic": r,
							}).Error("UDP sniffing panicked; bypassing sniffing for this DCID")
						}
						MarkQuicDcidFailed(key, quicDcidFailureReasonPanic)
					}
					unlock()
				}()

				_, _ = sniffer.ObserveQuicInitial(data)
				overBudget := !sniffer.RecordQuicInitialPacket()
				sniffer.AppendData(data)
				if overBudget || !sniffer.flushDeadline.IsZero() && !time.Now().Before(sniffer.flushDeadline) {
					sniffer.GiveUpIncomplete()
					MarkQuicDcidFailed(key, quicDcidFailureReasonSoftBypass)
				} else {
					domain, err = sniffer.SniffUdp()
				}
				if err != nil {
					// Check for decrypt failures (malformed packets).
					// If decryption repeatedly fails, the packets are not valid QUIC
					// and retrying is pointless. Give up quickly.
					if stderrors.Is(err, sniffing.ErrNotApplicable) {
						sniffer.consecutiveDecryptFailures++
						if sniffer.consecutiveDecryptFailures >= consecutiveDecryptFailuresThreshold {
							// Too many decrypt failures - mark DCID as failed.
							if c.log.IsLevelEnabled(logrus.DebugLevel) {
								c.log.WithFields(logrus.Fields{
									"src":      realSrc.String(),
									"dst":      realDst.String(),
									"failures": sniffer.consecutiveDecryptFailures,
								}).Debug("QUIC decrypt failed repeatedly, marking DCID as failed")
							}
							MarkQuicDcidFailed(key, quicDcidFailureReasonDecryptFailure)
							return
						}
					} else {
						// Reset decrypt failure counter on non-decrypt errors.
						sniffer.consecutiveDecryptFailures = 0
					}

					// Log unexpected errors for debugging but don't drop packet.
					if !sniffing.IsSniffingError(err) {
						if logrus.IsLevelEnabled(logrus.DebugLevel) {
							logrus.WithError(err).
								WithField("from", realSrc).
								WithField("to", realDst).
								Debug("UDP sniffing encountered unexpected error but continue processing")
						}
					}
				}

				if sniffer.NeedMore() {
					c.armUDPSniffFlush(sniffer, key, now, lConn, realSrc, realDst, routingResult, flowDecision)
					// We don't record No SNI streak for NeedMore because handshakes naturally span multiple packets.
					holdForMore = true
					return
				}

				if err == nil && domain != "" {
					sniffer.RecordSniffSuccess()
					// SniffUdp only extracts QUIC SNI. That is identified QUIC,
					// unlike FakeIP look-back which can set SniffedDomain on
					// non-QUIC UDP/443.
					quicIdentified = true
					c.rememberIdentifiedQuic(realSrc, realDst)
					c.rememberUdpFlowDomain(realSrc, realDst, domain)
				} else {
					sniffer.RecordSniffNoSni(now)
				}

				if err != nil {
					if logrus.IsLevelEnabled(logrus.TraceLevel) {
						logrus.WithError(err).
							WithField("from", realSrc).
							WithField("to", realDst).
							Trace("sniffUdp")
					}
				}

				// Flush previously buffered packets on the same endpoint path before the
				// current packet so QUIC sniff completion preserves original ingress order.
				if buffered := sniffer.Data(); len(buffered) >= 2 {
					toReplay := buffered[1 : len(buffered)-1] // Skip the first empty and the last (self).
					if len(toReplay) > 0 {
						replayPackets = make([]pool.PB, 0, len(toReplay))
						for _, d := range toReplay {
							dCopy := pool.Get(len(d))
							copy(dCopy, d)
							replayPackets = append(replayPackets, dCopy)
						}
					}
				}
				sniffer.CompactPacketState()
			}()
			if holdForMore {
				return nil
			}

		} else {
			_sniffer.Mu.Unlock()
			// GetOrCreate raced with Reset/janitor: this object is not the
			// pool member, so sniffing it would split the Initial stream.
			// Close it so a detached leftover cannot leak its buffer.
			_ = _sniffer.Close()
		}
	}

afterSniffing:
	if domain == "" {
		domain = c.rememberedUdpFlowDomain(realSrc, realDst)
	}
	if domain == "" {
		domain = fakeDomain
	}
	if routingResult.Mark == 0 {
		routingResult.Mark = c.soMarkFromDae
	}
	// Dial and send.
	// Rewritten domains already avoid full-cone endpoints (see
	// UdpFlowDecision.EndpointKeyForDial). Still open: a mapping of
	// Dialer + Target Domain => remotely resolved IP so flows whose target is
	// only known by domain could reuse one endpoint even without QUIC.

	// Get udp endpoint.
	// foundUeKey captures the endpoint key that the initial Get succeeded with.
	// When the target key at dial time equals foundUeKey, we can reuse ue directly
	// and skip the redundant GetOrCreate sync.Map lookup (common path: non-QUIC
	// existing endpoint, zero domain upgrade).
	foundUeKey := ueKey
	// The steady state (no sniff-replay packets) is a single payload: keep
	// it on the stack and only build a heap slice when replays exist.
	var payloadsHeap [][]byte
	var inline [1][]byte
	payloads := inline[:0]
	if len(replayPackets) > 0 {
		payloadsHeap = make([][]byte, 0, len(replayPackets)+1)
		for _, pkt := range replayPackets {
			payloadsHeap = append(payloadsHeap, pkt)
		}
		payloads = payloadsHeap
	}
	payloads = append(payloads, data)
	packetIndex := 0
	retry := 0
	var isNew bool
	networkType := &dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       consts.IpVersionFromAddr(realDst.Addr()),
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}
	// Reuse the endpoint's stored WriteTo target when the pool key is symmetric.
	dialTarget := ue.dialTargetForWrite(realDst)
getNew:
	if retry > MaxRetry {
		c.log.WithFields(logrus.Fields{
			"src":     RefineSourceToShow(realSrc, realDst.Addr()),
			"network": networkType.String(),
			"dialer":  ue.dialerName(),
			"retry":   retry,
		}).Warnln("Touch max retry limit.")
		return fmt.Errorf("touch max retry limit")
	}

	// Identified QUIC (including remembered 1-RTT) must keep dest-scoped NAT
	// even when this datagram is no longer a client Initial.
	dialDecision := flowDecision.withIdentifiedQuic(quicIdentified)
	natTimeout = dialDecision.NatTimeoutForDial(domain)

	// Allocate symmetric endpoints only for confirmed QUIC state. If the initial
	// lookup found an existing symmetric endpoint via the sniff-eligible UDP
	// path, keep using that existing entry instead of silently forking a new
	// src-only one.
	ueKey = dialDecision.EndpointKeyForDialWithScope(domain, routeScope, forceSymmetricKey)
	if ueExists && foundUeKey.Dst.Port() != 0 && ueKey.Dst.Port() == 0 {
		ueKey = foundUeKey
		natTimeout = ue.natTimeout()
	}
	if ueExists &&
		foundUeKey.Dst.Port() == 0 &&
		ueKey.Dst.Port() != 0 &&
		domain == "" &&
		ue.SniffedDomain == "" &&
		ue.DialTarget == dialTarget {
		ueKey = foundUeKey
		natTimeout = ue.natTimeout()
	}

	// Fast path: reuse the endpoint already loaded by the initial Get when the
	// target key is unchanged (non-QUIC existing flow, no domain upgrade).
	// On any retry the endpoint was removed, so we always call GetOrCreate.
	if retry == 0 && ueExists && ueKey == foundUeKey {
		// Update NAT timeout based on current forwarding state.
		// Keep the proxy-backed floor: without it every fast-path packet
		// would shrink a hy2 endpoint to DefaultNatTimeout (30s), expiring
		// long-lived game sessions during brief quiet phases.
		ue.updateNatTimeoutAt(effectiveUdpEndpointNatTimeout(ue.Dialer, natTimeout), nowNano)
		isNew = false
	} else {
		connStateOwner := udpConnStateOwner(c.core)
		endpointDrainTracker := c.drainTracker
		sessionManager, _ := c.controlPlaneSessionManager()
		if sessionManager != nil {
			connStateOwner = sessionManager
			endpointDrainTracker = nil
		}
		replyLog := c.log
		// Capture by value: fakeDomain is reassigned above, so referencing it
		// from the dial closure would move it to the heap on every packet.
		fakeIPName := fakeDomain
		flowDecision.observeStage(2)
		ue, isNew, err = DefaultUdpEndpointPool.GetOrCreate(ueKey, &UdpEndpointOptions{
			Ctx:         c.ctx,
			crossFamily: c.udpCrossFamilyForDestination(realDst),
			// Handler handles response packets and send it to the client.
			Handler: func(ue *UdpEndpoint, data []byte, from netip.AddrPort) (err error) {
				return forwardUdpEndpointReplyToClient(replyLog, ue, data, from, realSrc, nil, RecordDownloadTraffic)
			},
			NatTimeout:     natTimeout,
			ConnStateOwner: connStateOwner,
			DrainTracker:   endpointDrainTracker,
			admissionGate:  &c.udpEndpointAdmission,
			Log:            c.log,
			NowNano:        nowNano,
			sessionManager: sessionManager,
			egressRuntime:  c.egressRuntime,
			replyDrought:   c.udpReplyDrought,
			GetDialOption: func(dialDomain string, dialExcluded *dialer.Dialer) func(context.Context) (*DialOption, error) {
				return func(ctx context.Context) (option *DialOption, err error) {
					dialParam := &proxyDialParam{
						Outbound:       consts.OutboundIndex(routingResult.Outbound),
						Must:           routingResult.Must != 0,
						Domain:         dialDomain,
						Mac:            routingResult.Mac,
						Dscp:           routingResult.Dscp,
						ProcessName:    routingResult.Pname,
						Src:            realSrc,
						Dest:           realDst,
						Mark:           routingResult.Mark,
						Network:        "udp",
						Excluded:       dialExcluded,
						IdentifiedQuic: quicIdentified,
					}

					if recoveryForRetry != nil {
						dialParam.ResolveDNSRecovery = recoveryForRetry
						if dialParam.Domain == "" {
							dialParam.Domain = recoveryForRetry.domain
						}
					} else if sessionManager != nil {
						if recovery, ok := sessionManager.resolveDNSRecovery.lookup(ueKey, flowDecision.PacketSnifferKey(), flowDecision.IsQuicInitial); ok {
							dialParam.ResolveDNSRecovery = &recovery
							if dialParam.Domain == "" {
								dialParam.Domain = recovery.domain
							}
						}
					}
					res, err := c.chooseProxyDialer(ctx, dialParam)
					if err != nil {
						if res != nil && res.Outbound != nil && stderrors.Is(err, ob.ErrNoAliveDialer) {
							res.Outbound.HandleNoAliveDialer(
								res.OrigNetworkType,
								res.SelectionNetworkTypeObj,
								realSrc,
								realDst,
								dialDomain,
								res.IsDialIp,
							)
							return nil, err
						}
						return nil, err
					}
					if c.shouldRejectProxiedQuic(res.Dialer, quicIdentified) {
						res.SelectPath.RecoveryAbandon()
						return nil, ErrQuicAdministrativelyProhibited
					}
					if isBuiltinBlockUdpSelection(res) {
						res.SelectPath.RecoveryAbandon()
						return nil, errUdpBlocked
					}
					if shouldRejectNewUdpDialSelection(res) {
						res.SelectPath.RecoveryAbandon()
						if res.Outbound != nil {
							res.Outbound.HandleNoAliveDialer(
								res.OrigNetworkType,
								res.SelectionNetworkTypeObj,
								realSrc,
								realDst,
								dialDomain,
								res.IsDialIp,
							)
						}
						return nil, ob.ErrNoAliveDialer
					}

					option = &DialOption{
						ResolveDNSPinned:         res.ResolveDNSPinned,
						ResolveDNSInitial:        flowDecision.PacketSnifferKey(),
						ResolveDNSOriginalNative: originalNative,
						PassiveReplyPin:          res.PassiveReplyPin,
						ResolveDNSPinKey:         res.ResolveDNSPinKey,
						ResolveDNSPinCache:       &c.resolveDNSPins,
						FakeIPName:               fakeIPName,
						FakeIPStore:              fakeIPStoreFor(fakeDestination, c),
						// Pass the domain (or resolve_dns-pinned IP) from chooseProxyDialer.
						// Endpoint key stays on the client destination (including FakeIP).
						Target:         udpDialTarget(res.DialTarget, realDst.String()),
						Dialer:         res.Dialer,
						Outbound:       res.Outbound,
						Network:        res.Network,
						NetworkType:    res.SelectionNetworkTypeObj,
						SniffedDomain:  res.SniffedDomain,
						StickySite:     res.StickySite,
						IsDialIp:       res.IsDialIp,
						SelectPath:     res.SelectPath,
						Excluded:       dialExcluded,
						NowNano:        nowNano,
						RuleMatchIndex: res.RuleMatchIndex,
						Rule:           res.Rule,
					}
					if res.ResolveDNSRestored && dialParam.ResolveDNSRecovery != nil {
						option.ResolveDNSInitial = dialParam.ResolveDNSRecovery.initial
					}
					option.Binding = newUdpFlowBinding(c.PolicyEpoch(), res.OutboundIndex, res.Mark, res.Must, option)
					option.Binding.Mac = routingResult.Mac
					option.Binding.Process = pnameString(routingResult.Pname)
					if res.Outbound != nil && res.Dialer != nil {
						if leaseGen := res.Outbound.FallbackDirectLeaseGen(res.Dialer, res.SelectionNetworkTypeObj); leaseGen > 0 {
							option.FallbackGroup = res.Outbound.Name
							option.FallbackLeaseGen = leaseGen
						}
					}
					return option, nil
				}
			}(domain, excludedDialer),
		})
		if err != nil {
			if stderrors.Is(err, ErrQuicAdministrativelyProhibited) {
				c.rejectQuicWithICMP(data, realSrc, realDst)
				return nil
			}
			if stderrors.Is(err, ob.ErrNoAliveDialer) || stderrors.Is(err, ErrEndpointFailed) ||
				stderrors.Is(err, errUdpEndpointAdmissionClosed) || stderrors.Is(err, errUdpBlocked) {
				// Already emitted a rate-limited diagnostic log above, hit negative cache,
				// or matched an explicit block outbound policy.
				return nil
			}
			if c.ctx != nil && c.ctx.Err() != nil &&
				(stderrors.Is(err, net.ErrClosed) || stderrors.Is(err, context.Canceled)) {
				return nil
			}
			if c.allowConnectionErrorLog(now) {
				return fmt.Errorf("failed to GetOrCreate: %w", err)
			}
			return nil
		}
	}

	// If GetOrCreate reused an existing endpoint on the slow path, re-check the
	// exact endpoint network type before writing. This keeps the slow path aligned
	// with the fast-path health checks and exact per-family invalidation.
	if !isNew && !c.checkUdpEndpointHealth(ue, false) {
		quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
		// Exclude the dead dialer to force selection of a different one on retry.
		excludedDialer = ue.Dialer
		retry++
		goto getNew
	}
	if domain == "" {
		// It is used for showing.
		domain = ue.SniffedDomain
	}
	if c.rejectEndpointQuic(ue, data, realSrc, realDst, quicIdentified) {
		return nil
	}
	quicIdentified = quicIdentifiedFromEndpoint(quicIdentified, ue)
	ue.TrackUdpConnStateTuplePair(realSrc, realDst)
	// GetOrCreate (and node-retry GetDialOption) store the chosen domain or
	// resolve_dns IP on the endpoint. The pre-getNew dialTarget is still the
	// packet dest and would send the first/retry batch at the raw IP.
	dialTarget = ue.dialTargetForWrite(realDst)

	for packetIndex < len(payloads) {
		c.maybeSendUDPPmtudHint(ue, payloads[packetIndex], realSrc, realDst, dialTarget, nowNano)
		_, err = flowDecision.writeToVisible(ue, payloads[packetIndex], dialTarget, realDst)
		if err != nil {
			if isUdpEndpointWriteTolerated(err) {
				// Transient write failure: drop this datagram, keep the session.
				packetIndex++
				continue
			}
			if c.log.IsLevelEnabled(logrus.DebugLevel) {
				c.log.WithFields(logrus.Fields{
					"to":      realDst.String(),
					"domain":  domain,
					"pid":     routingResult.Pid,
					"dscp":    routingResult.Dscp,
					"pname":   ProcessName2String(routingResult.Pname[:]),
					"mac":     Mac2String(routingResult.Mac[:]),
					"from":    realSrc.String(),
					"network": networkType.StringWithoutDns(),
					"err":     err.Error(),
					"retry":   retry,
					"packet":  packetIndex,
				}).Debugln("Failed to write UDP packet request. Try to remove old UDP endpoint and retry.")
			}
			if c.shouldPenalizeUdpEndpointWriteError(err) {
				if lifecycle, ok := newUdpSessionLifecycleContext(ue, ""); ok {
					lifecycle.reportUnavailable(fmt.Errorf("udp endpoint write failed: %w", err))
				}
			}
			// Ensure the failed dialer is excluded in the immediate retry if it was a real failure.
			// For normal closures, we still remove the endpoint but don't penalize the dialer.
			if c.shouldPenalizeUdpEndpointWriteError(err) {
				excludedDialer = ue.Dialer
			}
			quicIdentified = c.preserveIdentifiedQuic(ue, quicIdentified, realSrc, realDst)
			recoveryForRetry = ue.resolveDNSTargetForRetry(flowDecision)
			_ = DefaultUdpEndpointPool.removeForRetry(ueKey, ue)
			retry++
			goto getNew
		}
		c.recordUploadTraffic(int64(len(payloads[packetIndex])))
		packetIndex++
	}

	// Per-flow routing traces are Debug, and only for new endpoints.
	// Reused endpoints (QUIC/BT) stay silent even at Debug to avoid
	// exploding logs. Raise log_level to debug to restore new-flow traces.
	if isNew && c.log.IsLevelEnabled(logrus.DebugLevel) {
		c.log.WithFields(logrus.Fields{
			"network":  networkType.StringWithoutDns(),
			"outbound": ue.Outbound.Name,
			"policy":   ue.Outbound.GetSelectionPolicy(),
			"dialer":   ue.dialerName(),
			"sniffed":  domain,
			"ip":       RefineAddrPortToShow(realDst),
			"pid":      routingResult.Pid,
			"dscp":     routingResult.Dscp,
			"pname":    ProcessName2String(routingResult.Pname[:]),
			"mac":      Mac2String(routingResult.Mac[:]),
		}).Debugf("%v <-> %v", RefineSourceToShow(realSrc, realDst.Addr()), dialTarget)
	}

	return nil
}

func (c *ControlPlane) shouldPenalizeUdpEndpointWriteError(err error) bool {
	return err != nil && !errors.IsUDPEndpointNormalClose(err)
}

func lookupUdpEndpointForFlow(flowDecision UdpFlowDecision, routeScope udpEndpointRouteScope, forceSymmetric bool, realDst netip.AddrPort, identified bool) (UdpEndpointKey, *UdpEndpoint, bool) {
	return lookupUdpEndpointForFlowWithPrefetch(flowDecision, routeScope, forceSymmetric, realDst, identified, nil, UdpEndpointKey{}, false)
}

func lookupUdpEndpointForFlowWithPrefetch(flowDecision UdpFlowDecision, routeScope udpEndpointRouteScope, forceSymmetric bool, realDst netip.AddrPort, identified bool, prefetched *UdpEndpoint, prefetchKey UdpEndpointKey, prefetchOK bool) (UdpEndpointKey, *UdpEndpoint, bool) {
	recoveryKey := flowDecision.SymmetricNatEndpointKeyWithScope(routeScope)
	if owner, has := DefaultUdpEndpointPool.rebuildLookup(recoveryKey); has {
		return recoveryKey, owner, owner != nil
	}
	// Reuse ingress prefetch and repeated probes without skipping the local
	// destination-scoped precedence required for off-port QUIC.
	var keys [3]UdpEndpointKey
	var values [3]*UdpEndpoint
	var hits [3]bool
	count := 0
	get := func(key UdpEndpointKey) (*UdpEndpoint, bool) {
		if prefetchOK && key == prefetchKey && prefetched != nil && !prefetched.dead.Load() {
			return prefetched, true
		}
		for i := 0; i < count; i++ {
			if keys[i] == key {
				return values[i], hits[i]
			}
		}
		value, ok := DefaultUdpEndpointPool.Get(key)
		if count < len(keys) {
			keys[count], values[count], hits[count] = key, value, ok
			count++
		}
		return value, ok
	}

	keyDecision := flowDecision.withIdentifiedQuic(identified)
	ueKey := keyDecision.EndpointKeyForInitialLookupWithScope(routeScope, forceSymmetric)
	ue, ok := get(ueKey)

	if !forceSymmetric {
		symmetricKey := flowDecision.SymmetricNatEndpointKeyWithScope(routeScope)
		if candidate, exists := get(symmetricKey); exists {
			// Dest-scoped sessions win over a pre-existing full-cone mapping
			// for the same client socket. Off-port QUIC 1-RTT otherwise sticks
			// to src-only lookup and migrates the QUIC association.
			// The key already pins destination, so do not require DialTarget to
			// equal the raw IP: sniffed sessions store a domain there.
			ueKey = symmetricKey
			ue = candidate
			ok = true
		} else if !ok && ueKey.Dst.Port() != 0 {
			srcOnlyKey := flowDecision.FullConeNatEndpointKeyWithScope(routeScope)
			if srcOnlyKey != ueKey {
				if candidate, exists := get(srcOnlyKey); exists &&
					candidate.DialTarget == realDst.String() {
					ueKey = srcOnlyKey
					ue = candidate
					ok = true
				}
			}
		}
	}
	if !ok {
		if fallbackKey, fb := keyDecision.InitialLookupFallbackKeyWithScope(routeScope, forceSymmetric); fb {
			ueKey = fallbackKey
			ue, ok = get(ueKey)
		}
	}
	return ueKey, ue, ok
}

func (c *ControlPlane) handlePkt(lConn *net.UDPConn, data []byte, src, realDst netip.AddrPort, routingResult *bpfRoutingResult, flowDecision UdpFlowDecision, skipSniffing bool) error {
	return c.handlePktWithPrefetch(lConn, data, src, realDst, routingResult, flowDecision, skipSniffing, nil, UdpEndpointKey{}, false)
}
