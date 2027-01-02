/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"fmt"
	"github.com/daeuniverse/dae/component/observation"
	"net/netip"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	commonerrors "github.com/daeuniverse/dae/common/errors"
	ob "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

type proxyDialParam struct {
	captureTrace *observation.Trace
	Outbound     consts.OutboundIndex
	Must         bool
	Domain       string
	Mac          [6]uint8
	Dscp         uint8
	ProcessName  [16]uint8
	Src          netip.AddrPort
	Dest         netip.AddrPort
	Mark         uint32
	Network      string                      // e.g. "tcp", "udp"
	Excluded     *dialer.Dialer              // Dialer to exclude in selection
	ExcludedSet  map[*dialer.Dialer]struct{} // Additional dialers excluded during TLS handshake replay
	// Inbound is the consts.InboundID of the user-space inbound the flow
	// entered through; 0 for transparent traffic.
	Inbound uint32
	// NameOnly marks a flow routed by Domain alone: Dest holds the placeholder
	// address and the real one is resolved only if routing or a direct dial
	// needs it. See inbound_nameonly.go.
	NameOnly bool
	// IdentifiedQuic is set by the UDP GetDialOption path. TCP leaves it false.
	IdentifiedQuic     bool
	ResolveDNSRecovery *resolveDNSRecovery
}

type proxyDialResult struct {
	ResolveDNSPinned   bool
	ResolveDNSRestored bool
	PassiveReplyPin    bool
	ResolveDNSPinKey   string
	OutboundIndex      consts.OutboundIndex
	Outbound           *ob.DialerGroup
	Dialer             *dialer.Dialer
	DialTarget         string
	Network            string
	Mark               uint32
	Must               bool
	RuleMatchIndex     uint16
	Rule               *RoutingRuleMeta
	SniffedDomain      string
	// StickySite is the fallback/url_test pin key. It may be a dest IP when
	// the flow has no sniffed name; it must not replace SniffedDomain.
	StickySite string
	IsDialIp   bool
	// PinnedFakeIPRealDest is set when FakeIP rematch replaced the dest with
	// a resolved real IP for direct (or a direct leaf). UDP must keep that
	// IP; rewriting it to domain:port would let the system resolver bounce
	// back into the FakeIP pool.
	PinnedFakeIPRealDest    bool
	OrigNetworkType         string
	SelectionNetworkType    string
	OrigNetworkTypeObj      *dialer.NetworkType
	SelectionNetworkTypeObj *dialer.NetworkType
	AdmissionNetworkTypeObj *dialer.NetworkType
	// SelectPath is the nested member and sticky tables used by this Select.
	// Slow-handshake and established-flow snapshots must keep this token.
	SelectPath ob.SelectPath
	Quality    *ob.QualityFlow
}

func shouldForceMarkUnavailableOnProxyDialError(err error) bool {
	if err == nil {
		return false
	}
	return commonerrors.IsNetworkUnreachable(err) || commonerrors.IsAddressNotSuitable(err)
}

func notifyProxyDialerHealthCheck(d *dialer.Dialer, l4proto consts.L4ProtoStr, err error) {
	if d == nil || err == nil {
		return
	}
	if commonerrors.IsCanceledOrClosed(err) || !isProxyBackedDialer(d) {
		return
	}
	if l4proto == consts.L4ProtoStr_UDP {
		d.NotifyCheckDnsUdp()
		return
	}
	d.NotifyCheckTcp()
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

func endpointNetworkTypeForSelection(requestedNetworkType *dialer.NetworkType, admissionNetworkType *dialer.NetworkType) *dialer.NetworkType {
	if requestedNetworkType == nil {
		return nil
	}
	endpointType := *requestedNetworkType
	if admissionNetworkType != nil && admissionNetworkType.IpVersion != "" {
		endpointType.IpVersion = admissionNetworkType.IpVersion
	}
	if endpointType.L4Proto == consts.L4ProtoStr_UDP {
		endpointType.IsDns = false
		endpointType.UdpHealthDomain = dialer.UdpHealthDomainData
	}
	return &endpointType
}

func (c *ControlPlane) chooseProxyDialer(ctx context.Context, p *proxyDialParam) (*proxyDialResult, error) {
	outboundIndex := p.Outbound
	domain := p.Domain
	src := p.Src
	dst := p.Dest
	mark := p.Mark
	must := p.Must
	crossFamily := c.udpCrossFamilyForDestination(dst)

	if c.udpCrossFamily != nil {
		real, alias, err := c.udpCrossFamily.decode(dst)
		if err != nil {
			return nil, err
		}
		if alias {
			if p.Network != "udp" {
				return nil, fmt.Errorf("UDP peer aliases cannot be used for %s", p.Network)
			}
			dst = real
			outboundIndex = consts.OutboundControlPlaneRouting
		}
	}
	domain, err := c.resolveFakeIPDomain(domain, dst.Addr())
	if err != nil {
		return nil, err
	}

	nameOnly := p.nameOnlyPending(dst)
	// A name-only flow is routed like a FakeIP one: by name, resolving the
	// real address only on demand.
	fakeDest := c.destIsFakeIP(dst.Addr()) || nameOnly
	realIPFor := c.realIPForFakeIPRoute
	if nameOnly {
		realIPFor = c.realIPForNameOnly
	}
	stickySite := stickySelectHost(domain, dst.Addr(), fakeDest)
	if fakeDest {
		// Kernel tproxy always marks FakeIP as 0xFD, but a stale conn_state
		// DIRECT/group result must not skip name-based reroute.
		outboundIndex = consts.OutboundControlPlaneRouting
	}

	dialTarget, shouldReroute, dialIp := c.ChooseDialTarget(outboundIndex, dst, domain)
	if shouldReroute {
		outboundIndex = consts.OutboundControlPlaneRouting
	}

	pinnedFakeIPRealDest := false
	matchIdx := UnknownRuleMatchIndex
	if outboundIndex == consts.OutboundControlPlaneRouting {
		routingResult := &bpfRoutingResult{
			Mark:     mark,
			Mac:      p.Mac,
			Outbound: uint8(p.Outbound),
			Pname:    p.ProcessName,
			Dscp:     p.Dscp,
		}
		var newMark uint32
		var realIP netip.Addr
		proto := consts.L4ProtoType_TCP
		if p.Network == "udp" {
			proto = consts.L4ProtoType_UDP
		}
		if fakeDest {
			outboundIndex, newMark, must, realIP, matchIdx, err = c.routeFakeIPInboundWithRule(ctx, p.Inbound, src, dst, domain, proto, routingResult, realIPFor)
			if err != nil {
				return nil, err
			}
		} else if outboundIndex, newMark, must, matchIdx, err = c.RouteInboundWithRule(
			p.Inbound,
			src,
			dst,
			domain,
			proto,
			routingResult,
		); err != nil {
			return nil, err
		}
		mark = newMark
		// Reset dialTarget. A name-only flow dials by name unless the address
		// is pinned below; ChooseDialTarget would probe DNS for an unknown name.
		if nameOnly {
			dialTarget, dialIp = nameOnlyDialTarget(domain, dst.Port()), false
		} else {
			dialTarget, _, dialIp = c.ChooseDialTarget(outboundIndex, dst, domain)
		}
		if fakeDest && realIP.IsValid() && c.fakeIPShouldPinRealDest(outboundIndex) {
			dst = netip.AddrPortFrom(realIP, dst.Port())
			dialTarget = dst.String()
			dialIp = true
			pinnedFakeIPRealDest = true
		}
		c.log.Tracef("outbound rerouted: %v => %v",
			consts.OutboundControlPlaneRouting.String(),
			outboundIndex.String(),
		)
	}
	if matchIdx == UnknownRuleMatchIndex && c.routingMatcher != nil {
		// Option A attribution for kernel-routed flows: read-only userspace rule lookup
		// without changing kernel-chosen outbound/mark/must. Only accept an attribution
		// whose rule outbound matches the kernel-chosen outboundIndex.
		proto := consts.L4ProtoType_TCP
		if p.Network == "udp" {
			proto = consts.L4ProtoType_UDP
		}
		var mac16 [16]uint8
		copy(mac16[10:], p.Mac[:])
		ipVersion := consts.IpVersion_6
		if dst.Addr().Is4() || dst.Addr().Is4In6() {
			ipVersion = consts.IpVersion_4
		}
		lookupRuleForOutbound := func(lookupDomain string) (uint16, bool) {
			attrOutbound, _, _, attrIdx, attrErr := c.routingMatcher.MatchInboundWithRule(
				p.Inbound,
				src.Addr().As16(),
				dst.Addr().As16(),
				src.Port(),
				dst.Port(),
				ipVersion,
				proto,
				lookupDomain,
				p.ProcessName,
				p.Dscp,
				mac16,
			)
			if attrErr == nil && attrOutbound != consts.OutboundControlPlaneRouting && attrOutbound == outboundIndex {
				return attrIdx, true
			}
			return UnknownRuleMatchIndex, false
		}
		if attrIdx, ok := lookupRuleForOutbound(domain); ok {
			matchIdx = attrIdx
		} else if domain != "" {
			if attrIdx, ok := lookupRuleForOutbound(""); ok {
				matchIdx = attrIdx
			}
		}
	}
	ruleMeta := c.routingMatcher.RuleMetaForMatchIndex(matchIdx)

	if err := c.guardFakeIPOutbound(outboundIndex, dst.Addr()); err != nil {
		return nil, err
	}
	dialTarget, dialIp, err = c.rewriteFakeIPDialTarget(domain, dst, dialTarget, dialIp)
	if err != nil {
		return nil, err
	}

	if mark == 0 {
		mark = c.soMarkFromDae
	}

	if int(outboundIndex) >= len(c.outbounds) {
		if len(c.outbounds) == int(consts.OutboundUserDefinedMin) {
			return nil, fmt.Errorf("traffic was dropped due to no-load configuration")
		}
		return nil, fmt.Errorf("outbound id from bpf is out of range: %v not in [0, %v]", outboundIndex, len(c.outbounds)-1)
	}

	outbound := c.outbounds[outboundIndex]
	networkType := &dialer.NetworkType{
		L4Proto:         consts.L4ProtoStr(p.Network),
		IpVersion:       consts.IpVersionFromAddr(dst.Addr()),
		IsDns:           false,
		UdpHealthDomain: dialer.UdpHealthDomainData,
	}

	// Without peer mapping, retain the client-family selection for UDP replies.
	// With cross-family forwarding, selection may follow the real destination;
	// the direct socket is dual-stack and replies restore the client family.
	// FakeIP direct pin uses the resolved real family so ipversion() and the
	// WAN dest follow the real A/AAAA, not the client's FakeIP v4 socket.
	selectionNetworkType := networkType
	if p.Network == "udp" && !pinnedFakeIPRealDest && crossFamily == nil {
		if clientIpVersion := consts.IpVersionFromAddr(src.Addr()); clientIpVersion != networkType.IpVersion {
			selectionNetworkType = &dialer.NetworkType{
				L4Proto:         networkType.L4Proto,
				IpVersion:       clientIpVersion,
				IsDns:           false,
				UdpHealthDomain: dialer.UdpHealthDomainData,
			}
		}
	}

	strictIpVersion := dialIp
	d, _, admissionNetworkType, selectPath, qualityFlow, err := outbound.SelectWithSkipQuality(selectionNetworkType, strictIpVersion, p.Excluded, p.ExcludedSet, stickySite)
	if err == ob.ErrNoAliveDialer {
		// Fallback for UDP/TCP: if selection failed (probably due to health check fail),
		// try the other IP version if strictIpVersion is not absolutely required by domain routing.
		altType := alternateNetworkType(selectionNetworkType)
		d, _, admissionNetworkType, selectPath, qualityFlow, err = outbound.SelectWithSkipQuality(altType, false, p.Excluded, p.ExcludedSet, stickySite)
		if err == nil {
			selectionNetworkType = altType
		}
	}

	if err != nil {
		return &proxyDialResult{
			OutboundIndex:           outboundIndex,
			Outbound:                outbound,
			Must:                    must,
			RuleMatchIndex:          matchIdx,
			Rule:                    ruleMeta,
			IsDialIp:                strictIpVersion,
			OrigNetworkType:         networkType.StringWithoutDns(),
			SelectionNetworkType:    selectionNetworkType.StringWithoutDns(),
			OrigNetworkTypeObj:      networkType,
			SelectionNetworkTypeObj: selectionNetworkType,
			AdmissionNetworkTypeObj: admissionNetworkType,
		}, fmt.Errorf("select dialer from group %v (orig:%v sel:%v src:%v): %w",
			outbound.Name,
			networkType.StringWithoutDns(),
			selectionNetworkType.StringWithoutDns(),
			p.Src.String(),
			err,
		)
	}

	selectionNetworkType = endpointNetworkTypeForSelection(selectionNetworkType, admissionNetworkType)

	res := &proxyDialResult{
		OutboundIndex: outboundIndex,
		Outbound:      outbound,
		Dialer:        d,
		DialTarget:    dialTarget,
		Network: func() string {
			if p.Network == "udp" && !(crossFamily != nil && !isProxyBackedDialer(d)) {
				return common.MagicNetworkWithIPVersion(p.Network, mark, c.mptcp, string(selectionNetworkType.IpVersion))
			}
			return common.MagicNetwork(p.Network, mark, c.mptcp)
		}(),
		SniffedDomain:           domain,
		StickySite:              stickySite,
		Mark:                    mark,
		Must:                    must,
		RuleMatchIndex:          matchIdx,
		Rule:                    ruleMeta,
		IsDialIp:                strictIpVersion,
		PinnedFakeIPRealDest:    pinnedFakeIPRealDest,
		OrigNetworkType:         networkType.StringWithoutDns(),
		SelectionNetworkType:    selectionNetworkType.StringWithoutDns(),
		OrigNetworkTypeObj:      networkType,
		SelectionNetworkTypeObj: selectionNetworkType,
		AdmissionNetworkTypeObj: admissionNetworkType,
		SelectPath:              selectPath,
		Quality:                 qualityFlow,
	}
	// Reject identified QUIC before resolve_dns. A failing lookup must not
	// hide REJECT-NO-DROP behind a DNS error (no ICMP, client waits out the
	// handshake instead of falling back to HTTP/2).
	if p.IdentifiedQuic && c.shouldRejectProxiedQuic(d, true) {
		return res, ErrQuicAdministrativelyProhibited
	}
	// Routing uses the name; a selected direct leaf uses the actual destination.
	// Explicit resolve_dns keeps its existing override semantics.
	if isDirectResolveDNSDial(res) && !res.Dialer.ResolveDNS().IsValid() {
		if c.destIsFakeIP(dst.Addr()) || p.nameOnlyPending(dst) {
			real, err := realIPFor(ctx, domain, dst.Addr())
			if err != nil {
				return res, err
			}
			dst = netip.AddrPortFrom(real, dst.Port())
			res.PinnedFakeIPRealDest = true
		}
		res.DialTarget, res.IsDialIp = dst.String(), true
		if p.Network == "udp" {
			c.pinProxyResolveDNSTarget(res, dst.Addr(), dst.Port())
		} else if nt := res.SelectionNetworkTypeObj; nt != nil && nt.IpVersion != consts.IpVersionFromAddr(dst.Addr()) {
			realType := *nt
			realType.IpVersion = consts.IpVersionFromAddr(dst.Addr())
			res.SelectionNetworkTypeObj = &realType
			res.SelectionNetworkType = realType.StringWithoutDns()
		}
	}
	if !c.inheritResolveDNSTarget(p, res) {
		if err := c.applyProxyResolveDNS(ctx, p, res); err != nil {
			return res, err
		}
	}
	if p.Network == "tcp" && p.Dest.Port() == 443 && res.Dialer != nil && res.Dialer.ResolveDNS().IsValid() {
		preferV6 := resolveDNSPreferV6(res.Dialer, p.Dest.Addr())
		c.prefetchProxyResolveDNSForResult(res, domain, preferV6)
	}
	if err := c.ensureUdpDialTargetIP(ctx, p, res); err != nil {
		return res, err
	}
	if err := guardNameOnlyDialTarget(p, res); err != nil {
		return res, err
	}
	return res, nil
}

func (c *ControlPlane) routeDial(ctx context.Context, p *proxyDialParam) (netproxy.Conn, *proxyDialResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Selection, resolution and actual failure retries consume one budget.
	// This context ends when dialing returns, never as a relay lifetime timer.
	ctx, cancel := context.WithTimeout(ctx, consts.DefaultDialTimeout)
	defer cancel()
	var lastRes *proxyDialResult
	var lastErr error
	for attempt := range 2 {
		var captureSelectStart time.Time
		if p.captureTrace != nil {
			captureSelectStart = time.Now()
		}
		res, err := c.chooseProxyDialer(ctx, p)
		c.captureStage(p, res, "selection_resolution", captureSelectStart, err)
		if err != nil {
			if res != nil {
				res.Quality.Abandon()
				res.SelectPath.RecoveryAbandon()
			}
			return nil, res, err
		}
		lastRes = res

		start := time.Now()
		conn, err := res.Outbound.DialContextWithSelected(ctx, res.Dialer, res.Network, res.DialTarget)
		handshake := time.Since(start)
		c.captureStage(p, res, "dial", start, err)
		if err == nil {
			// A slow but successful connection is already usable. Record its
			// quality for future selections without discarding this handshake.
			res.Dialer.ObserveHandshake(res.SelectionNetworkTypeObj, handshake)
			return conn, res, nil
		}
		lastErr = err
		canceled := commonerrors.IsCanceledOrClosed(err) || (errors.Is(err, context.Canceled) && ctx.Err() != nil)
		if canceled {
			res.SelectPath.RecoveryAbandon()
			res.Quality.Abandon()
		} else {
			res.SelectPath.RecoveryFail("dial_failed")
			res.Quality.Fail()
			if res.Outbound != nil {
				res.Outbound.FailSitePath(siteFailDomain(res, p.Domain), res.Dialer, res.SelectPath)
			}
		}
		if attempt > 0 || !shouldForceMarkUnavailableOnProxyDialError(err) {
			l4proto := consts.L4ProtoStr(p.Network)
			if res.SelectionNetworkTypeObj != nil {
				l4proto = res.SelectionNetworkTypeObj.L4Proto
			}
			notifyProxyDialerHealthCheck(res.Dialer, l4proto, err)
			return nil, res, err
		}
		if res.SelectionNetworkTypeObj != nil {
			res.Dialer.ReportUnavailableForced(
				res.SelectionNetworkTypeObj,
				fmt.Errorf("proxy dial failed: %w", err),
			)
		}
	}
	return nil, lastRes, lastErr
}

// stickySelectHost prefers a sniffed domain. When the flow is IP-only (no
// SNI / FakeIP name), the destination unicast IP becomes the sticky subject so
// fallback/url_test can pin the same node for that address.
func stickySelectHost(domain string, dst netip.Addr, fakeIP bool) string {
	if ob.SiteKey(domain) != "" {
		return domain
	}
	if fakeIP || !dst.IsValid() {
		return domain
	}
	if key := ob.SiteKey(dst.Unmap().String()); key != "" {
		return key
	}
	return domain
}

func siteFailDomain(res *proxyDialResult, domain string) string {
	if res != nil {
		if res.StickySite != "" {
			return res.StickySite
		}
		if res.SniffedDomain != "" {
			return res.SniffedDomain
		}
	}
	return domain
}

func pinSiteSubject(sticky, sniffed string) string {
	if sticky != "" {
		return sticky
	}
	return sniffed
}
