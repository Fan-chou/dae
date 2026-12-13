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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

// resolveIPViaDialer is an optional test hook overriding resolve_dns UDP lookups.
// Production traffic routes through pooledResolveDNSLookup / netutils.ResolveNetipTTL.
var resolveIPViaDialer func(ctx context.Context, d netproxy.Dialer, dns netip.AddrPort, host string, typ uint16, network string) ([]netip.Addr, time.Duration, error)

type pooledResolveDNSLookup interface {
	ResolveDNSLookup(ctx context.Context, dns netip.AddrPort, host string, typ uint16, network string) ([]netip.Addr, time.Duration, bool, error)
}

func (c *ControlPlane) destIsFakeIP(addr netip.Addr) bool {
	store := c.fakeIPStore()
	return store != nil && store.Contains(addr)
}

// fakeIPDialSkipResolve reports whether a decisive FakeIP match can dial
// without looking up the real dest IP. Block and a user group whose current
// leaf is a proxy node only need the name. Builtin direct and a group that
// currently selects a direct leaf still need a real address (system resolve
// of domain:port can bounce back into the FakeIP pool).
func fakeIPDialSkipResolve(m *RoutingMatcher, outbound consts.OutboundIndex) bool {
	if outbound == consts.OutboundBlock {
		return true
	}
	return m.fakeIPOutboundIsProxy(outbound)
}

func (c *ControlPlane) fakeIPShouldPinRealDest(outbound consts.OutboundIndex) bool {
	if outbound == consts.OutboundDirect {
		return true
	}
	if outbound.IsReserved() {
		return false
	}
	if c == nil || c.routingMatcher == nil {
		return false
	}
	return !c.routingMatcher.fakeIPOutboundIsProxy(outbound)
}

func (c *ControlPlane) routeFakeIP(
	ctx context.Context,
	src, dst netip.AddrPort,
	domain string,
	l4proto consts.L4ProtoType,
	routingResult *bpfRoutingResult,
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, realIP netip.Addr, err error) {
	return c.routeFakeIPInbound(ctx, 0, src, dst, domain, l4proto, routingResult, c.realIPForFakeIPRoute)
}

// routeFakeIPInbound is routeFakeIP for a flow that entered through the
// inbound with the given consts.InboundID (0 for transparent traffic).
func (c *ControlPlane) routeFakeIPInbound(
	ctx context.Context,
	inbound uint32,
	src, dst netip.AddrPort,
	domain string,
	l4proto consts.L4ProtoType,
	routingResult *bpfRoutingResult,
	realIPFor func(context.Context, string, netip.Addr) (netip.Addr, error),
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, realIP netip.Addr, err error) {
	outboundIndex, mark, must, realIP, _, err = c.routeFakeIPInboundWithRule(ctx, inbound, src, dst, domain, l4proto, routingResult, realIPFor)
	return
}

func (c *ControlPlane) routeFakeIPInboundWithRule(
	ctx context.Context,
	inbound uint32,
	src, dst netip.AddrPort,
	domain string,
	l4proto consts.L4ProtoType,
	routingResult *bpfRoutingResult,
	realIPFor func(context.Context, string, netip.Addr) (netip.Addr, error),
) (outboundIndex consts.OutboundIndex, mark uint32, must bool, realIP netip.Addr, matchIndex uint16, err error) {
	if c == nil || c.routingMatcher == nil {
		return 0, 0, false, netip.Addr{}, UnknownRuleMatchIndex, fmt.Errorf("nil routing matcher")
	}
	if routingResult == nil {
		routingResult = &bpfRoutingResult{}
	}
	var ipVersion consts.IpVersionType
	if dst.Addr().Is4() || dst.Addr().Is4In6() {
		ipVersion = consts.IpVersion_4
	} else {
		ipVersion = consts.IpVersion_6
	}
	var mac16 [16]uint8
	copy(mac16[10:], routingResult.Mac[:])
	bSrc := src.Addr().As16()
	bDst := dst.Addr().As16()

	if len(c.routingMatcher.orderedRules) > 0 {
		facts, factErr := c.routingMatcher.newFacts(bSrc, bDst, src.Port(), dst.Port(), ipVersion, l4proto, domain, routingResult.Pname, routingResult.Dscp, mac16)
		if factErr != nil {
			return 0, 0, false, netip.Addr{}, UnknownRuleMatchIndex, factErr
		}
		facts.inbound = inbound
		attempted := false
		var resolved netip.Addr
		var resolveErr error
		lookup := func() (netip.Addr, error) {
			if !attempted {
				attempted = true
				resolved, resolveErr = realIPFor(ctx, domain, dst.Addr())
			}
			return resolved, resolveErr
		}
		out, routeMark, routeMust, real, idx, routeErr := c.routingMatcher.matchOrderedFakeIPWithRule(facts, lookup)
		if routeErr != nil {
			return 0, 0, false, netip.Addr{}, UnknownRuleMatchIndex, routeErr
		}
		if !real.IsValid() && !fakeIPDialSkipResolve(c.routingMatcher, out) {
			real, routeErr = lookup()
		}
		return out, routeMark, routeMust, real, idx, routeErr
	}
	outboundIndex, mark, must, needsDestIP, matchIndex, err := c.routingMatcher.MatchDeferringDestIPInboundWithRule(
		inbound,
		bSrc,
		bDst,
		src.Port(),
		dst.Port(),
		ipVersion,
		l4proto,
		domain,
		routingResult.Pname,
		routingResult.Dscp,
		mac16,
	)
	if err != nil {
		return 0, 0, false, netip.Addr{}, UnknownRuleMatchIndex, err
	}
	if !needsDestIP && fakeIPDialSkipResolve(c.routingMatcher, outboundIndex) {
		return outboundIndex, mark, must, netip.Addr{}, matchIndex, nil
	}
	realIP, realErr := realIPFor(ctx, domain, dst.Addr())
	if realErr != nil {
		return 0, 0, false, netip.Addr{}, UnknownRuleMatchIndex, realErr
	}
	outboundIndex, mark, must, matchIndex, err = c.RouteInboundWithRule(inbound, src, netip.AddrPortFrom(realIP, dst.Port()), domain, l4proto, routingResult)
	return outboundIndex, mark, must, realIP, matchIndex, err
}

// realIPForFakeIPRoute looks up the on-wire destination for FakeIP rematch.
// DnsCache keeps the real A/AAAA; the client dest (28.x / 198.18) must not
// feed geoip/ip(). Cache miss re-resolves; still missing is a hard error.
func (c *ControlPlane) realIPForFakeIPRoute(ctx context.Context, domain string, fake netip.Addr) (netip.Addr, error) {
	if domain == "" {
		return netip.Addr{}, unnamedFakeIPError(fake)
	}
	preferV6 := fake.Is6() && !fake.Is4In6()
	if ip := c.realIPFromDnsCache(domain, preferV6); ip.IsValid() {
		return ip, nil
	}
	dns := c.ActiveDnsController()
	if dns == nil {
		return netip.Addr{}, fmt.Errorf("no real IP for FakeIP %s (%s)", fake, domain)
	}
	// Re-resolve only when DNS routing is live. Unit tests seed DnsCache
	// without a resolver; a missing real RR is then a hard error.
	if rt := dns.runtime(); rt != nil && rt.routing != nil {
		qtypes := [2]uint16{dnsmessage.TypeA, dnsmessage.TypeAAAA}
		if preferV6 {
			qtypes[0], qtypes[1] = dnsmessage.TypeAAAA, dnsmessage.TypeA
		}
		var lastErr error
		for _, qtype := range qtypes {
			ips, err := dns.ensureRealAnswers(ctx, domain, qtype)
			if err != nil {
				lastErr = err
				continue
			}
			if ip, err := pickResolvedDialIP(ips, preferV6, c.fakeIPStore()); err == nil {
				return ip, nil
			}
			if ip := c.realIPFromDnsCache(domain, preferV6); ip.IsValid() {
				return ip, nil
			}
		}
		if lastErr != nil {
			return netip.Addr{}, fmt.Errorf("no real IP for FakeIP %s (%s): %w", fake, domain, lastErr)
		}
	}
	return netip.Addr{}, fmt.Errorf("no real IP for FakeIP %s (%s)", fake, domain)
}

func (c *ControlPlane) realIPFromDnsCache(domain string, preferV6 bool) netip.Addr {
	dns := c.ActiveDnsController()
	if dns == nil || domain == "" {
		return netip.Addr{}
	}
	qtypes := [2]uint16{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if preferV6 {
		qtypes[0], qtypes[1] = dnsmessage.TypeAAAA, dnsmessage.TypeA
	}
	var addrs []netip.Addr
	for _, qtype := range qtypes {
		addrs = append(addrs, dns.freshAnswerIPs(domain, qtype)...)
	}
	ip, err := pickResolvedDialIP(addrs, preferV6, c.fakeIPStore())
	if err != nil {
		return netip.Addr{}
	}
	return ip
}

func ipsFromAnswers(answers []dnsmessage.RR) []netip.Addr {
	var addrs []netip.Addr
	for _, rr := range answers {
		ip, ok := dnsAnswerIP(rr)
		if !ok {
			continue
		}
		addrs = append(addrs, ip)
	}
	return addrs
}

func (c *ControlPlane) resolveFakeIPDomain(domain string, dst netip.Addr) (string, error) {
	store := c.fakeIPStore()
	if store == nil || !store.Contains(dst) {
		return domain, nil
	}
	if domain != "" {
		if _, err := netip.ParseAddr(strings.Trim(domain, "[]")); err == nil {
			domain = ""
		}
	}
	if domain != "" {
		return strings.TrimSuffix(domain, "."), nil
	}
	name, ok := store.LookBack(dst)
	if !ok {
		return "", unnamedFakeIPError(dst)
	}
	return strings.TrimSuffix(name, "."), nil
}

// fakeIPStoreFor keeps the store with a FakeIP flow's dial option so recovery
// can lease the original mapping without consulting the live generation.
func fakeIPStoreFor(fake bool, c *ControlPlane) *FakeIPStore {
	if !fake {
		return nil
	}
	return c.fakeIPStore()
}

func (c *ControlPlane) guardFakeIPOutbound(outbound consts.OutboundIndex, dst netip.Addr) error {
	store := c.fakeIPStore()
	if store == nil || !store.Contains(dst) {
		return nil
	}
	if outbound == consts.OutboundDirect {
		return fmt.Errorf("refusing FakeIP %s via direct; waiting for client TTL", dst)
	}
	return nil
}

func (c *ControlPlane) rewriteFakeIPDialTarget(domain string, dst netip.AddrPort, dialTarget string, dialIp bool) (string, bool, error) {
	store := c.fakeIPStore()
	if store == nil {
		return dialTarget, dialIp, nil
	}
	fakeDest := store.Contains(dst.Addr())
	fakeTarget := false
	if addr, err := parseDialTargetIP(dialTarget); err == nil && store.Contains(addr) {
		fakeTarget = true
	}
	if !fakeDest && !fakeTarget {
		return dialTarget, dialIp, nil
	}
	if domain == "" {
		return "", false, unnamedFakeIPError(dst.Addr())
	}
	return net.JoinHostPort(domain, strconv.Itoa(int(dst.Port()))), false, nil
}

func udpDialTarget(selected, pinned string) string {
	if selected != "" {
		return selected
	}
	return pinned
}

// ensureUdpDialTargetIP makes UDP DialTarget something the leaf can send.
//
// resolve_dns: applyProxyResolveDNS already pinned an IP (and its cache);
// leave that IP alone.
// No resolve_dns: direct keeps the real IP; proxies pass domain:port (Hy2/TUIC accept
// host:port on the wire). No name: pass the packet dest IP. FakeIP 28.x
// is never dialed — rewriteFakeIPDialTarget must have produced a domain.
func (c *ControlPlane) ensureUdpDialTargetIP(ctx context.Context, p *proxyDialParam, res *proxyDialResult) error {
	if res == nil || p == nil || p.Network != "udp" {
		return nil
	}
	if res.ResolveDNSPinned || udpDialTargetPinnedByResolveDNS(res) {
		return nil
	}
	dest := p.Dest.Addr()
	fake := dest.IsValid() && (c.destIsFakeIP(dest) || p.NameOnly && dest.IsUnspecified())
	domain := udpDialDomain(res)
	// FakeIP direct pin: keep the resolved real IP. Rewriting to domain:port
	// would let a direct leaf resolve via the system and bounce into 28.x.
	if res.PinnedFakeIPRealDest || isDirectResolveDNSDial(res) {
		if _, err := parseDialTargetIP(res.DialTarget); err == nil {
			return nil
		}
	}
	if domain != "" {
		c.setUdpDialTargetDomain(res, domain, p.Dest.Port())
		return nil
	}
	if _, err := parseDialTargetIP(res.DialTarget); err == nil {
		return nil
	}
	if dest.IsValid() && !fake {
		c.pinProxyResolveDNSTarget(res, dest, p.Dest.Port())
		return nil
	}
	return fmt.Errorf("udp dial target is not an IP: %s", res.DialTarget)
}

func (c *ControlPlane) setUdpDialTargetDomain(res *proxyDialResult, domain string, port uint16) {
	if res == nil || domain == "" {
		return
	}
	res.DialTarget = net.JoinHostPort(domain, strconv.Itoa(int(port)))
	res.IsDialIp = false
}

func udpDialDomain(res *proxyDialResult) string {
	if res == nil {
		return ""
	}
	domain := strings.TrimSuffix(res.SniffedDomain, ".")
	if domain == "" || isIPLikeDomain(domain) {
		if host, _, err := net.SplitHostPort(res.DialTarget); err == nil {
			domain = host
		}
	}
	if domain == "" || isIPLikeDomain(domain) {
		return ""
	}
	return domain
}

func udpDialTargetPinnedByResolveDNS(res *proxyDialResult) bool {
	if res == nil || res.Dialer == nil || !res.Dialer.ResolveDNS().IsValid() {
		return false
	}
	_, err := parseDialTargetIP(res.DialTarget)
	return err == nil
}

func parseDialTargetIP(target string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr, nil
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(host)
}

const resolveDNSPinCacheMax = 4096

var (
	errResolveDNSNoRealIP = stderrors.New("no real IP")
	errResolveDNSNegative = stderrors.New("negative DNS answer")
)

type resolveDNSMetrics struct {
	hits             atomic.Uint64
	staleHits        atomic.Uint64
	misses           atomic.Uint64
	negativeHits     atomic.Uint64
	prefetchStarted  atomic.Uint64
	prefetchConsumed atomic.Uint64
	timeouts         atomic.Uint64
	failures         atomic.Uint64
	failOpen         atomic.Uint64
	passivePins      atomic.Uint64
	pooledDials      atomic.Uint64
	pooledReuses     atomic.Uint64
}

const (
	resolveDNSSpeculativeCooldown    = 30 * time.Minute
	resolveDNSSpeculativeCooldownMax = 2048
	resolveDNSHotRenewMinWindow      = 15 * time.Second
)

type proxyResolveDNSPin struct {
	ip          netip.Addr
	expires     time.Time
	staleUntil  time.Time
	freshTTL    time.Duration
	refreshing  bool
	speculative bool
	negative    bool
}

type proxyResolveDNSPinCache struct {
	mu               sync.Mutex
	entries          map[string]proxyResolveDNSPin
	sf               singleflight.Group
	background       map[string]bool
	backgroundNodes  map[*dialer.Dialer]int
	prefetchCooldown map[string]time.Time
	metrics          resolveDNSMetrics
}

func proxyResolveDNSPinKey(d *dialer.Dialer, dns netip.AddrPort, domain string, preferV6 bool) string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	fam := byte('4')
	if preferV6 {
		fam = '6'
	}
	return fmt.Sprintf("%p\x00%s\x00%s\x00%c", d, dns.String(), domain, fam)
}

func (c *proxyResolveDNSPinCache) lookupPin(key string, now time.Time) (ip netip.Addr, stale bool, hit bool, negative bool) {
	if c == nil {
		return netip.Addr{}, false, false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		return netip.Addr{}, false, false, false
	}
	if ent.negative {
		if !now.After(ent.expires) {
			return netip.Addr{}, false, true, true
		}
		delete(c.entries, key)
		return netip.Addr{}, false, false, false
	}
	if !ent.ip.IsValid() {
		return netip.Addr{}, false, false, false
	}
	if !now.After(ent.expires) {
		return ent.ip, false, true, false
	}
	if now.After(ent.staleUntil) {
		delete(c.entries, key)
		if ent.speculative {
			c.recordSpeculativeCooldownLocked(key, now)
		}
		return netip.Addr{}, false, false, false
	}
	return ent.ip, true, true, false
}

func (c *proxyResolveDNSPinCache) recordSpeculativeCooldownLocked(key string, now time.Time) {
	if key == "" {
		return
	}
	if c.prefetchCooldown == nil {
		c.prefetchCooldown = make(map[string]time.Time)
	}
	if len(c.prefetchCooldown) >= resolveDNSSpeculativeCooldownMax {
		for k, until := range c.prefetchCooldown {
			if !now.Before(until) {
				delete(c.prefetchCooldown, k)
			}
		}
		if len(c.prefetchCooldown) >= resolveDNSSpeculativeCooldownMax {
			var oldestKey string
			var oldestUntil time.Time
			for k, until := range c.prefetchCooldown {
				if oldestKey == "" || until.Before(oldestUntil) {
					oldestKey, oldestUntil = k, until
				}
			}
			if oldestKey != "" {
				delete(c.prefetchCooldown, oldestKey)
			}
		}
	}
	c.prefetchCooldown[key] = now.Add(resolveDNSSpeculativeCooldown)
}

func (c *proxyResolveDNSPinCache) clearSpeculativeCooldown(key string) {
	if c == nil || key == "" {
		return
	}
	c.mu.Lock()
	delete(c.prefetchCooldown, key)
	c.mu.Unlock()
}

func (c *proxyResolveDNSPinCache) shouldSkipSpeculativePrefetch(key string, now time.Time) bool {
	if c == nil || key == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if until, ok := c.prefetchCooldown[key]; ok {
		if now.Before(until) {
			return true
		}
		delete(c.prefetchCooldown, key)
	}
	ent, ok := c.entries[key]
	if !ok {
		return false
	}
	if ent.negative {
		if !now.After(ent.expires) {
			return true
		}
		delete(c.entries, key)
		return false
	}
	if !ent.ip.IsValid() {
		return false
	}
	if !now.After(ent.expires) {
		return true
	}
	// An expired speculative entry that was never consumed by UDP indicates a
	// TCP-only domain; cool it down rather than repeating speculative lookups.
	if ent.speculative {
		delete(c.entries, key)
		c.recordSpeculativeCooldownLocked(key, now)
		return true
	}
	// A consumed entry in its stale window can be refreshed on real UDP demand,
	// or still holds a valid stale IP; no need for a speculative TCP prefetch.
	if !now.After(ent.staleUntil) {
		return true
	}
	delete(c.entries, key)
	return false
}

func (c *proxyResolveDNSPinCache) needsHotRenewal(key string, now time.Time) bool {
	if c == nil || key == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok || ent.negative || ent.speculative || ent.refreshing || !ent.ip.IsValid() || ent.freshTTL <= 0 {
		return false
	}
	remaining := ent.expires.Sub(now)
	if remaining <= 0 {
		return false
	}
	window := ent.freshTTL / 5
	if window < resolveDNSHotRenewMinWindow {
		window = resolveDNSHotRenewMinWindow
	}
	if window >= ent.freshTTL {
		return false
	}
	return remaining <= window
}

func (c *proxyResolveDNSPinCache) lookupFreshOrStale(key string, now time.Time) (ip netip.Addr, stale bool, ok bool) {
	ip, stale, hit, neg := c.lookupPin(key, now)
	if !hit || neg {
		return netip.Addr{}, false, false
	}
	return ip, stale, true
}

func (c *proxyResolveDNSPinCache) tryMarkStaleRefresh(key string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok || ent.negative || ent.refreshing || !ent.ip.IsValid() {
		return false
	}
	ent.refreshing = true
	c.entries[key] = ent
	return true
}

func (c *proxyResolveDNSPinCache) clearRefreshing(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		return
	}
	ent.refreshing = false
	c.entries[key] = ent
}

func (c *proxyResolveDNSPinCache) store(key string, ip netip.Addr, now time.Time, ttl time.Duration) {
	c.storeCandidate(key, ip, now, ttl, false)
}

func (c *proxyResolveDNSPinCache) storeIfUnset(key string, ip netip.Addr, now time.Time, ttl time.Duration) {
	if c == nil || !ip.IsValid() || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]proxyResolveDNSPin)
	}
	if old, exists := c.entries[key]; exists && !old.negative && !old.speculative && old.ip.IsValid() && !now.After(old.expires) {
		return
	} else if !exists && !c.evictForInsertLocked(now, false) {
		return
	}
	fresh := clampResolveDNSPinTTL(ttl)
	c.entries[key] = proxyResolveDNSPin{
		ip:         ip,
		expires:    now.Add(fresh),
		staleUntil: now.Add(fresh + consts.ResolveDNSStaleTTL),
		freshTTL:   fresh,
	}
	delete(c.prefetchCooldown, key)
}

func (c *proxyResolveDNSPinCache) evictForInsertLocked(now time.Time, speculative bool) bool {
	if len(c.entries) < resolveDNSPinCacheMax {
		return true
	}
	for k, ent := range c.entries {
		if now.After(ent.staleUntil) {
			delete(c.entries, k)
			if ent.speculative {
				c.recordSpeculativeCooldownLocked(k, now)
			}
		}
	}
	if len(c.entries) < resolveDNSPinCacheMax {
		return true
	}
	var victim string
	var earliest time.Time
	candidateSpec := false
	for k, ent := range c.entries {
		if speculative && !ent.speculative && !now.After(ent.expires) {
			continue
		}
		if victim == "" || (ent.speculative && !candidateSpec) || (ent.speculative == candidateSpec && ent.expires.Before(earliest)) {
			victim, earliest, candidateSpec = k, ent.expires, ent.speculative
		}
	}
	if victim == "" {
		return false
	}
	if ent, ok := c.entries[victim]; ok && ent.speculative {
		c.recordSpeculativeCooldownLocked(victim, now)
	}
	delete(c.entries, victim)
	return true
}

func (c *proxyResolveDNSPinCache) storeNegative(key string, now time.Time, ttl time.Duration) {
	if c == nil || key == "" || ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]proxyResolveDNSPin)
	}
	if old, exists := c.entries[key]; exists && !old.negative && !now.After(old.staleUntil) {
		return
	}
	if _, exists := c.entries[key]; !exists && !c.evictForInsertLocked(now, false) {
		return
	}
	c.entries[key] = proxyResolveDNSPin{
		negative:   true,
		expires:    now.Add(ttl),
		staleUntil: now.Add(ttl),
	}
}

func (c *proxyResolveDNSPinCache) storeCandidate(key string, ip netip.Addr, now time.Time, ttl time.Duration, speculative bool) {
	if c == nil || !ip.IsValid() || key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]proxyResolveDNSPin)
	}
	if old, exists := c.entries[key]; exists {
		speculative = speculative && old.speculative
	} else if !c.evictForInsertLocked(now, speculative) {
		return
	}
	fresh := clampResolveDNSPinTTL(ttl)
	c.entries[key] = proxyResolveDNSPin{
		ip:          ip,
		speculative: speculative,
		expires:     now.Add(fresh),
		staleUntil:  now.Add(fresh + consts.ResolveDNSStaleTTL),
		freshTTL:    fresh,
	}
	if !speculative {
		delete(c.prefetchCooldown, key)
	}
}

func clampResolveDNSPinTTL(ttl time.Duration) time.Duration {
	if ttl < consts.ResolveDNSCacheTTLMin {
		return consts.ResolveDNSCacheTTLMin
	}
	if ttl > consts.ResolveDNSCacheTTLMax {
		return consts.ResolveDNSCacheTTLMax
	}
	return ttl
}

func (c *ControlPlane) pinProxyResolveDNSTarget(res *proxyDialResult, ip netip.Addr, port uint16) {
	res.DialTarget = netip.AddrPortFrom(ip, port).String()
	res.IsDialIp = true
	if !isDirectResolveDNSDial(res) {
		// Proxy dials reuse MagicNetwork.IPVersion for the outer hop to the
		// node (sticky IP, Shadowsocks/SOCKS base dial). The inner UDP dest
		// family is already expressed by DialTarget; rewriting Network here
		// would reconnect the proxy over the wrong family without re-selecting.
		return
	}
	ipVer := consts.IpVersionFromAddr(ip)
	mptcp := false
	if c != nil {
		mptcp = c.mptcp
	}
	if c != nil && c.udpCrossFamily != nil {
		res.Network = common.MagicNetwork("udp", res.Mark, mptcp)
	} else {
		res.Network = common.MagicNetworkWithIPVersion("udp", res.Mark, mptcp, string(ipVer))
	}
	if res.SelectionNetworkTypeObj != nil && res.SelectionNetworkTypeObj.IpVersion != ipVer {
		nt := *res.SelectionNetworkTypeObj
		nt.IpVersion = ipVer
		res.SelectionNetworkTypeObj = &nt
		res.SelectionNetworkType = nt.StringWithoutDns()
	}
}

func isDirectResolveDNSDial(res *proxyDialResult) bool {
	if res == nil {
		return false
	}
	if res.OutboundIndex == consts.OutboundDirect {
		return true
	}
	if res.Dialer != nil {
		p := res.Dialer.Property()
		return p != nil && p.Address == "" && p.Name == "direct"
	}
	return res.Outbound != nil && strings.EqualFold(res.Outbound.Name, consts.OutboundDirect.String())
}

func resolveDNSLookupNetwork(mark uint32, mptcp bool) string {
	// No IPVersion: the family would force the outer hop to the node
	// (SS/stickyip), not the resolver address. Health checks do the same.
	return common.MagicNetwork("udp", mark, mptcp)
}

func isAuthoritativeNegativeDNSResult(err error) bool {
	if err == nil {
		return false
	}
	return stderrors.Is(err, errResolveDNSNegative) ||
		stderrors.Is(err, errResolveDNSNoRealIP) ||
		netutils.IsDnsNegativeError(err)
}

func isResolveDNSTimeoutErr(err error) bool {
	return err != nil && (stderrors.Is(err, netutils.ErrResolveTimeout) || stderrors.Is(err, context.DeadlineExceeded))
}

func resolveDNSFallbackDelayForDialer(d *dialer.Dialer) time.Duration {
	if d == nil {
		return consts.ResolveDNSFallbackDelay
	}
	rtt := d.ResolveDNSReferenceRTT()
	if rtt <= 0 {
		return consts.ResolveDNSFallbackDelay
	}
	delay := rtt + 100*time.Millisecond
	if delay < consts.ResolveDNSFallbackDelay {
		return consts.ResolveDNSFallbackDelay
	}
	if delay > consts.ResolveDNSFallbackDelayMax {
		return consts.ResolveDNSFallbackDelayMax
	}
	return delay
}

func (c *ControlPlane) udpRebuildEnforceActive() bool {
	return c != nil && c.udpReplyDrought != nil && c.udpReplyDrought.policy.Enforce
}

func isPassiveReplyPinProtocol(d *dialer.Dialer) bool {
	if !isProxyBackedDialer(d) || d.PinsUDPSessionTarget() {
		return false
	}
	prop := d.Property()
	if prop == nil {
		return false
	}
	switch strings.ToLower(prop.Protocol) {
	case "shadowsocks", "shadowsocksr", "socks5":
		return true
	default:
		return false
	}
}

func (c *ControlPlane) enablePassiveReplyPinIfEligible(p *proxyDialParam, res *proxyDialResult) {
	if p == nil || res == nil || p.Inbound != 0 || c.udpRebuildEnforceActive() {
		return
	}
	if isPassiveReplyPinProtocol(res.Dialer) {
		res.PassiveReplyPin = true
	}
}

func resolveDNSPreferV6(d *dialer.Dialer, dest netip.Addr) bool {
	if d != nil {
		switch d.ResolveDNSPrefer() {
		case dialer.ResolveDNSPreferIPv4, dialer.ResolveDNSIPv4Only:
			return false
		case dialer.ResolveDNSPreferIPv6, dialer.ResolveDNSIPv6Only:
			return true
		}
	}
	return dest.Is6() && !dest.Is4In6()
}

func (c *ControlPlane) applyProxyResolveDNS(ctx context.Context, p *proxyDialParam, res *proxyDialResult) error {
	if res == nil || p == nil || p.Network != "udp" {
		return nil
	}
	domain := strings.ToLower(strings.TrimSuffix(res.SniffedDomain, "."))
	if domain == "" || isIPLikeDomain(domain) {
		return nil
	}
	if res.Dialer == nil {
		return nil
	}
	dns := res.Dialer.ResolveDNS()
	if !dns.IsValid() {
		// When resolve_dns is not explicitly configured, keep 0-RTT domain:port
		// on packet 1 and let stateless per-packet proxy protocols (SS/SSR/SOCKS5)
		// passively pin each live endpoint to its first valid reply peer IP so
		// subsequent packets skip proxy-side re-resolution without risking IP drift.
		c.enablePassiveReplyPinIfEligible(p, res)
		return nil
	}
	preferV6 := resolveDNSPreferV6(res.Dialer, p.Dest.Addr())
	key := resolveDNSResultKey(res, domain, preferV6)
	c.resolveDNSPins.clearSpeculativeCooldown(key)
	now := time.Now()
	if cachedIP, stale, hit, negative := c.resolveDNSPins.lookupPin(key, now); hit {
		if negative {
			c.resolveDNSPins.metrics.negativeHits.Add(1)
			return fmt.Errorf("resolve %s via %s: %w", domain, dns, errResolveDNSNegative)
		}
		if c.resolveDNSPins.consumeAndReport(key) {
			c.resolveDNSPins.metrics.prefetchConsumed.Add(1)
		}
		if stale {
			c.resolveDNSPins.metrics.staleHits.Add(1)
			if c.resolveDNSPins.tryMarkStaleRefresh(key) {
				if allow, halfOpen := res.Dialer.AllowResolveDNS(now); allow {
					c.refreshProxyResolveDNSResult(res, domain, preferV6, halfOpen, true, false)
				} else {
					c.resolveDNSPins.clearRefreshing(key)
				}
			}
		} else {
			c.resolveDNSPins.metrics.hits.Add(1)
			if c.resolveDNSPins.needsHotRenewal(key, now) && c.resolveDNSPins.tryMarkStaleRefresh(key) {
				if allow, halfOpen := res.Dialer.AllowResolveDNS(now); allow {
					c.refreshProxyResolveDNSResult(res, domain, preferV6, halfOpen, true, true)
				} else {
					c.resolveDNSPins.clearRefreshing(key)
				}
			}
		}
		c.pinProxyResolveDNSTarget(res, cachedIP, p.Dest.Port())
		res.ResolveDNSPinned = true
		return nil
	}

	c.resolveDNSPins.metrics.misses.Add(1)
	strictPrefer := res.Dialer.ResolveDNSPrefer().IsStrict()
	allow, halfOpen := res.Dialer.AllowResolveDNS(now)
	if !allow {
		if strictPrefer {
			return fmt.Errorf("resolve %s via %s: resolve_dns circuit open under strict %s", domain, dns, res.Dialer.ResolveDNSPrefer())
		}
		c.resolveDNSPins.metrics.failOpen.Add(1)
		res.Dialer.RecordResolveDNSFailOpen()
		if c.log != nil && res.Dialer.ShouldLogResolveDNSWarn(now, 30*time.Second) {
			dialerName := ""
			if prop := res.Dialer.Property(); prop != nil {
				dialerName = prop.Name
			}
			c.log.WithFields(logrus.Fields{
				"domain": domain,
				"dns":    dns.String(),
				"dialer": dialerName,
			}).Warn("resolve_dns circuit open; failing open to proxy-side resolution")
		}
		c.setUdpDialTargetDomain(res, domain, p.Dest.Port())
		c.enablePassiveReplyPinIfEligible(p, res)
		return nil
	}

	// Explicit resolve_dns always decides the first packet's target IP on a cold
	// miss (never bypassing the configured resolver via proxy-side DNS).
	// Health accounting and half-open probe release are bound to the actual
	// singleflight lookup lifecycle inside lookupProxyResolveDNSPinWithProbe.
	ip, _, err := c.lookupProxyResolveDNSPinWithProbe(ctx, res, domain, preferV6, halfOpen)
	if err != nil {
		if stderrors.Is(err, context.Canceled) {
			return err
		}
		if !isAuthoritativeNegativeDNSResult(err) && halfOpen && !strictPrefer {
			c.resolveDNSPins.metrics.failOpen.Add(1)
			res.Dialer.RecordResolveDNSFailOpen()
			c.setUdpDialTargetDomain(res, domain, p.Dest.Port())
			c.enablePassiveReplyPinIfEligible(p, res)
			return nil
		}
		return err
	}
	c.pinProxyResolveDNSTarget(res, ip, p.Dest.Port())
	res.ResolveDNSPinned = true
	if c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
		dialerName := ""
		if prop := res.Dialer.Property(); prop != nil {
			dialerName = prop.Name
		}
		c.log.WithFields(logrus.Fields{
			"domain": domain,
			"dns":    dns.String(),
			"dialer": dialerName,
			"target": res.DialTarget,
		}).Debug("pinned UDP dest via resolve_dns")
	}
	return nil
}

type resolveDNSFlightResult struct {
	ip             netip.Addr
	queried        bool
	healthRecorded bool
}

// executeResolveDNSLookup runs a single uncached resolve_dns lookup and records
// per-node health and circuit-breaker transitions strictly once for that query
// (never multiplied by concurrent singleflight waiters). It returns
// healthRecorded=true when RecordResolveDNSSuccess or RecordResolveDNSFailure
// ran (which also resolves any active half-open probe slot).
func (c *ControlPlane) executeResolveDNSLookup(res *proxyDialResult, domain string, preferV6 bool) (netip.Addr, time.Duration, bool, error) {
	start := time.Now()
	ip, ttl, err := c.lookupProxyResolveDNSUncached(res, domain, preferV6)
	if res == nil || res.Dialer == nil {
		return ip, ttl, false, err
	}
	if err == nil {
		res.Dialer.RecordResolveDNSSuccess(time.Since(start))
		return ip, ttl, true, nil
	}
	if stderrors.Is(err, context.Canceled) || isAuthoritativeNegativeDNSResult(err) {
		return netip.Addr{}, 0, false, err
	}
	if isResolveDNSTimeoutErr(err) {
		c.resolveDNSPins.metrics.timeouts.Add(1)
	} else {
		c.resolveDNSPins.metrics.failures.Add(1)
	}
	opened := res.Dialer.RecordResolveDNSFailure(err, time.Now())
	if opened && c.log != nil {
		dialerName := ""
		if prop := res.Dialer.Property(); prop != nil {
			dialerName = prop.Name
		}
		c.log.WithFields(logrus.Fields{
			"domain": domain,
			"dns":    res.Dialer.ResolveDNS().String(),
			"dialer": dialerName,
		}).WithError(err).Warn("resolve_dns circuit breaker opened; failing open to proxy-side resolution")
	}
	return netip.Addr{}, 0, true, err
}

func (c *ControlPlane) lookupProxyResolveDNSPin(ctx context.Context, res *proxyDialResult, domain string, preferV6 bool) (netip.Addr, error) {
	ip, _, err := c.lookupProxyResolveDNSPinWithProbe(ctx, res, domain, preferV6, false)
	return ip, err
}

func (c *ControlPlane) lookupProxyResolveDNSPinWithProbe(ctx context.Context, res *proxyDialResult, domain string, preferV6 bool, halfOpen bool) (netip.Addr, bool, error) {
	key := resolveDNSResultKey(res, domain, preferV6)
	if c.resolveDNSPins.consumeAndReport(key) {
		c.resolveDNSPins.metrics.prefetchConsumed.Add(1)
	}
	if !halfOpen {
		if ip, stale, hit, neg := c.resolveDNSPins.lookupPin(key, time.Now()); hit {
			if neg {
				return netip.Addr{}, false, fmt.Errorf("resolve %s via %s: %w", domain, res.Dialer.ResolveDNS(), errResolveDNSNegative)
			}
			if stale && c.resolveDNSPins.tryMarkStaleRefresh(key) {
				if allow, probeHalfOpen := res.Dialer.AllowResolveDNS(time.Now()); allow {
					c.refreshProxyResolveDNSResult(res, domain, preferV6, probeHalfOpen, true, false)
				} else {
					c.resolveDNSPins.clearRefreshing(key)
				}
			}
			return ip, false, nil
		}
	}
	if err := ctx.Err(); err != nil {
		if halfOpen && res.Dialer != nil {
			res.Dialer.CancelResolveDNSHalfOpen()
		}
		return netip.Addr{}, false, err
	}
	result := c.resolveDNSPins.sf.DoChan(key, func() (any, error) {
		if !halfOpen {
			if ip, stale, hit, neg := c.resolveDNSPins.lookupPin(key, time.Now()); hit {
				if neg {
					return resolveDNSFlightResult{}, fmt.Errorf("resolve %s via %s: %w", domain, res.Dialer.ResolveDNS(), errResolveDNSNegative)
				}
				if !stale {
					return resolveDNSFlightResult{ip: ip, queried: false, healthRecorded: false}, nil
				}
			}
		}
		ip, ttl, healthRecorded, err := c.executeResolveDNSLookup(res, domain, preferV6)
		if err != nil {
			if stderrors.Is(err, errResolveDNSNegative) {
				c.resolveDNSPins.storeNegative(key, time.Now(), consts.ResolveDNSNegativeTTL)
			}
			return resolveDNSFlightResult{queried: true, healthRecorded: healthRecorded}, err
		}
		c.resolveDNSPins.store(key, ip, time.Now(), ttl)
		return resolveDNSFlightResult{ip: ip, queried: true, healthRecorded: healthRecorded}, nil
	})
	// A shared, bounded refresh can outlive this waiter. Endpoint creation
	// must still return as soon as its own dial budget is cancelled, while any
	// reserved half-open slot stays held until the shared probe finishes.
	var v any
	select {
	case <-ctx.Done():
		if halfOpen && res.Dialer != nil {
			d := res.Dialer
			go func() {
				r := <-result
				flight, _ := r.Val.(resolveDNSFlightResult)
				if !flight.healthRecorded {
					d.CancelResolveDNSHalfOpen()
				}
			}()
		}
		return netip.Addr{}, false, ctx.Err()
	case r := <-result:
		flight, _ := r.Val.(resolveDNSFlightResult)
		if halfOpen && !flight.healthRecorded && res.Dialer != nil {
			res.Dialer.CancelResolveDNSHalfOpen()
		}
		if r.Err != nil {
			return netip.Addr{}, flight.healthRecorded, r.Err
		}
		v = r.Val
	}
	flight, _ := v.(resolveDNSFlightResult)
	if !flight.ip.IsValid() {
		return netip.Addr{}, flight.healthRecorded, fmt.Errorf("no real IP for %s via %s", domain, res.Dialer.ResolveDNS())
	}
	if c.resolveDNSPins.consumeAndReport(key) {
		c.resolveDNSPins.metrics.prefetchConsumed.Add(1)
	}
	return flight.ip, flight.healthRecorded, nil
}

func (c *ControlPlane) refreshProxyResolveDNSPin(d *dialer.Dialer, mark uint32, domain string, preferV6 bool) {
	c.refreshProxyResolveDNSResult(&proxyDialResult{Dialer: d, Mark: mark}, domain, preferV6, false, false, false)
}

func (c *ControlPlane) refreshProxyResolveDNSResult(res *proxyDialResult, domain string, preferV6 bool, halfOpen bool, ownsRefreshing bool, forceRefresh bool) {
	key := resolveDNSResultKey(res, domain, preferV6)
	if !c.resolveDNSPins.startBackgroundTask(key, res.Dialer, false) {
		if ownsRefreshing {
			c.resolveDNSPins.clearRefreshing(key)
		}
		if halfOpen && res.Dialer != nil {
			res.Dialer.CancelResolveDNSHalfOpen()
		}
		return
	}
	copyRes := *res
	go func() {
		defer c.resolveDNSPins.finishBackground(key, res.Dialer)
		if ownsRefreshing {
			defer c.resolveDNSPins.clearRefreshing(key)
		}
		v, _, _ := c.resolveDNSPins.sf.Do(key, func() (any, error) {
			if !halfOpen && !forceRefresh {
				if ip, stale, hit, neg := c.resolveDNSPins.lookupPin(key, time.Now()); hit && !neg && !stale {
					return resolveDNSFlightResult{ip: ip, queried: false, healthRecorded: false}, nil
				}
			}
			ip, ttl, healthRecorded, err := c.executeResolveDNSLookup(&copyRes, domain, preferV6)
			if err == nil {
				c.resolveDNSPins.store(key, ip, time.Now(), ttl)
			} else if stderrors.Is(err, errResolveDNSNegative) {
				c.resolveDNSPins.storeNegative(key, time.Now(), consts.ResolveDNSNegativeTTL)
			}
			return resolveDNSFlightResult{ip: ip, queried: true, healthRecorded: healthRecorded}, err
		})
		flight, _ := v.(resolveDNSFlightResult)
		if halfOpen && !flight.healthRecorded && copyRes.Dialer != nil {
			copyRes.Dialer.CancelResolveDNSHalfOpen()
		}
	}()
}

func (c *ControlPlane) lookupProxyResolveDNSUncached(res *proxyDialResult, domain string, preferV6 bool) (netip.Addr, time.Duration, error) {
	dns := res.Dialer.ResolveDNS()
	strict := res.Dialer.ResolveDNSPrefer().IsStrict()
	qtypes := [2]uint16{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if preferV6 {
		qtypes[0], qtypes[1] = dnsmessage.TypeAAAA, dnsmessage.TypeA
	}
	// Independent of the caller's ctx so prefetch and the first packet share
	// one in-flight lookup instead of cancelling each other.
	dnsCtx, cancel := context.WithTimeout(context.Background(), consts.ResolveDNSTimeout)
	defer cancel()
	lookupNet := resolveDNSLookupNetwork(res.Mark, c.mptcp)
	store := c.fakeIPStore()
	type answer struct {
		ip  netip.Addr
		ttl time.Duration
		err error
	}
	results := make(chan answer, 2)
	queryDialer := resolveDNSQueryDialer(res)
	resolver := resolveIPViaDialer
	launch := func(qtype uint16) {
		go func() {
			var (
				addrs []netip.Addr
				ttl   time.Duration
				err   error
			)
			if resolver != nil {
				addrs, ttl, err = resolver(dnsCtx, queryDialer, dns, domain, qtype, lookupNet)
			} else if pooled, ok := queryDialer.(pooledResolveDNSLookup); ok {
				var reused bool
				addrs, ttl, reused, err = pooled.ResolveDNSLookup(dnsCtx, dns, domain, qtype, lookupNet)
				if reused {
					c.resolveDNSPins.metrics.pooledReuses.Add(1)
				} else if err == nil || netutils.IsDnsRcodeError(err) || stderrors.Is(err, netutils.ErrDnsTruncated) {
					c.resolveDNSPins.metrics.pooledDials.Add(1)
				}
			} else {
				addrs, ttl, err = netutils.ResolveNetipTTL(dnsCtx, queryDialer, dns, domain, qtype, lookupNet)
			}
			var ip netip.Addr
			if err == nil {
				ip, err = pickResolvedDialIPStrict(addrs, preferV6, strict, store)
			}
			results <- answer{ip, ttl, err}
		}()
	}
	launch(qtypes[0])
	var timer *time.Timer
	var timerC <-chan time.Time
	if !strict {
		timer = time.NewTimer(resolveDNSFallbackDelayForDialer(res.Dialer))
		defer timer.Stop()
		timerC = timer.C
	}
	second := strict
	remaining := 1
	var lastErr error
	allNegative := true
	for remaining > 0 {
		select {
		case <-dnsCtx.Done():
			if stderrors.Is(dnsCtx.Err(), context.DeadlineExceeded) {
				return netip.Addr{}, 0, fmt.Errorf("resolve %s via %s: %w: %w", domain, dns, netutils.ErrResolveTimeout, dnsCtx.Err())
			}
			return netip.Addr{}, 0, fmt.Errorf("resolve %s via %s: %w", domain, dns, dnsCtx.Err())
		case <-timerC:
			if !second {
				second = true
				remaining++
				launch(qtypes[1])
			}
		case ans := <-results:
			remaining--
			if ans.err == nil {
				return ans.ip, ans.ttl, nil
			}
			if !isAuthoritativeNegativeDNSResult(ans.err) {
				allNegative = false
				lastErr = ans.err
			} else if lastErr == nil {
				lastErr = ans.err
			}
			if !second {
				second = true
				remaining++
				if timer != nil {
					timer.Stop()
				}
				launch(qtypes[1])
			}
		}
	}
	if allNegative && lastErr != nil {
		return netip.Addr{}, 0, fmt.Errorf("resolve %s via %s: %w (%v)", domain, dns, errResolveDNSNegative, lastErr)
	}
	return netip.Addr{}, 0, fmt.Errorf("resolve %s via %s: %w", domain, dns, lastErr)
}

func (c *ControlPlane) hasResolveDNSNode() bool {
	if c == nil {
		return false
	}
	for _, out := range c.outbounds {
		if out == nil {
			continue
		}
		for _, d := range out.Dialers {
			if d != nil && d.ResolveDNS().IsValid() {
				return true
			}
		}
	}
	return false
}

func pickResolvedDialIP(addrs []netip.Addr, preferV6 bool, store *FakeIPStore) (netip.Addr, error) {
	return pickResolvedDialIPStrict(addrs, preferV6, false, store)
}

func pickResolvedDialIPStrict(addrs []netip.Addr, preferV6 bool, strict bool, store *FakeIPStore) (netip.Addr, error) {
	var fallback netip.Addr
	for _, ip := range addrs {
		if store != nil && store.Contains(ip) {
			continue
		}
		isV6 := ip.Is6() && !ip.Is4In6()
		if preferV6 == isV6 {
			return ip, nil
		}
		if !strict && !fallback.IsValid() {
			fallback = ip
		}
	}
	if fallback.IsValid() {
		return fallback, nil
	}
	return netip.Addr{}, errResolveDNSNoRealIP
}

func (c *proxyResolveDNSPinCache) cacheEntryCount() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return n
}

func (c *ControlPlane) adminResolveDNSStats() AdminResolveDNSStats {
	if c == nil {
		return AdminResolveDNSStats{}
	}
	m := &c.resolveDNSPins.metrics
	return AdminResolveDNSStats{
		CacheEntries:     c.resolveDNSPins.cacheEntryCount(),
		Hits:             m.hits.Load(),
		StaleHits:        m.staleHits.Load(),
		Misses:           m.misses.Load(),
		NegativeHits:     m.negativeHits.Load(),
		PrefetchStarted:  m.prefetchStarted.Load(),
		PrefetchConsumed: m.prefetchConsumed.Load(),
		Timeouts:         m.timeouts.Load(),
		Failures:         m.failures.Load(),
		FailOpen:         m.failOpen.Load(),
		PassivePins:      m.passivePins.Load(),
		PooledDials:      m.pooledDials.Load(),
		PooledReuses:     m.pooledReuses.Load(),
	}
}

func realIPFromAnswers(answers []dnsmessage.RR, ipv6 bool) netip.Addr {
	for _, rr := range answers {
		ip, ok := dnsAnswerIP(rr)
		if !ok {
			continue
		}
		if ipv6 && ip.Is6() && !ip.Is4In6() {
			return ip
		}
		if !ipv6 && (ip.Is4() || ip.Is4In6()) {
			return ip
		}
	}
	return netip.Addr{}
}
