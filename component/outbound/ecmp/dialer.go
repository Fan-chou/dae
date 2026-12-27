/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
)

// NodeMeta carries non-secret metadata plus an optional in-memory Salamander
// PSK so QUIC probing works on obfuscated Hysteria2 nodes without exposing PSKs.
type NodeMeta struct {
	Name     string
	Protocol string
	ObfsPSK  []byte
}

type nodeDialer struct {
	base netproxy.Dialer
	mgr  *Manager
	meta NodeMeta

	nodeNameMu       sync.RWMutex
	onUDPActivatedMu sync.RWMutex
	onUDPActivated   func()
	keysMu           sync.Mutex
	keys             map[TargetKey]struct{}
}

// WrapNodeDialer wraps base with transparent ECMP candidate selection when mgr
// is non-nil and enabled.
func WrapNodeDialer(base netproxy.Dialer, mgr *Manager, meta NodeMeta) netproxy.Dialer {
	if base == nil || mgr == nil || !mgr.Enabled() {
		return base
	}
	copiedMeta := NodeMeta{
		Name:     meta.Name,
		Protocol: strings.ToLower(strings.TrimSpace(meta.Protocol)),
	}
	if len(meta.ObfsPSK) > 0 {
		copiedMeta.ObfsPSK = append([]byte(nil), meta.ObfsPSK...)
	}
	return &nodeDialer{
		base: base,
		mgr:  mgr,
		meta: copiedMeta,
		keys: make(map[TargetKey]struct{}),
	}
}

func (d *nodeDialer) currentNodeName() string {
	d.nodeNameMu.RLock()
	name := d.meta.Name
	d.nodeNameMu.RUnlock()
	return name
}

// SetNodeName walks d's DialerUnwrapper chain and propagates name to any
// wrapped ECMP node dialer and its already-registered target pools.
func SetNodeName(d netproxy.Dialer, name string) {
	if d == nil || name == "" {
		return
	}
	for depth := 0; depth < 16 && d != nil; depth++ {
		if nd, ok := d.(*nodeDialer); ok {
			nd.nodeNameMu.Lock()
			if nd.meta.Name == "" {
				nd.meta.Name = name
			}
			nd.nodeNameMu.Unlock()

			nd.keysMu.Lock()
			keys := make([]TargetKey, 0, len(nd.keys))
			for k := range nd.keys {
				keys = append(keys, k)
			}
			nd.keysMu.Unlock()
			for _, k := range keys {
				nd.mgr.UpdateNodeName(k, name)
			}
		}
		unwrapper, ok := d.(netproxy.DialerUnwrapper)
		if !ok {
			return
		}
		d = unwrapper.UnwrapDialer()
	}
}

// SetOnUDPActivated walks d's DialerUnwrapper chain and registers fn on any
// wrapped ECMP node dialer so long-lived UDP/QUIC transports can migrate once
// their pool transitions from warming/inactive to active with no leased slots.
func SetOnUDPActivated(d netproxy.Dialer, fn func()) {
	if d == nil || fn == nil {
		return
	}
	for depth := 0; depth < 16 && d != nil; depth++ {
		if nd, ok := d.(*nodeDialer); ok {
			nd.onUDPActivatedMu.Lock()
			nd.onUDPActivated = fn
			nd.onUDPActivatedMu.Unlock()

			nd.keysMu.Lock()
			keys := make([]TargetKey, 0, len(nd.keys))
			for k := range nd.keys {
				if !k.IsTCP() {
					keys = append(keys, k)
				}
			}
			nd.keysMu.Unlock()
			for _, k := range keys {
				nd.mgr.RegisterOnActivated(k, nd, fn)
			}
		}
		unwrapper, ok := d.(netproxy.DialerUnwrapper)
		if !ok {
			return
		}
		d = unwrapper.UnwrapDialer()
	}
}

func (d *nodeDialer) currentOnUDPActivated() func() {
	d.onUDPActivatedMu.RLock()
	fn := d.onUDPActivated
	d.onUDPActivatedMu.RUnlock()
	return fn
}

func (d *nodeDialer) UnwrapDialer() netproxy.Dialer {
	return d.base
}

func (d *nodeDialer) ResetTransport() {
	d.keysMu.Lock()
	keys := make([]TargetKey, 0, len(d.keys))
	for k := range d.keys {
		keys = append(keys, k)
	}
	d.keysMu.Unlock()
	for _, k := range keys {
		d.mgr.DemoteTarget(k)
	}
}

func (d *nodeDialer) LookupIPAddr(ctx context.Context, network, host string) ([]net.IPAddr, error) {
	resolver, ok := d.base.(interface {
		LookupIPAddr(context.Context, string, string) ([]net.IPAddr, error)
	})
	if !ok {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
	return resolver.LookupIPAddr(ctx, network, host)
}

func (d *nodeDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	magic, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return d.base.DialContext(ctx, network, addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return d.base.DialContext(ctx, network, addr)
	}
	dstIP, err := netip.ParseAddr(host)
	if err != nil {
		return d.base.DialContext(ctx, network, addr)
	}
	dstIP = dstIP.Unmap()
	if !IsEligibleDestination(dstIP) {
		return d.base.DialContext(ctx, network, addr)
	}
	portVal, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portVal == 0 {
		return d.base.DialContext(ctx, network, addr)
	}
	dstPort := uint16(portVal)

	proto, spec, isUDP, ok := classifyTarget(magic.Network, dstIP, d.meta)
	if !ok {
		return d.base.DialContext(ctx, network, addr)
	}

	mark := magic.Mark
	if mark == 0 {
		mark = d.mgr.opts.SoMark
	}
	srcIP, err := d.mgr.ResolveSrcIP(ctx, proto, dstIP, dstPort, mark)
	if err != nil || !srcIP.IsValid() {
		return d.base.DialContext(ctx, network, addr)
	}

	key := TargetKey{
		SrcIP:   srcIP,
		DstIP:   dstIP,
		DstPort: dstPort,
		Proto:   proto,
	}
	d.rememberKey(key)
	var onActivated func()
	if isUDP {
		onActivated = d.currentOnUDPActivated()
	}

	cand, lease, acquired := d.mgr.acquireWithOwner(key, d.currentNodeName(), spec, d, onActivated)
	if !acquired {
		return d.base.DialContext(ctx, network, addr)
	}

	hintCtx := direct.WithLocalDialHint(ctx, direct.LocalDialHint{
		LocalAddrPort: netip.AddrPortFrom(srcIP, cand.Port),
		IPv6FlowLabel: cand.FlowLabel,
	})
	start := d.mgr.opts.Now()
	conn, dialErr := d.base.DialContext(hintCtx, network, addr)
	elapsed := d.mgr.opts.Now().Sub(start)

	if dialErr != nil {
		if isBindConflictErr(dialErr) {
			d.mgr.ReportBindConflict(lease)
			return d.base.DialContext(ctx, network, addr)
		}
		d.mgr.ReportConnectFailure(lease)
		return nil, dialErr
	}

	if !isUDP {
		d.mgr.ReportConnectSuccess(lease, elapsed)
	}
	return wrapLeasedConn(conn, d.mgr, lease, isUDP), nil
}

func (d *nodeDialer) rememberKey(key TargetKey) {
	d.keysMu.Lock()
	d.keys[key] = struct{}{}
	d.keysMu.Unlock()
}

func classifyTarget(baseNet string, dstIP netip.Addr, meta NodeMeta) (proto string, spec ProbeSpec, isUDP bool, ok bool) {
	family := "4"
	if dstIP.Is6() {
		family = "6"
	}
	switch baseNet {
	case "tcp", "tcp4", "tcp6":
		return "tcp" + family, ProbeSpec{Mode: ProbeModeTCP}, false, true
	case "udp", "udp4", "udp6":
		switch meta.Protocol {
		case "hysteria2", "hy2", "tuic":
			return "udp" + family, ProbeSpec{Mode: ProbeModeQUIC, ObfsPSK: meta.ObfsPSK}, true, true
		default:
			return "", ProbeSpec{}, true, false
		}
	default:
		return "", ProbeSpec{}, false, false
	}
}

func wrapLeasedConn(conn netproxy.Conn, mgr *Manager, lease *Lease, isUDP bool) netproxy.Conn {
	if isUDP {
		if pc, ok := conn.(netproxy.PacketConn); ok {
			return &leasedPacketConn{
				leasedConn: leasedConn{
					Conn:  conn,
					mgr:   mgr,
					lease: lease,
				},
				pc: pc,
			}
		}
	}
	return &leasedConn{
		Conn:  conn,
		mgr:   mgr,
		lease: lease,
	}
}

type leasedConn struct {
	netproxy.Conn
	mgr       *Manager
	lease     *Lease
	closeOnce sync.Once
}

func (c *leasedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		c.mgr.Release(c.lease)
	})
	return err
}

func (c *leasedConn) IntrinsicConn() netproxy.Conn {
	return c.Conn
}

func (c *leasedConn) UnderlyingConn() net.Conn {
	if provider, ok := c.Conn.(netproxy.UnderlyingConnProvider); ok {
		return provider.UnderlyingConn()
	}
	if nc, ok := c.Conn.(net.Conn); ok {
		return nc
	}
	return nil
}

func (c *leasedConn) LocalAddr() net.Addr {
	if nc, ok := c.Conn.(net.Conn); ok {
		return nc.LocalAddr()
	}
	if u := c.UnderlyingConn(); u != nil {
		return u.LocalAddr()
	}
	return nil
}

func (c *leasedConn) RemoteAddr() net.Addr {
	if nc, ok := c.Conn.(net.Conn); ok {
		return nc.RemoteAddr()
	}
	if u := c.UnderlyingConn(); u != nil {
		return u.RemoteAddr()
	}
	return nil
}

func (c *leasedConn) CloseWrite() error {
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *leasedConn) SetReadBuffer(size int) error {
	if setter, ok := c.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return setter.SetReadBuffer(size)
	}
	return nil
}

func (c *leasedConn) SetWriteBuffer(size int) error {
	if setter, ok := c.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return setter.SetWriteBuffer(size)
	}
	return nil
}

type leasedPacketConn struct {
	leasedConn
	pc netproxy.PacketConn
}

func (c *leasedPacketConn) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	return c.pc.ReadFrom(p)
}

func (c *leasedPacketConn) WriteTo(p []byte, addr string) (int, error) {
	return c.pc.WriteTo(p, addr)
}

func (c *leasedPacketConn) RemoteAddr() net.Addr {
	if provider, ok := c.pc.(interface{ RemoteAddr() net.Addr }); ok {
		return provider.RemoteAddr()
	}
	return nil
}

func (c *leasedPacketConn) LocalAddr() net.Addr {
	if provider, ok := c.pc.(interface{ LocalAddr() net.Addr }); ok {
		return provider.LocalAddr()
	}
	return nil
}

func (c *leasedPacketConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *leasedPacketConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *leasedPacketConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

var (
	_ net.Conn                        = (*leasedConn)(nil)
	_ netproxy.Dialer                 = (*nodeDialer)(nil)
	_ netproxy.DialerUnwrapper        = (*nodeDialer)(nil)
	_ netproxy.TransportResetter      = (*nodeDialer)(nil)
	_ netproxy.IntrinsicConnProvider  = (*leasedConn)(nil)
	_ netproxy.UnderlyingConnProvider = (*leasedConn)(nil)
	_ netproxy.WriteCloser            = (*leasedConn)(nil)
	_ netproxy.PacketConn             = (*leasedPacketConn)(nil)
)
