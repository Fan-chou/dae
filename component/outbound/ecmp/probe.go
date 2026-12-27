/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/obfs"
)

// TargetKey uniquely identifies a remote landing tuple and local egress address.
// Including SrcIP ensures PPPoE or WAN address rotation lands in a fresh pool.
type TargetKey struct {
	SrcIP   netip.Addr
	DstIP   netip.Addr
	DstPort uint16
	Proto   string // "tcp4", "tcp6", "udp4", "udp6"
}

func (k TargetKey) IsTCP() bool {
	return k.Proto == "tcp4" || k.Proto == "tcp6"
}

func (k TargetKey) IsIPv6() bool {
	return k.Proto == "tcp6" || k.Proto == "udp6"
}

// Candidate identifies a source port and optional 20-bit IPv6 flow label.
type Candidate struct {
	Port      uint16
	FlowLabel uint32
}

// ProbeMode determines how active ECMP path discovery probes a target.
type ProbeMode uint8

const (
	ProbeModeNone ProbeMode = iota
	ProbeModeTCP
	ProbeModeQUIC
)

// ProbeSpec describes how to probe a target. ObfsPSK is held strictly in memory
// and is never logged or serialized into snapshots.
type ProbeSpec struct {
	Mode    ProbeMode
	ObfsPSK []byte
}

var (
	prefixCGNAT     = netip.MustParsePrefix("100.64.0.0/10")
	prefixBenchmark = netip.MustParsePrefix("198.18.0.0/15")
	prefixDocV4A    = netip.MustParsePrefix("192.0.2.0/24")
	prefixDocV4B    = netip.MustParsePrefix("198.51.100.0/24")
	prefixDocV4C    = netip.MustParsePrefix("203.0.113.0/24")
	prefixDocV6     = netip.MustParsePrefix("2001:db8::/32")
)

// IsEligibleDestination reports whether ip is a public global unicast address
// eligible for active ECMP probing and source-port optimization.
func IsEligibleDestination(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is4() {
		if prefixCGNAT.Contains(ip) || prefixBenchmark.Contains(ip) ||
			prefixDocV4A.Contains(ip) || prefixDocV4B.Contains(ip) || prefixDocV4C.Contains(ip) {
			return false
		}
		return true
	}
	return !prefixDocV6.Contains(ip)
}

type defaultRouteResolver struct{}

func (defaultRouteResolver) ResolveSrcIP(ctx context.Context, proto string, dstIP netip.Addr, dstPort uint16, mark uint32) (netip.Addr, error) {
	network := "udp4"
	if dstIP.Unmap().Is6() || proto == "tcp6" || proto == "udp6" {
		network = "udp6"
	}
	d := net.Dialer{}
	if mark != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return netproxy.SoMarkControl(c, int(mark))
		}
	}
	addr := net.JoinHostPort(dstIP.Unmap().String(), strconv.Itoa(int(dstPort)))
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = conn.Close() }()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("ecmp: unexpected local addr type from route lookup")
	}
	src, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}, errors.New("ecmp: invalid local IP from route lookup")
	}
	return src.Unmap(), nil
}

type defaultProber struct{}

func (defaultProber) Probe(ctx context.Context, key TargetKey, cand Candidate, spec ProbeSpec, timeout time.Duration, mark uint32) (time.Duration, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch spec.Mode {
	case ProbeModeTCP:
		return probeTCP(probeCtx, key, cand, mark)
	case ProbeModeQUIC:
		return probeQUIC(probeCtx, key, cand, spec.ObfsPSK, mark)
	default:
		return 0, errors.New("ecmp: unsupported probe mode")
	}
}

func probeTCP(ctx context.Context, key TargetKey, cand Candidate, mark uint32) (time.Duration, error) {
	localAP := netip.AddrPortFrom(key.SrcIP.Unmap(), cand.Port)
	dst := net.JoinHostPort(key.DstIP.Unmap().String(), strconv.Itoa(int(key.DstPort)))

	if cand.FlowLabel != 0 && key.IsIPv6() {
		start := time.Now()
		conn, err := probeTCPWithFlowLabel(ctx, key, cand, mark)
		if err == nil {
			rtt := time.Since(start)
			_ = conn.Close()
			return rtt, nil
		}
		if !errors.Is(err, errECMPFlowLabelUnsupported) {
			return 0, err
		}
	}

	d := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(localAP),
		Control: func(_, _ string, c syscall.RawConn) error {
			var optErr error
			if err := c.Control(func(fd uintptr) {
				if mark != 0 {
					if err := setSocketMark(int(fd), int(mark)); err != nil {
						optErr = err
						return
					}
				}
				_ = setSocketReuseAddr(int(fd))
				_ = setSocketLingerZero(int(fd))
			}); err != nil {
				return err
			}
			return optErr
		},
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, key.Proto, dst)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return rtt, nil
}

func probeQUIC(ctx context.Context, key TargetKey, cand Candidate, obfsPSK []byte, mark uint32) (time.Duration, error) {
	pkt := makeQUICVersionNegotiationTrigger()
	dst := net.JoinHostPort(key.DstIP.Unmap().String(), strconv.Itoa(int(key.DstPort)))

	dstAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(key.DstIP.Unmap(), key.DstPort))
	var rawConn net.PacketConn
	if cand.FlowLabel != 0 && key.IsIPv6() {
		dd := direct.NewDirectDialerLaddr(key.SrcIP.Unmap(), direct.Option{})
		hintCtx := direct.WithLocalDialHint(ctx, direct.LocalDialHint{
			LocalAddrPort: netip.AddrPortFrom(key.SrcIP.Unmap(), cand.Port),
			IPv6FlowLabel: cand.FlowLabel,
		})
		netStr := commonMagicNetwork(key.Proto, mark)
		conn, err := dd.DialContext(hintCtx, netStr, dst)
		if err != nil {
			return 0, err
		}
		var localAddr net.Addr
		if lc, ok := conn.(interface{ LocalAddr() net.Addr }); ok {
			localAddr = lc.LocalAddr()
		}
		rawConn = &connectedPacketConn{
			Conn:   conn,
			local:  localAddr,
			remote: dstAddr,
		}
	} else {
		lc := net.ListenConfig{
			Control: func(_, _ string, c syscall.RawConn) error {
				var optErr error
				if err := c.Control(func(fd uintptr) {
					if mark != 0 {
						if err := setSocketMark(int(fd), int(mark)); err != nil {
							optErr = err
							return
						}
					}
					_ = setSocketReuseAddr(int(fd))
				}); err != nil {
					return err
				}
				return optErr
			},
		}
		laddr := net.JoinHostPort(key.SrcIP.Unmap().String(), strconv.Itoa(int(cand.Port)))
		pc, err := lc.ListenPacket(ctx, key.Proto, laddr)
		if err != nil {
			return 0, err
		}
		rawConn = pc
	}
	defer func() { _ = rawConn.Close() }()

	wireConn := rawConn
	if len(obfsPSK) > 0 {
		wrapped, err := obfs.WrapPacketConnSalamander(rawConn, obfsPSK)
		if err != nil {
			return 0, fmt.Errorf("ecmp: wrap salamander probe: %w", err)
		}
		wireConn = wrapped
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = wireConn.SetDeadline(deadline)
	}
	start := time.Now()
	if _, err := wireConn.WriteTo(pkt, dstAddr); err != nil {
		return 0, err
	}
	var buf [2048]byte
	n, _, err := wireConn.ReadFrom(buf[:])
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("ecmp: empty quic probe reply")
	}
	return time.Since(start), nil
}

// makeQUICVersionNegotiationTrigger builds a 1200-byte RFC 9000 long-header
// packet carrying an unsupported GREASE version so servers reply statelessly
// with a Version Negotiation packet without creating transport state.
func makeQUICVersionNegotiationTrigger() []byte {
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x1a, 0x2a, 0x3a, 0x4a
	pkt[5] = 8
	_, _ = rand.Read(pkt[6:14])
	pkt[14] = 8
	_, _ = rand.Read(pkt[15:23])
	return pkt
}

// connectedPacketConn adapts a connected netproxy.Conn (such as direct's
// UDP socket returned with an IPv6 flow label) to net.PacketConn so QUIC
// probing and Salamander obfuscation work identically across IPv4 and IPv6.
type connectedPacketConn struct {
	netproxy.Conn
	local  net.Addr
	remote net.Addr
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.remote, err
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}

func (c *connectedPacketConn) LocalAddr() net.Addr {
	return c.local
}

func commonMagicNetwork(proto string, mark uint32) string {
	ipVersion := ""
	base := proto
	switch proto {
	case "tcp4":
		base, ipVersion = "tcp", "4"
	case "tcp6":
		base, ipVersion = "tcp", "6"
	case "udp4":
		base, ipVersion = "udp", "4"
	case "udp6":
		base, ipVersion = "udp", "6"
	}
	return (netproxy.MagicNetwork{
		Network:   base,
		Mark:      mark,
		IPVersion: ipVersion,
	}).Encode()
}
