/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

type udpUnfragmentedPayloadSizer interface {
	MaxUnfragmentedPayload(addr string) int
}

const (
	icmp4FragNeededCode = 4
	icmp6PacketTooBig   = 2

	// Never advertise a synthetic ICMP PTB below 1280 bytes: that poisons
	// downstream IP route caches and breaks RFC 9000 / 1252B QUIC Initial
	// handshakes while proxy fragmentation can carry the packet cleanly.
	udpPmtudMinSafeMTU   = 1280
	udpPmtudMaxMTU       = 1500
	udpPmtudHintInterval = 10 * time.Second
	udpPmtudMaxHintsFlow = 6
)

var udpPmtudHintsSent atomic.Uint64
var sendUDPPmtudHint = sendICMPPacketTooBig

// Allocate peer budgets only for full-cone sockets that actually encounter
// oversized packets. Bound the table even for a stream of new destinations.
type udpPmtudPeers struct {
	sync.Mutex
	peers [16]struct {
		dest netip.Addr
		last int64
		sent int
	}
}

func (p *udpPmtudPeers) reserve(dest netip.Addr, now int64) (int, bool) {
	p.Lock()
	defer p.Unlock()
	idx := 0
	for i := range p.peers {
		e := &p.peers[i]
		if e.dest == dest {
			idx = i
			break
		}
		if e.last < p.peers[idx].last {
			idx = i
		}
	}
	e := &p.peers[idx]
	if e.last != 0 && now-e.last < int64(udpPmtudHintInterval) {
		return 0, false
	}
	if e.dest != dest {
		e.dest = dest
		e.sent = 0
	}
	if e.sent >= udpPmtudMaxHintsFlow {
		return 0, false
	}
	e.last = now
	e.sent++
	return idx, true
}

func (p *udpPmtudPeers) refund(idx int, dest netip.Addr) {
	p.Lock()
	defer p.Unlock()
	if e := &p.peers[idx]; e.dest == dest {
		e.sent--
	}
}

func effectiveUDPTunnelMTU(clientAddr netip.Addr, maxUnfragmentedPayload int) uint32 {
	if maxUnfragmentedPayload <= 0 || !clientAddr.IsValid() {
		return 0
	}
	addr := clientAddr.Unmap()
	hdrLen := 40 + 8
	if addr.Is4() {
		hdrLen = 20 + 8
	}
	mtu := maxUnfragmentedPayload + hdrLen
	if mtu < udpPmtudMinSafeMTU {
		return 0
	}
	if mtu > udpPmtudMaxMTU {
		mtu = udpPmtudMaxMTU
	}
	return uint32(mtu)
}

func buildIPv4ICMPFragNeeded(client, dest netip.AddrPort, udpPayload []byte, nextHopMTU uint16) []byte {
	quoted := quoteOriginalUDPv4(client, dest, udpPayload)
	msg := make([]byte, 8+len(quoted))
	msg[0] = icmp4DestUnreach
	msg[1] = icmp4FragNeededCode
	binary.BigEndian.PutUint16(msg[6:8], nextHopMTU)
	copy(msg[8:], quoted)
	binary.BigEndian.PutUint16(msg[2:4], internetChecksum16(msg))
	return msg
}

func buildIPv6ICMPPacketTooBig(client, dest netip.AddrPort, udpPayload []byte, nextHopMTU uint32) []byte {
	quoted := quoteOriginalUDPv6(client, dest, udpPayload)
	msg := make([]byte, 8+len(quoted))
	msg[0] = icmp6PacketTooBig
	msg[1] = 0
	binary.BigEndian.PutUint32(msg[4:8], nextHopMTU)
	copy(msg[8:], quoted)
	binary.BigEndian.PutUint16(msg[2:4], icmp6Checksum(dest.Addr(), client.Addr(), msg))
	return msg
}

// maybeSendUDPPmtudHint sends a rate-limited synthetic ICMP Fragmentation Needed /
// Packet Too Big hint back to the LAN client whenever an inbound UDP packet
// exceeds the proxy transport's single-datagram payload ceiling (for example
// Hysteria2 over PPPoE). The packet itself is still forwarded via proxy
// fragmentation so clients that ignore ICMP PTB experience zero packet loss,
// while clients honoring PMTU converge to unfragmented single-datagram sizes.
func (c *ControlPlane) maybeSendUDPPmtudHint(
	ue *UdpEndpoint,
	payload []byte,
	client, dest netip.AddrPort,
	dialTarget string,
	nowNano int64,
) {
	if c == nil || ue == nil || ue.conn == nil || len(payload) == 0 {
		return
	}
	sizer, ok := ue.conn.(udpUnfragmentedPayloadSizer)
	if !ok {
		return
	}
	maxPayload := sizer.MaxUnfragmentedPayload(dialTarget)
	if maxPayload <= 0 || len(payload) <= maxPayload {
		return
	}
	clientAddr := client.Addr().Unmap()
	destAddr := dest.Addr().Unmap()
	if clientAddr.Is4() != destAddr.Is4() {
		return
	}
	nextHopMTU := effectiveUDPTunnelMTU(clientAddr, maxPayload)
	ipUdpHdr := 48
	if clientAddr.Is4() {
		ipUdpHdr = 28
	}
	packetTotalBytes := uint32(len(payload) + ipUdpHdr)
	if nextHopMTU == 0 || nextHopMTU >= packetTotalBytes {
		return
	}
	if nowNano == 0 {
		nowNano = time.Now().UnixNano()
	}
	var peers *udpPmtudPeers
	var idx int
	if !ue.poolKey.Dst.IsValid() {
		peers = ue.pmtudPeers.Load()
		if peers == nil {
			ue.pmtudPeers.CompareAndSwap(nil, new(udpPmtudPeers))
			peers = ue.pmtudPeers.Load()
		}
		var ok bool
		idx, ok = peers.reserve(destAddr, nowNano)
		if !ok {
			return
		}
	} else {
		if ue.pmtudHintsSent.Load() >= udpPmtudMaxHintsFlow {
			return
		}
		lastNano := ue.pmtudHintLastNano.Load()
		if lastNano != 0 && nowNano-lastNano < int64(udpPmtudHintInterval) {
			return
		}
		if !ue.pmtudHintLastNano.CompareAndSwap(lastNano, nowNano) {
			return
		}
	}
	err := sendUDPPmtudHint(payload, client, dest, nextHopMTU, c.soMarkFromDae)
	if err != nil {
		if peers != nil {
			peers.refund(idx, destAddr)
		}
		if c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
			c.log.WithError(err).WithFields(logrus.Fields{
				"src": client,
				"dst": dest,
				"mtu": nextHopMTU,
			}).Debug("failed to send UDP PMTUD hint")
		}
		return
	}
	ue.pmtudHintsSent.Add(1)
	udpPmtudHintsSent.Add(1)
}
