/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"net/netip"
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

	udpPmtudMinIPv4MTU   = 576
	udpPmtudMinIPv6MTU   = 1280
	udpPmtudMaxMTU       = 1500
	udpPmtudHintInterval = 10 * time.Second
	udpPmtudMaxHintsFlow = 6
)

var udpPmtudHintsSent atomic.Uint64

func effectiveUDPTunnelMTU(clientAddr netip.Addr, maxUnfragmentedPayload int) uint32 {
	if maxUnfragmentedPayload <= 0 || !clientAddr.IsValid() {
		return 0
	}
	addr := clientAddr.Unmap()
	if addr.Is4() {
		mtu := maxUnfragmentedPayload + 20 + 8
		if mtu < udpPmtudMinIPv4MTU {
			mtu = udpPmtudMinIPv4MTU
		}
		if mtu > udpPmtudMaxMTU {
			mtu = udpPmtudMaxMTU
		}
		return uint32(mtu)
	}
	mtu := maxUnfragmentedPayload + 40 + 8
	if mtu < udpPmtudMinIPv6MTU {
		mtu = udpPmtudMinIPv6MTU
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
	if ue.pmtudHintsSent.Load() >= udpPmtudMaxHintsFlow {
		return
	}
	if nowNano == 0 {
		nowNano = time.Now().UnixNano()
	}
	lastNano := ue.pmtudHintLastNano.Load()
	if lastNano != 0 && nowNano-lastNano < int64(udpPmtudHintInterval) {
		return
	}
	if !ue.pmtudHintLastNano.CompareAndSwap(lastNano, nowNano) {
		return
	}
	ue.pmtudHintsSent.Add(1)
	if err := sendICMPPacketTooBig(payload, client, dest, nextHopMTU, c.soMarkFromDae); err != nil {
		if c.log != nil && c.log.IsLevelEnabled(logrus.DebugLevel) {
			c.log.WithError(err).WithFields(logrus.Fields{
				"src": client,
				"dst": dest,
				"mtu": nextHopMTU,
			}).Debug("failed to send UDP PMTUD hint")
		}
		return
	}
	udpPmtudHintsSent.Add(1)
}
