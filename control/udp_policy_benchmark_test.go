// SPDX-License-Identifier: AGPL-3.0-only
package control

import (
	"testing"
	"time"
)

func BenchmarkUDPPolicy(b *testing.B) {
	b.Run("SteadyNAT", func(b *testing.B) {
		ue := &UdpEndpoint{NatTimeout: time.Minute}
		ue.RefreshTtl()
		for b.Loop() {
			ue.UpdateNatTimeout(time.Minute)
		}
	})
	b.Run("EndpointHit", func(b *testing.B) {
		ue := &UdpEndpoint{NatTimeout: time.Minute}
		ue.RefreshTtl()
		p := &UdpEndpointPool{}
		opts := &UdpEndpointOptions{NowNano: time.Now().UnixNano(), NatTimeout: time.Minute}
		for b.Loop() {
			p.classifyUdpEndpointHit(ue, opts)
		}
	})
	b.Run("ChangedNAT", func(b *testing.B) {
		ue := &UdpEndpoint{}
		for b.Loop() {
			ue.UpdateNatTimeout(time.Minute)
			ue.UpdateNatTimeout(time.Second)
		}
	})
	b.Run("EmptyDomain", func(b *testing.B) {
		m := newQuicRejectMemory()
		key := NewUdpFlowKey(mustParseAddrPort("192.0.2.1:2222"), mustParseAddrPort("192.0.2.2:443"))
		for b.Loop() {
			m.rememberedDomain(key, 1)
		}
	})
	b.Run("Classified", func(b *testing.B) {
		packet := makePaddedQuicClientInitial(0x33)
		packet[5] = 21 // known version, invalid destination ID length
		d := ClassifyUdpFlow(mustParseAddrPort("192.0.2.1:2222"), mustParseAddrPort("192.0.2.2:443"), packet)
		for b.Loop() {
			if isIdentifiedQuicPacket(d, packet) {
				b.Fatal("invalid Initial accepted")
			}
		}
	})
}
