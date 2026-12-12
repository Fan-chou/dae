// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"net/netip"
	"sync/atomic"
	"testing"
)

func BenchmarkCrossFamilyReplyBatch(b *testing.B) {
	for _, mode := range []string{"new", "known"} {
		b.Run(mode, func(b *testing.B) {
			s := NewUDPCrossFamilyStore(b.TempDir(), "peers")
			if err := s.store.Open(netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:cafe::/64")); err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			client := netip.MustParseAddrPort("[2001:db8::1]:1234")
			ue := &UdpEndpoint{crossFamily: s, poolKey: UdpEndpointKey{Src: client}}
			ue.handler = func(_ *UdpEndpoint, _ []byte, from netip.AddrPort) error {
				_, err := s.reply(from, client)
				if err != nil {
					b.Fatal(err)
				}
				return nil
			}
			if mode == "known" {
				for i := 1; i <= 8; i++ {
					peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 0, byte(i)}), 443)
					if _, err := s.reply(peer, client); err != nil {
						b.Fatal(err)
					}
				}
			}
			var calls atomic.Int64
			original := fakeIPFdatasync
			defer func() { fakeIPFdatasync = original }()
			fakeIPFdatasync = func(fd int) error { calls.Add(1); return original(fd) }
			n := 0
			for b.Loop() {
				if mode == "known" {
					n = 0
				}
				if n >= 65528 {
					b.Skip("use -benchtime=100x to bound new peer count")
				}
				queue := make(chan *udpEndpointReply, 8)
				for range 8 {
					n++
					peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, byte(n >> 8), byte(n)}), 443)
					r := takeUdpEndpointReply(nil, peer)
					r.release = func() {}
					queue <- r
				}
				close(queue)
				ue.replySender(queue, make(chan struct{}), make(chan struct{}), func() { b.Fatal("retired") })
			}
			b.ReportMetric(float64(calls.Load())/float64(b.N), "syncs/batch")
		})
	}
}
