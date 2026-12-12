/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net"
	"net/netip"
	"testing"
)

type pullBenchmarkConn struct {
	receiverConn
	remaining int
	payload   [1200]byte
	from      netip.AddrPort
}

func (c *pullBenchmarkConn) ReadFrom(buf []byte) (int, netip.AddrPort, error) {
	if c.remaining == 0 {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	c.remaining--
	return copy(buf, c.payload[:]), c.from, nil
}

// Measure the pull reader and FIFO dispatch together, without socket I/O.
func BenchmarkUDPPullReply(b *testing.B) {
	c := &pullBenchmarkConn{remaining: b.N, from: receiverTestFrom()}
	total := 0
	ue := &UdpEndpoint{conn: c, poolKey: UdpEndpointKey{Dst: c.from},
		handler: func(_ *UdpEndpoint, data []byte, _ netip.AddrPort) error {
			total += len(data)
			return nil
		}}
	b.ReportAllocs()
	b.ResetTimer()
	ue.startReadLoop()
	b.StopTimer()
	if total != b.N*len(c.payload) {
		b.Fatalf("received %d bytes, want %d", total, b.N*len(c.payload))
	}
}
