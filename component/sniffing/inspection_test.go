/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"net"
	"testing"
	"time"
)

// Use the production deadline path without measuring socket scheduling.
type inspectionConn struct {
	net.Conn
	input bytes.Reader
	chunk int
}

func (c *inspectionConn) Read(p []byte) (int, error) {
	if c.chunk > 0 && len(p) > c.chunk {
		p = p[:c.chunk]
	}
	return c.input.Read(p)
}
func (*inspectionConn) SetReadDeadline(time.Time) error { return nil }
func (*inspectionConn) Close() error                    { return nil }

func inspectionHTTP(size int) []byte {
	const first = "GET / HTTP/1.1\r\nX-Extra: "
	const last = "\r\nHost: example.com\r\n\r\n"
	return append(append([]byte(first), bytes.Repeat([]byte{'x'}, size-len(first)-len(last))...), last...)
}

func BenchmarkTCPInspection(b *testing.B) {
	for _, tc := range []struct {
		name  string
		input []byte
		chunk int
	}{
		{"HTTP", inspectionHTTP(256), 0},
		{"TLS", tlsCurlIpsb, 0},
		{"FragmentedHTTP", inspectionHTTP(16 << 10), 512},
		{"OversizeHTTP", inspectionHTTP(128 << 10), 512},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := &inspectionConn{chunk: tc.chunk}
			b.ReportAllocs()
			for b.Loop() {
				c.input.Reset(tc.input)
				s := NewStreamSniffer(c, time.Second)
				host, err := s.SniffTcp()
				if len(tc.input) <= 32<<10 && (err != nil || host == "") {
					b.Fatalf("host=%q err=%v", host, err)
				}
				if err := s.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
