// SPDX-License-Identifier: AGPL-3.0-only

package sniffing

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

type fragmentConn struct{ *deadlineConn }

func (c fragmentConn) Read(p []byte) (int, error) { return c.deadlineConn.Read(p[:min(16, len(p))]) }

func splitHelloRecords(data []byte) []byte {
	var out []byte
	for payload := data[5 : 5+int(binary.BigEndian.Uint16(data[3:5]))]; len(payload) > 0; {
		n := min(len(payload), 8)
		out = append(out, 22, 3, 3, 0, byte(n))
		out = append(out, payload[:n]...)
		payload = payload[n:]
	}
	return out
}

func BenchmarkFragmentedSniff(b *testing.B) {
	for _, tc := range []struct {
		name string
		data []byte
		host string
	}{
		{"HTTP", []byte("GET / HTTP/1.1\r\n" + strings.Repeat("X-Header: abcdefghijklmnop\r\n", 256) + "Host: example.org\r\n\r\n"), "example.org"},
		{"TLS", splitHelloRecords(tlsStreamGoogle), "www.google.com"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				s := NewStreamSniffer(fragmentConn{newDeadlineConn(tc.data)}, time.Second)
				host, err := s.SniffTcp()
				_ = s.Close()
				if err != nil || host != tc.host {
					b.Fatalf("%s %v", host, err)
				}
			}
		})
	}
}
