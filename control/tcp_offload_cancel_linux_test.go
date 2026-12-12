//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
package control

import (
	"context"
	"net"
	"testing"
	"time"
)

// Include only wakeup and final accounting. Recreate the sockets per sample
// because canceling an offloaded session shuts down both sockets.
func BenchmarkOffloadCancel(b *testing.B) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer listener.Close()
	var elapsed time.Duration
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		z, err := listener.Accept()
		if err != nil {
			b.Fatal(err)
		}
		s := &tcpRelayOffloadSession{left: a.(*net.TCPConn), right: z.(*net.TCPConn)}
		if s.leftFD, err = tcpConnFD(s.left); err != nil {
			b.Fatal(err)
		}
		if s.rightFD, err = tcpConnFD(s.right); err != nil {
			b.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { _, _, err := s.Run(ctx); done <- err }()
		time.Sleep(15 * time.Millisecond)
		start := time.Now()
		cancel()
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		elapsed += time.Since(start)
	}
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "cancel-ns/op")
}
