/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSniffUdpAfterClose(t *testing.T) {
	s := NewPacketSniffer(nil, time.Second)
	s.AppendData([]byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.AppendData([]byte{0x01, 0x02})
	d, err := s.SniffUdp()
	if d != "" {
		t.Fatalf("domain = %q, want empty", d)
	}
	if err != ErrNotApplicable {
		t.Fatalf("err = %v, want ErrNotApplicable", err)
	}
	if _, err := s.SniffQuic(); err != ErrNotApplicable {
		t.Fatalf("SniffQuic after Close: %v, want ErrNotApplicable", err)
	}
}

func TestSnifferConcurrentCloseAndAllocSafety(t *testing.T) {
	const workers = 16
	const iters = 100

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for range iters {
				client, server := net.Pipe()
				cs := NewConnSniffer(server, 50*time.Millisecond)

				var closeWG sync.WaitGroup
				closeWG.Add(3)
				go func() {
					defer closeWG.Done()
					_ = cs.Close()
				}()
				go func() {
					defer closeWG.Done()
					_ = cs.Close()
				}()
				go func() {
					defer closeWG.Done()
					var buf [16]byte
					_, _ = cs.Read(buf[:])
				}()
				closeWG.Wait()
				_ = client.Close()
			}
		}()
	}
	wg.Wait()
}

type serialCheckReader struct {
	inFlight atomic.Int32
	overlap  atomic.Bool
	entered  chan struct{}
	release  chan struct{}
}

func (r *serialCheckReader) Read(p []byte) (int, error) {
	if r.inFlight.Add(1) > 1 {
		r.overlap.Store(true)
	}
	defer r.inFlight.Add(-1)

	select {
	case r.entered <- struct{}{}:
	default:
	}
	<-r.release
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	return 1, nil
}

func TestSnifferSerializesUnderlyingReaderWithoutBlockingClose(t *testing.T) {
	reader := &serialCheckReader{
		entered: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	s := NewStreamSniffer(reader, time.Second)
	s.closeDataReady()

	var wg sync.WaitGroup
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			var buf [1]byte
			_, _ = s.Read(buf[:])
		}()
	}

	// Wait until the first Read is blocked inside the underlying io.Reader.
	<-reader.entered

	// Close must complete promptly while Read is blocked on the underlying reader.
	closed := make(chan error, 1)
	go func() {
		closed <- s.Close()
	}()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(time.Second):
		close(reader.release)
		t.Fatal("Close deadlocked while Read was blocked on underlying io.Reader")
	}

	close(reader.release)
	wg.Wait()

	if reader.overlap.Load() {
		t.Fatal("concurrent Sniffer.Read overlapped on underlying io.Reader")
	}
	var _ io.Reader = reader
}
