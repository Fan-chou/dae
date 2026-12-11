/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestPrefixedConnReadReturnsPrefetchedBytesWithoutBlocking(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	wantPrefix := []byte("PING")
	pc := &prefixedConn{
		Conn:   server,
		prefix: wantPrefix,
	}

	type readRes struct {
		data []byte
		err  error
	}
	done := make(chan readRes, 1)
	go func() {
		buf := make([]byte, 64)
		n, err := pc.Read(buf)
		done <- readRes{data: append([]byte(nil), buf[:n]...), err: err}
	}()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Read returned error: %v", res.err)
		}
		if !bytes.Equal(res.data, wantPrefix) {
			t.Fatalf("Read = %q, want %q", res.data, wantPrefix)
		}
	case <-time.After(time.Second):
		t.Fatal("prefixedConn.Read blocked waiting on underlying Conn.Read after serving prefix")
	}

	// Next Read must pass through to the underlying connection.
	wantNext := []byte("PONG")
	go func() {
		_, _ = client.Write(wantNext)
	}()
	buf := make([]byte, 64)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatalf("second Read failed: %v", err)
	}
	if !bytes.Equal(buf[:n], wantNext) {
		t.Fatalf("second Read = %q, want %q", buf[:n], wantNext)
	}
}
