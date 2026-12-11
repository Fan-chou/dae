/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"
)

type writeTimeoutTestConn struct {
	mu            sync.Mutex
	writeDeadline time.Time
	closed        atomic.Bool
	blockWrite    bool
	writeStarted  chan struct{}
}

func (c *writeTimeoutTestConn) Read(b []byte) (int, error) {
	// Block until closed so readLoop stays alive without EOF.
	for !c.closed.Load() {
		time.Sleep(2 * time.Millisecond)
	}
	return 0, io.EOF
}

func (c *writeTimeoutTestConn) Write(b []byte) (int, error) {
	if c.writeStarted != nil {
		select {
		case c.writeStarted <- struct{}{}:
		default:
		}
	}
	if !c.blockWrite {
		return len(b), nil
	}
	c.mu.Lock()
	dl := c.writeDeadline
	c.mu.Unlock()
	if !dl.IsZero() {
		if d := time.Until(dl); d > 0 {
			time.Sleep(d + 2*time.Millisecond)
		}
	}
	// Simulate a partial frame write followed by deadline timeout.
	return 1, context.DeadlineExceeded
}

func (c *writeTimeoutTestConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *writeTimeoutTestConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *writeTimeoutTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 853}
}
func (c *writeTimeoutTestConn) SetDeadline(t time.Time) error {
	return c.SetWriteDeadline(t)
}
func (c *writeTimeoutTestConn) SetReadDeadline(t time.Time) error { return nil }
func (c *writeTimeoutTestConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func TestPipelinedConnWriteTimeoutClosesDesynchronizedConn(t *testing.T) {
	req := new(dnsmessage.Msg)
	req.SetQuestion("write-timeout.example.com.", dnsmessage.TypeA)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Pre-write context cancellation must leave the pooled conn alive.
	cleanConn := &writeTimeoutTestConn{}
	cleanPC := newPipelinedConn(cleanConn)
	defer cleanPC.Close()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cleanPC.RoundTrip(canceledCtx, wire); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-write canceled RoundTrip err = %v, want context.Canceled", err)
	}
	if cleanConn.closed.Load() {
		t.Fatal("pre-write context cancel unexpectedly closed a clean pooled connection")
	}
	select {
	case <-cleanPC.closed:
		t.Fatal("pre-write context cancel unexpectedly closed pipelinedConn")
	default:
	}

	// Case 2: Write timeout after partial write (with ctx.Err() != nil) MUST
	// close the connection inside RoundTrip so ForwardDNS does not keep it pooled.
	badConn := &writeTimeoutTestConn{blockWrite: true, writeStarted: make(chan struct{}, 1)}
	badPC := newPipelinedConn(badConn)
	defer badPC.Close()

	ctx, cancelTimeout := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelTimeout()
	_, err = badPC.RoundTrip(ctx, wire)
	if err == nil {
		t.Fatal("expected write timeout error")
	}
	if ctx.Err() == nil {
		t.Fatal("expected caller ctx to be expired after write timeout")
	}
	if !badConn.closed.Load() {
		t.Fatal("underlying conn was NOT closed after partial write timeout; desynchronized TCP/TLS frame would remain pooled")
	}
	select {
	case <-badPC.closed:
	default:
		t.Fatal("pipelinedConn was NOT closed after partial write timeout; desynchronized TCP/TLS frame would remain pooled")
	}
}

type writeContentionTestConn struct {
	writeCalls   atomic.Int32
	closed       atomic.Bool
	firstEntered chan struct{}
	releaseFirst chan struct{}
	replyReady   chan []byte
	readBuf      []byte
}

func (c *writeContentionTestConn) Read(b []byte) (int, error) {
	if len(c.readBuf) == 0 {
		frame, ok := <-c.replyReady
		if !ok {
			return 0, io.EOF
		}
		c.readBuf = frame
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *writeContentionTestConn) Write(b []byte) (int, error) {
	n := c.writeCalls.Add(1)
	if n == 1 {
		close(c.firstEntered)
		<-c.releaseFirst
		// Echo back a valid DNS reply with the exact wire ID written by Request A.
		var req dnsmessage.Msg
		if err := req.Unpack(b[2:]); err == nil {
			resp := new(dnsmessage.Msg)
			resp.SetReply(&req)
			if packed, err := resp.Pack(); err == nil {
				frame := make([]byte, 2+len(packed))
				frame[0] = byte(len(packed) >> 8)
				frame[1] = byte(len(packed))
				copy(frame[2:], packed)
				c.replyReady <- frame
			}
		}
	}
	return len(b), nil
}

func (c *writeContentionTestConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.replyReady)
	}
	return nil
}

func (c *writeContentionTestConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *writeContentionTestConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 853}
}
func (c *writeContentionTestConn) SetDeadline(time.Time) error      { return nil }
func (c *writeContentionTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *writeContentionTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestPipelinedConnCanceledWhileWaitingForWriteLockDoesNotCloseConn(t *testing.T) {
	req := new(dnsmessage.Msg)
	req.SetQuestion("lock-contention.example.com.", dnsmessage.TypeA)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}

	conn := &writeContentionTestConn{
		firstEntered: make(chan struct{}),
		releaseFirst: make(chan struct{}),
		replyReady:   make(chan []byte, 4),
	}
	pc := newPipelinedConn(conn)
	defer pc.Close()

	// Request A acquires writeMu and blocks inside Write.
	resA := make(chan error, 1)
	go func() {
		_, err := pc.RoundTrip(context.Background(), wire)
		resA <- err
	}()
	select {
	case <-conn.firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("request A did not enter Write")
	}

	// Request B passes the pre-lock ctx.Err() check, then blocks on pc.writeMu.
	ctxB, cancelB := context.WithCancel(context.Background())
	resB := make(chan error, 1)
	go func() {
		_, err := pc.RoundTrip(ctxB, wire)
		resB <- err
	}()
	// Give Request B a brief moment to block on pc.writeMu, then cancel it.
	time.Sleep(15 * time.Millisecond)
	cancelB()
	time.Sleep(10 * time.Millisecond)

	// Release Request A: A must succeed, B must return context.Canceled without
	// writing or closing the healthy shared connection.
	close(conn.releaseFirst)

	if err := <-resB; !errors.Is(err, context.Canceled) {
		t.Fatalf("request B err = %v, want context.Canceled", err)
	}
	if err := <-resA; err != nil {
		t.Fatalf("request A failed due to canceled waiter B: %v", err)
	}
	if conn.writeCalls.Load() != 1 {
		t.Fatalf("expected only request A to call Write (1), got %d", conn.writeCalls.Load())
	}
	if conn.closed.Load() {
		t.Fatal("shared connection was closed by request B canceled while waiting on writeMu")
	}
}
