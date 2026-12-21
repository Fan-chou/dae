/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type stagedReadProbe struct {
	chunks    [][]byte
	idx       int
	readSizes []int
	onRead    func()
}

func (p *stagedReadProbe) Read(b []byte) (int, error) {
	p.readSizes = append(p.readSizes, len(b))
	if p.onRead != nil {
		p.onRead()
	}
	if p.idx >= len(p.chunks) {
		return 0, io.EOF
	}
	c := p.chunks[p.idx]
	n := copy(b, c)
	if n < len(c) {
		p.chunks[p.idx] = c[n:]
	} else {
		p.idx++
	}
	return n, nil
}

func TestRelayCopyBlockingPromotesAndDemotesBuffer(t *testing.T) {
	prevNow := relayNow
	t.Cleanup(func() { relayNow = prevNow })

	var fakeClock atomic.Int64
	fakeClock.Store(time.Unix(100, 0).UnixNano())
	relayNow = func() time.Time { return time.Unix(0, fakeClock.Load()) }

	step := 0
	src := &stagedReadProbe{
		chunks: [][]byte{
			bytes.Repeat([]byte("a"), relayStageBufferSize),
			bytes.Repeat([]byte("b"), 8192),
			bytes.Repeat([]byte("c"), 100), // simulates idle read -> demote back to stage
			bytes.Repeat([]byte("d"), 100),
		},
		onRead: func() {
			step++
			if step == 3 {
				// Advance clock inside the 3rd read (which uses full 32 KiB buffer).
				fakeClock.Add((relayStageIdle + 10*time.Millisecond).Nanoseconds())
			}
		},
	}
	var dst bytes.Buffer
	n, err := relayCopyBlocking(context.Background(), &dst, src, nil, nil)
	if err != nil {
		t.Fatalf("relayCopyBlocking err = %v", err)
	}
	wantTotal := int64(relayStageBufferSize + 8192 + 100 + 100)
	if n != wantTotal {
		t.Fatalf("copied = %d, want %d", n, wantTotal)
	}
	wantSizes := []int{
		relayStageBufferSize, // initial stage read fills -> promote
		relayCopyBufferSize,  // full read stays active (waited 0)
		relayCopyBufferSize,  // waited >= relayStageIdle -> demote
		relayStageBufferSize, // back on stage buffer
		relayStageBufferSize, // EOF read on stage buffer
	}
	if len(src.readSizes) != len(wantSizes) {
		t.Fatalf("readSizes = %v, want %v", src.readSizes, wantSizes)
	}
	for i := range wantSizes {
		if src.readSizes[i] != wantSizes[i] {
			t.Fatalf("readSizes[%d] = %d, want %d (all=%v)", i, src.readSizes[i], wantSizes[i], src.readSizes)
		}
	}
}

type panicOnReadConn struct {
	net.Conn
}

func (p panicOnReadConn) Read([]byte) (int, error) { panic("boom-inline") }
func (p panicOnReadConn) Close() error             { return nil }
func (p panicOnReadConn) SetReadDeadline(time.Time) error {
	return nil
}

func TestRelayCoreInlinePanicStopsPeerDirection(t *testing.T) {
	leftA, leftB := net.Pipe()
	rightA, rightB := net.Pipe()
	t.Cleanup(func() {
		_ = leftA.Close()
		_ = leftB.Close()
		_ = rightA.Close()
		_ = rightB.Close()
	})

	core := newRelayCore(panicOnReadConn{Conn: leftA}, rightA, defaultRelayCopyEngine{}, nil, nil)
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = core.run(context.Background())
	}()
	if recovered != "boom-inline" {
		t.Fatalf("recovered = %v, want boom-inline", recovered)
	}
}
