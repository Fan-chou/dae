// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestPipelineCancelIsolatesLateResponse(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	pc := newPipelinedConn(a)
	defer pc.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := b.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	query := func(c context.Context) ([]byte, chan error) {
		done := make(chan error, 1)
		go func() {
			msg, err := pc.RoundTrip(c, make([]byte, 12))
			if err == nil && msg.Rcode != 0 {
				err = errors.New("received retired reply")
			}
			done <- err
		}()
		wire := make([]byte, 14)
		if _, err := io.ReadFull(b, wire); err != nil {
			t.Fatal(err)
		}
		wire[4] |= 128
		return wire, done
	}
	short, stop := context.WithCancel(ctx)
	defer stop()
	old, abandoned := query(short)
	healthy, reply := query(ctx)
	stop()
	if err := <-abandoned; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if pc.retiredCount.Load() != 1 {
		t.Fatal("canceled ID not reserved")
	}
	next, later := query(ctx)
	if next[2] == old[2] && next[3] == old[3] {
		t.Fatal("ID reused")
	}
	old[5] = 3
	for _, wire := range [][]byte{old, healthy, next} {
		if _, err := b.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	for _, done := range []chan error{reply, later} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if pc.retiredCount.Load() != 0 || pc.pendingCount.Load() != 0 {
		t.Fatal("response ID leaked")
	}
}
