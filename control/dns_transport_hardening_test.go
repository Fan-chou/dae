/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	stderrors "errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

type stubUDPDialer struct {
	dials atomic.Int32
}

func (d *stubUDPDialer) DialContext(context.Context, string, string) (netproxy.Conn, error) {
	d.dials.Add(1)
	return nil, stderrors.New("stub dial error")
}

func TestDoUDPConcurrentGetPoolAndCloseNoRace(t *testing.T) {
	stub := &stubUDPDialer{}
	u := &DoUDP{
		dialArgument: dialArgument{
			bestDialer: &dialer.Dialer{Dialer: stub},
		},
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = u.getPool()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = u.Close()
	}()
	wg.Wait()

	// After Close, getPool must return nil and never recreate the pool.
	if p, _ := u.getPool(); p != nil {
		t.Fatal("DoUDP.getPool recreated pool after Close")
	}
	if _, err := u.ForwardDNS(context.Background(), make([]byte, 12)); !stderrors.Is(err, net.ErrClosed) {
		t.Fatalf("ForwardDNS after Close err = %v, want net.ErrClosed", err)
	}
}

func TestDoTCPAndDoTLSCanceledCtxDoesNotRetryOrDial(t *testing.T) {
	stub := &stubUDPDialer{}
	d := &dialer.Dialer{Dialer: stub}
	tcp := &DoTCP{
		dialArgument: dialArgument{bestDialer: d},
	}
	defer func() { _ = tcp.Close() }()

	tlsU := &DoTLS{
		dialArgument: dialArgument{bestDialer: d},
	}
	defer func() { _ = tlsU.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := tcp.ForwardDNS(ctx, make([]byte, 12)); !stderrors.Is(err, context.Canceled) {
		t.Fatalf("DoTCP.ForwardDNS canceled err = %v, want context.Canceled", err)
	}
	if _, err := tlsU.ForwardDNS(ctx, make([]byte, 12)); !stderrors.Is(err, context.Canceled) {
		t.Fatalf("DoTLS.ForwardDNS canceled err = %v, want context.Canceled", err)
	}
	if got := stub.dials.Load(); got != 0 {
		t.Fatalf("canceled ForwardDNS dialed %d times, want 0", got)
	}
}
