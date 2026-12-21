/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/outbound/netproxy"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

type shortBudgetStubDnsForwarder struct {
	fn func(ctx context.Context, data []byte) (*dnsmessage.Msg, error)
}

func (s *shortBudgetStubDnsForwarder) ForwardDNS(ctx context.Context, data []byte) (*dnsmessage.Msg, error) {
	return s.fn(ctx, data)
}

func (s *shortBudgetStubDnsForwarder) Close() error { return nil }

func newTestDnsControllerForForwarder(t *testing.T, fn func(context.Context, []byte) (*dnsmessage.Msg, error)) (*DnsController, *dns.Upstream, *dialArgument, *cachedDnsForwarder) {
	t.Helper()
	dc := &DnsController{
		log:                logrus.New(),
		dnsControllerStore: newDnsControllerStore(),
	}
	up := &dns.Upstream{Scheme: dns.UpstreamScheme_UDP, Hostname: "1.1.1.1", Port: 53}
	arg := &dialArgument{
		l4proto:    consts.L4ProtoStr_UDP,
		ipversion:  consts.IpVersionStr_4,
		bestTarget: netip.MustParseAddrPort("1.1.1.1:53"),
	}
	key := newDnsForwarderKey(up, arg)
	entry := newCachedDnsForwarder(&shortBudgetStubDnsForwarder{fn: fn}, time.Now())
	dc.dnsForwarderCache.Store(key, entry)
	return dc, up, arg, entry
}

func packTestDNSQuery(t *testing.T, name string) []byte {
	t.Helper()
	var m dnsmessage.Msg
	m.SetQuestion(dnsmessage.Fqdn(name), dnsmessage.TypeA)
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return b
}

func TestForwardWithDialArgBudgetSkipsShortTimeoutEvidence(t *testing.T) {
	dc, up, arg, entry := newTestDnsControllerForForwarder(t, func(ctx context.Context, _ []byte) (*dnsmessage.Msg, error) {
		return nil, context.DeadlineExceeded
	})
	query := packTestDNSQuery(t, "example.com")

	_, err := dc.forwardWithDialArgBudget(context.Background(), consts.DefaultDialTimeout/2, up, arg, query)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if got := entry.consecutiveErrors.Load(); got != 0 {
		t.Fatalf("consecutiveErrors = %d, want 0 for short-budget timeout", got)
	}
	if entry.retired.Load() {
		t.Fatal("short-budget timeout must not retire forwarder")
	}

	// Full-budget timeout SHOULD count as failure evidence.
	_, err = dc.forwardWithDialArgBudget(context.Background(), consts.DefaultDialTimeout, up, arg, query)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if got := entry.consecutiveErrors.Load(); got != 1 {
		t.Fatalf("consecutiveErrors = %d, want 1 for full-budget timeout", got)
	}
}

func TestForwardWithDialArgTruncatedQuestionValidation(t *testing.T) {
	query := packTestDNSQuery(t, "example.com")

	// Questionless TC=1 must propagate ErrDNSTruncated without failing health.
	dc1, up1, arg1, entry1 := newTestDnsControllerForForwarder(t, func(context.Context, []byte) (*dnsmessage.Msg, error) {
		return &dnsmessage.Msg{MsgHdr: dnsmessage.MsgHdr{Response: true, Truncated: true}}, ErrDNSTruncated
	})
	if _, err := dc1.forwardWithDialArgBudget(context.Background(), consts.DefaultDialTimeout, up1, arg1, query); !errors.Is(err, ErrDNSTruncated) {
		t.Fatalf("questionless TC=1 err = %v, want ErrDNSTruncated", err)
	}
	if entry1.consecutiveErrors.Load() != 0 {
		t.Fatalf("questionless TC=1 must not count as failure, got %d", entry1.consecutiveErrors.Load())
	}

	// TC=1 echoing a DIFFERENT question must be rejected.
	dc2, up2, arg2, _ := newTestDnsControllerForForwarder(t, func(context.Context, []byte) (*dnsmessage.Msg, error) {
		var resp dnsmessage.Msg
		resp.SetQuestion(dnsmessage.Fqdn("other.invalid"), dnsmessage.TypeA)
		resp.Response = true
		resp.Truncated = true
		return &resp, ErrDNSTruncated
	})
	_, err := dc2.forwardWithDialArgBudget(context.Background(), consts.DefaultDialTimeout, up2, arg2, query)
	if err == nil || !strings.Contains(err.Error(), "does not echo") {
		t.Fatalf("mismatched TC=1 err = %v, want echo mismatch error", err)
	}
}

type fakeTimeoutUDPConn struct {
	net.Conn
	timeoutMode atomic.Bool
	closed      atomic.Bool
	lastID      atomic.Uint32
	deadline    atomic.Int64
}

func (c *fakeTimeoutUDPConn) Read(p []byte) (int, error) {
	if c.timeoutMode.Load() {
		return 0, context.DeadlineExceeded
	}
	var m dnsmessage.Msg
	m.SetQuestion(dnsmessage.Fqdn("example.com"), dnsmessage.TypeA)
	m.Id = uint16(c.lastID.Load())
	m.Response = true
	b, err := m.Pack()
	if err != nil {
		return 0, err
	}
	return copy(p, b), nil
}

func (c *fakeTimeoutUDPConn) Write(p []byte) (int, error) {
	if len(p) >= 2 {
		c.lastID.Store(uint32(p[0])<<8 | uint32(p[1]))
	}
	return len(p), nil
}

func (c *fakeTimeoutUDPConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *fakeTimeoutUDPConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *fakeTimeoutUDPConn) RemoteAddr() net.Addr               { return &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53} }
func (c *fakeTimeoutUDPConn) SetDeadline(t time.Time) error      { c.deadline.Store(t.UnixNano()); return nil }
func (c *fakeTimeoutUDPConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *fakeTimeoutUDPConn) SetWriteDeadline(t time.Time) error { return nil }

func TestDirectDoUDPRetiresAfterConsecutiveTimeouts(t *testing.T) {
	var dialed []*fakeTimeoutUDPConn
	d := &DoUDP{
		dialArgument: dialArgument{bestTarget: netip.MustParseAddrPort("1.1.1.1:53")},
		profile: UdpLifecycleProfile{
			Kind:                       UdpLifecycleKindDnsTransactional,
			PooledConnIdleTTL:          30 * time.Second,
			DiscardPooledConnOnTimeout: false,
		},
	}
	d.pool = newUdpConnPool(4, 4, func(ctx context.Context) (netproxy.Conn, error) {
		c := &fakeTimeoutUDPConn{}
		dialed = append(dialed, c)
		return c, nil
	})
	query := packTestDNSQuery(t, "example.com")

	// First timeout: socket survives in pool.
	d.pool.close()
	d.pool = newUdpConnPool(4, 4, func(ctx context.Context) (netproxy.Conn, error) {
		c := &fakeTimeoutUDPConn{}
		c.timeoutMode.Store(true)
		dialed = append(dialed, c)
		return c, nil
	})
	if _, err := d.ForwardDNS(context.Background(), query); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attempt 1 err = %v", err)
	}
	if len(dialed) != 1 || dialed[0].closed.Load() {
		t.Fatalf("direct UDP socket should survive first timeout (dialed=%d closed=%v)", len(dialed), dialed[0].closed.Load())
	}

	// Second consecutive timeout: socket is discarded.
	if _, err := d.ForwardDNS(context.Background(), query); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attempt 2 err = %v", err)
	}
	if !dialed[0].closed.Load() {
		t.Fatal("direct UDP socket must be discarded after 2 consecutive timeouts")
	}

	// Next query dials a fresh socket and a successful reply resets timeout count.
	d.pool.dialer = func(ctx context.Context) (netproxy.Conn, error) {
		c := &fakeTimeoutUDPConn{}
		dialed = append(dialed, c)
		return c, nil
	}
	if _, err := d.ForwardDNS(context.Background(), query); err != nil {
		t.Fatalf("attempt 3 (fresh healthy conn) err = %v", err)
	}
	if len(dialed) != 2 || dialed[1].closed.Load() {
		t.Fatalf("expected fresh healthy conn #2 to stay open (dialed=%d)", len(dialed))
	}
	// One timeout after a reply must NOT discard conn #2.
	dialed[1].timeoutMode.Store(true)
	if _, err := d.ForwardDNS(context.Background(), query); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attempt 4 err = %v", err)
	}
	if dialed[1].closed.Load() {
		t.Fatal("timeout counter should have been reset by healthy reply")
	}
}
