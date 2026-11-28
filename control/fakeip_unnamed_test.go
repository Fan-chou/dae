/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestUnnamedFakeIPErrorSentinel(t *testing.T) {
	addr := netip.MustParseAddr("198.18.0.1")
	err := unnamedFakeIPError(addr)
	if !errors.Is(err, ErrUnnamedFakeIP) {
		t.Fatalf("unnamedFakeIPError() = %v, want ErrUnnamedFakeIP", err)
	}
}

func TestUnnamedFakeIPLogGateReportsSuppressedHitsAndBacksOff(t *testing.T) {
	var g unnamedFakeIPLogGate
	addr := netip.MustParseAddr("198.18.0.7")
	now := time.Unix(1_700_000_000, 0)

	hits, interval, ok := g.allow(addr, now)
	if !ok || hits != 1 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("first allow = (%d, %v, %v), want (1, %v, true)", hits, interval, ok, unnamedFakeIPLogInterval)
	}

	hits, interval, ok = g.allow(addr, now.Add(10*time.Second))
	if ok || hits != 2 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("second allow within window = (%d, %v, %v), want (2, %v, false)", hits, interval, ok, unnamedFakeIPLogInterval)
	}

	hits, interval, ok = g.allow(addr, now.Add(20*time.Second))
	if ok || hits != 3 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("third allow within window = (%d, %v, %v), want (3, %v, false)", hits, interval, ok, unnamedFakeIPLogInterval)
	}

	// Next emission after the initial 1m cooldown carries the 2 suppressed hits + this hit = 3,
	// and doubles the cooldown to 2m.
	t1 := now.Add(unnamedFakeIPLogInterval + time.Second)
	hits, interval, ok = g.allow(addr, t1)
	if !ok || hits != 3 || interval != 2*unnamedFakeIPLogInterval {
		t.Fatalf("allow after first window = (%d, %v, %v), want (3, %v, true)", hits, interval, ok, 2*unnamedFakeIPLogInterval)
	}

	// An event at +90s is suppressed under the 2m backed-off cooldown.
	hits, interval, ok = g.allow(addr, t1.Add(90*time.Second))
	if ok || hits != 2 || interval != 2*unnamedFakeIPLogInterval {
		t.Fatalf("allow within 2m backoff = (%d, %v, %v), want (2, %v, false)", hits, interval, ok, 2*unnamedFakeIPLogInterval)
	}

	// After 2m cooldown expires, emits with hit_count=2 and doubles to 4m.
	t2 := t1.Add(2*unnamedFakeIPLogInterval + time.Second)
	hits, interval, ok = g.allow(addr, t2)
	if !ok || hits != 2 || interval != 4*unnamedFakeIPLogInterval {
		t.Fatalf("allow after 2m backoff = (%d, %v, %v), want (2, %v, true)", hits, interval, ok, 4*unnamedFakeIPLogInterval)
	}

	// Repeated emissions cap at unnamedFakeIPLogMaxInterval (30m).
	cur := t2
	expected := []time.Duration{
		8 * time.Minute,
		16 * time.Minute,
		unnamedFakeIPLogMaxInterval,
		unnamedFakeIPLogMaxInterval,
	}
	prevInterval := 4 * time.Minute
	for _, want := range expected {
		cur = cur.Add(prevInterval + time.Second)
		hits, interval, ok = g.allow(addr, cur)
		if !ok || hits != 1 || interval != want {
			t.Fatalf("backed-off allow = (%d, %v, %v), want (1, %v, true)", hits, interval, ok, want)
		}
		prevInterval = interval
	}

	// Quiet period >= unnamedFakeIPLogResetAfter resets backoff back to initial interval,
	// while still preserving any hits suppressed earlier in the cooldown.
	_, _, ok = g.allow(addr, cur.Add(time.Minute))
	if ok {
		t.Fatal("expected hit within 30m cooldown to be suppressed")
	}
	cur = cur.Add(unnamedFakeIPLogResetAfter)
	hits, interval, ok = g.allow(addr, cur)
	if !ok || hits != 2 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("allow after quiet reset = (%d, %v, %v), want (2, %v, true)", hits, interval, ok, unnamedFakeIPLogInterval)
	}
}

func TestUnnamedFakeIPLogGateRateLimitsCollidingAddrs(t *testing.T) {
	var g unnamedFakeIPLogGate
	first := netip.MustParseAddr("198.18.0.1")
	second, ok := collidingUnnamedFakeIP(first)
	if !ok {
		t.Fatal("could not find a second FakeIP in the same log bucket")
	}
	now := time.Unix(1_700_000_000, 0)
	hits, interval, allowed := g.allow(first, now)
	if !allowed || hits != 1 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("first allow = (%d, %v, %v), want (1, %v, true)", hits, interval, allowed, unnamedFakeIPLogInterval)
	}
	hits, interval, allowed = g.allow(second, now.Add(time.Second))
	if allowed || hits != 2 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("colliding addr within window = (%d, %v, %v), want (2, %v, false)", hits, interval, allowed, unnamedFakeIPLogInterval)
	}

	// Once the bucket's cooldown expires, a colliding new destination gets a fresh count and initial cooldown.
	hits, interval, allowed = g.allow(second, now.Add(unnamedFakeIPLogInterval+time.Second))
	if !allowed || hits != 1 || interval != unnamedFakeIPLogInterval {
		t.Fatalf("colliding addr after window = (%d, %v, %v), want (1, %v, true)", hits, interval, allowed, unnamedFakeIPLogInterval)
	}
}

func TestLogUnnamedFakeIPSkipsGateWhenWarnDisabledAndLogsInterval(t *testing.T) {
	dst := netip.MustParseAddrPort("198.18.99.42:41641")
	src := netip.MustParseAddrPort("192.168.124.202:55965")
	idx := unnamedFakeIPLogBucket(dst.Addr())
	unnamedFakeIPLogs.mu.Lock()
	prev := unnamedFakeIPLogs.slots[idx]
	unnamedFakeIPLogs.slots[idx] = unnamedFakeIPLogSlot{}
	unnamedFakeIPLogs.mu.Unlock()
	t.Cleanup(func() {
		unnamedFakeIPLogs.mu.Lock()
		unnamedFakeIPLogs.slots[idx] = prev
		unnamedFakeIPLogs.mu.Unlock()
	})

	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetLevel(logrus.ErrorLevel)
	cp := &ControlPlane{log: logger}

	cp.logUnnamedFakeIP("udp", src, dst, unnamedFakeIPError(dst.Addr()))
	if buf.Len() != 0 {
		t.Fatalf("expected no log at ErrorLevel, got %q", buf.String())
	}

	logger.SetLevel(logrus.WarnLevel)
	cp.logUnnamedFakeIP("udp", src, dst, unnamedFakeIPError(dst.Addr()))
	out := buf.String()
	if !strings.Contains(out, "hit_count=1") || !strings.Contains(out, "log_interval=1m0s") {
		t.Fatalf("unexpected log output: %q", out)
	}
}

func collidingUnnamedFakeIP(first netip.Addr) (netip.Addr, bool) {
	want := unnamedFakeIPLogBucket(first)
	for i := 2; i < 1<<16; i++ {
		candidate := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		if candidate != first && unnamedFakeIPLogBucket(candidate) == want {
			return candidate, true
		}
	}
	return netip.Addr{}, false
}
