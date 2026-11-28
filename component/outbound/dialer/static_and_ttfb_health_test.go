/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/sirupsen/logrus"
)

func TestBuiltinStaticDialerRemainsAliveUnderTrafficFailures(t *testing.T) {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	opt := &GlobalOption{Log: logger}
	directInner, directProp := NewDirectDialer(opt, true)
	d := NewDialerContext(context.Background(), directInner, opt, InstanceOption{DisableCheck: true}, directProp)
	t.Cleanup(func() { _ = d.Close() })

	tcp6 := &NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6}
	for i := 0; i < 20; i++ {
		d.ReportUnavailable(tcp6, fmt.Errorf("connect: network is unreachable"))
	}
	d.ObserveSilentFailure(tcp6)
	if !d.MustGetAlive(tcp6) {
		t.Fatal("builtin direct dialer must stay alive after traffic failures")
	}
	if got := d.AdmissionState(tcp6); got != AdmissionAlive {
		t.Fatalf("builtin direct admission = %v, want Alive", got)
	}
}

func TestNodeHealthTTFBUsesProbeBaselineAndIgnoresPooledSub10msHandshakes(t *testing.T) {
	var h nodeHealth
	now := time.Unix(1_700_000_000, 0)
	idx := IdxTcp4

	// Simulate AnyTLS pooled stream opens (~1-2ms) that previously poisoned handshake baseline.
	for i := 0; i < 5; i++ {
		if h.observeHandshake(idx, 2*time.Millisecond) {
			t.Fatal("sub-10ms pooled stream open must not trigger slow handshake")
		}
	}
	if h.handshakes[idx].baselineSamples != 0 {
		t.Fatalf("sub-10ms samples polluted handshake baseline: samples=%d", h.handshakes[idx].baselineSamples)
	}

	// Establish normal 72ms HK probe RTT baseline.
	for i := 0; i < nodeHealthBaselineMinN; i++ {
		h.observeProbe(idx, true, 72*time.Millisecond, now)
		now = now.Add(time.Second)
	}
	// Normal 88ms origin TTFB through a 72ms HK node must not be marked slow.
	if h.ttfbSlow(idx, 88*time.Millisecond) {
		t.Fatal("88ms TTFB on 72ms probe baseline must not be slow_first_byte")
	}
	// Genuinely slow 300ms TTFB must still be detected as slow.
	if !h.ttfbSlow(idx, 300*time.Millisecond) {
		t.Fatal("300ms TTFB on 72ms probe baseline should be slow_first_byte")
	}

	// Small absolute handshake jitter (20ms -> 35ms) must not trigger emergency probe.
	for i := 0; i < nodeHealthBaselineMinN; i++ {
		h.observeHandshake(idx, 20*time.Millisecond)
	}
	for i := 0; i < nodeHealthRTTSlowSamples; i++ {
		if h.observeHandshake(idx, 35*time.Millisecond) {
			t.Fatal("15ms absolute handshake jitter must not trigger emergency probe")
		}
	}
}
