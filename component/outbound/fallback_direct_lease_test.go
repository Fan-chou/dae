/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package outbound

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/sirupsen/logrus"
)

func TestFallbackDirectLeaseGenAndRecovery(t *testing.T) {
	opt := &dialer.GlobalOption{
		Log:            logrus.New(),
		CheckInterval:  30 * time.Second,
		CheckTolerance: 50 * time.Millisecond,
	}
	directD := newDirectDialer(opt, true)
	proxyD := dialer.NewDialer(noopTestDialer{}, opt, dialer.InstanceOption{DisableCheck: true}, &dialer.Property{
		Name: "proxy-a",
		Link: "ss://aes-128-gcm:pass@192.0.2.1:8388",
	})
	t.Cleanup(func() {
		directD.Close()
		proxyD.Close()
	})

	nt := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}

	pureDirect := NewDialerGroup(opt, "direct", []*dialer.Dialer{directD}, newEmptyAnnotations(1), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fixed}, nil)
	defer pureDirect.Close()
	if got := pureDirect.FallbackDirectLeaseGen(directD, nt); got != 0 {
		t.Fatalf("pure direct group lease gen = %d, want 0", got)
	}

	group := NewDialerGroup(opt, "fallback-group", []*dialer.Dialer{proxyD, directD}, newEmptyAnnotations(2), DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, nil)
	defer group.Close()

	var recoveredGen atomic.Uint64
	group.SetFallbackDirectRecoverCallback(func(gen uint64) {
		recoveredGen.Store(gen)
	})

	// Proxy is rank-0; selecting direct means degraded fallback.
	gen := group.FallbackDirectLeaseGen(directD, nt)
	if gen == 0 {
		t.Fatal("expected non-zero lease gen for degraded fallback direct")
	}

	// Simulate proxy becoming alive and triggering recovery check.
	proxyD.NotifyHealthCheckResult(nt, true, true)
	group.checkFallbackDirectRecovery(nt)
	if got := recoveredGen.Load(); got <= gen {
		t.Fatalf("expected recovery callback gen > %d, got %d", gen, got)
	}
}
