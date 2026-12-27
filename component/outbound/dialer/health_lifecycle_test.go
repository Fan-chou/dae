/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/sirupsen/logrus"
)

func TestNotifyHealthCheckResultClearsQuicDCIDOnlyOnRevival(t *testing.T) {
	prev := notifyQuicDcidCacheClearImpl.Load()
	var clears atomic.Int32
	SetQuicDcidCacheClearFunc(func() {
		clears.Add(1)
	})
	t.Cleanup(func() {
		if fn, ok := prev.(func()); ok && fn != nil {
			SetQuicDcidCacheClearFunc(fn)
		}
	})

	d := NewDialer(nil, &GlobalOption{Log: logrus.New(), CheckInterval: time.Second}, InstanceOption{DisableCheck: true}, &Property{Name: "node-a"})
	defer d.Close()
	nt := &NetworkType{L4Proto: consts.L4ProtoStr_UDP, IpVersion: consts.IpVersionStr_4}

	d.NotifyHealthCheckResult(nt, true, false)
	if got := clears.Load(); got != 0 {
		t.Fatalf("routine healthy check cleared QUIC DCID cache %d time(s), want 0", got)
	}

	d.NotifyHealthCheckResult(nt, true, true)
	if got := clears.Load(); got != 1 {
		t.Fatalf("revival check cleared QUIC DCID cache %d time(s), want 1", got)
	}
}

func TestActivateCheckRaceWithUnusedExit(t *testing.T) {
	log := logrus.New()
	log.SetLevel(logrus.PanicLevel)
	d := NewDialer(nil, &GlobalOption{Log: log, CheckInterval: time.Second}, InstanceOption{DisableCheck: false}, &Property{Name: "node-race"})
	defer d.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				d.ActivateCheck()
			}
		}()
	}
	wg.Wait()
}
