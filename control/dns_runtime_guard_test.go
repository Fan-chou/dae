/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"sync"
	"testing"
	"time"

	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

func TestDNSListenerAddrConcurrentHandover(t *testing.T) {
	rt := &controlPlaneDNSRuntime{}
	l1, err := NewDNSListener(logrus.New(), "udp://127.0.0.1:5353", nil)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := NewDNSListener(logrus.New(), "udp://127.0.0.1:5354", nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					_ = rt.DNSListenerAddr()
				}
			}
		}()
	}
	for i := 0; i < 500; i++ {
		rt.setDNSListener(l1)
		rt.setDNSListener(nil)
		rt.setDNSListener(l2)
	}
	close(done)
	wg.Wait()
	if got := rt.DNSListenerAddr(); got != "127.0.0.1:5354" {
		t.Fatalf("DNSListenerAddr() = %q, want 127.0.0.1:5354", got)
	}
}

func TestDNSHandleErrorLogRateLimit(t *testing.T) {
	h := &dnsHandler{}
	t0 := time.Now().UnixNano()
	allowed, suppressed := h.allowHandleErrorLog(t0)
	if !allowed || suppressed != 0 {
		t.Fatalf("first call = (%v, %d), want (true, 0)", allowed, suppressed)
	}
	for i := 0; i < 3; i++ {
		allowed, _ = h.allowHandleErrorLog(t0 + int64(time.Second))
		if allowed {
			t.Fatalf("expected call %d inside interval to be suppressed", i)
		}
	}
	allowed, suppressed = h.allowHandleErrorLog(t0 + dnsHandleErrorLogInterval + 1)
	if !allowed || suppressed != 3 {
		t.Fatalf("after interval = (%v, %d), want (true, 3)", allowed, suppressed)
	}
}

func TestFixedDomainZeroTTLDoesNotStoreExpiredEntry(t *testing.T) {
	var projected int
	ctrl := &DnsController{dnsControllerStore: newDnsControllerStore()}
	ctrl.runtimeState.Store(&dnsControllerRuntimeState{
		fixedDomainTtl: map[string]int{"nocache.example": 0},
		newCache: func(fqdn string, ans, ns, extra []dnsmessage.RR, dl, orig time.Time) (*DnsCache, error) {
			return &DnsCache{Answer: ans, Deadline: dl, OriginalDeadline: orig}, nil
		},
		cacheAccessCallback: func(*DnsCache) error {
			projected++
			return nil
		},
	})
	if err := ctrl.UpdateDnsCacheTtl("nocache.example.", dnsmessage.TypeA, nil, nil, nil, 300); err != nil {
		t.Fatalf("UpdateDnsCacheTtl error = %v", err)
	}
	if projected != 1 {
		t.Fatalf("expected BPF projection callback to run once, got %d", projected)
	}
	if size := ctrl.dnsCacheSize.Load(); size != 0 {
		t.Fatalf("expected dnsCacheSize=0 for fixed_domain_ttl: 0, got %d", size)
	}
}
