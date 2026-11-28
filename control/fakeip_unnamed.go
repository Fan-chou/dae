/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

// ErrUnnamedFakeIP is returned when a destination falls inside the FakeIP
// prefix but LookBack finds no name. Fail-closed: never dial the fake address.
var ErrUnnamedFakeIP = errors.New("unnamed FakeIP")

const (
	unnamedFakeIPLogInterval    = time.Minute
	unnamedFakeIPLogMaxInterval = 30 * time.Minute
	unnamedFakeIPLogResetAfter  = 2 * unnamedFakeIPLogMaxInterval
	unnamedFakeIPLogBuckets     = 256
)

var (
	unnamedFakeIPUDPHits atomic.Uint64
	unnamedFakeIPTCPHits atomic.Uint64
)

type unnamedFakeIPLogSlot struct {
	addr       netip.Addr
	lastAt     time.Time
	interval   time.Duration
	suppressed uint64
}

type unnamedFakeIPLogGate struct {
	mu    sync.Mutex
	slots [unnamedFakeIPLogBuckets]unnamedFakeIPLogSlot
}

func unnamedFakeIPLogBucket(addr netip.Addr) uint32 {
	sum := fnv.New32a()
	b := addr.As16()
	_, _ = sum.Write(b[:])
	return sum.Sum32() % unnamedFakeIPLogBuckets
}

func nextUnnamedFakeIPLogInterval(current time.Duration) time.Duration {
	if current <= 0 {
		return unnamedFakeIPLogInterval
	}
	next := current * 2
	if next > unnamedFakeIPLogMaxInterval {
		return unnamedFakeIPLogMaxInterval
	}
	return next
}

// allow rate-limits repeated unnamed FakeIP warnings per bucket with exponential
// backoff for persistent destinations. When allowed, hits reports the total
// occurrences since the previous emitted log (including the current one), and
// interval reports the cooldown applied until the next emission.
func (g *unnamedFakeIPLogGate) allow(addr netip.Addr, now time.Time) (hits uint64, interval time.Duration, ok bool) {
	if !addr.IsValid() {
		return 1, 0, true
	}
	idx := unnamedFakeIPLogBucket(addr)

	g.mu.Lock()
	defer g.mu.Unlock()
	slot := &g.slots[idx]
	if !slot.lastAt.IsZero() {
		cooldown := slot.interval
		if cooldown <= 0 {
			cooldown = unnamedFakeIPLogInterval
		}
		elapsed := now.Sub(slot.lastAt)
		if elapsed < cooldown {
			slot.suppressed++
			return slot.suppressed + 1, cooldown, false
		}
		if slot.addr == addr {
			hits = slot.suppressed + 1
			if elapsed >= unnamedFakeIPLogResetAfter {
				interval = unnamedFakeIPLogInterval
			} else {
				interval = nextUnnamedFakeIPLogInterval(cooldown)
			}
			slot.lastAt = now
			slot.interval = interval
			slot.suppressed = 0
			return hits, interval, true
		}
	}

	slot.addr = addr
	slot.lastAt = now
	slot.interval = unnamedFakeIPLogInterval
	slot.suppressed = 0
	return 1, slot.interval, true
}

var unnamedFakeIPLogs unnamedFakeIPLogGate

func unnamedFakeIPError(addr netip.Addr) error {
	if !addr.IsValid() {
		return ErrUnnamedFakeIP
	}
	return fmt.Errorf("%w %s", ErrUnnamedFakeIP, addr)
}

func (c *ControlPlane) logUnnamedFakeIP(proto string, src, dst netip.AddrPort, err error) {
	if proto == "udp" {
		unnamedFakeIPUDPHits.Add(1)
	} else {
		unnamedFakeIPTCPHits.Add(1)
	}
	if c == nil || c.log == nil || !c.log.IsLevelEnabled(logrus.WarnLevel) {
		return
	}
	hits, interval, ok := unnamedFakeIPLogs.allow(dst.Addr(), time.Now())
	if !ok {
		return
	}
	fields := logrus.Fields{
		"src":       src.String(),
		"dst":       dst.String(),
		"proto":     proto,
		"sport":     src.Port(),
		"dport":     dst.Port(),
		"hit_count": hits,
		"error":     err.Error(),
	}
	if interval > 0 {
		fields["log_interval"] = interval.String()
	}
	if store := c.fakeIPStore(); store != nil {
		active, _ := store.Prefixes()
		if len(active) > 0 && active[0].IsValid() {
			fields["pool_v4"] = active[0].String()
		}
		if len(active) > 1 && active[1].IsValid() {
			fields["pool_v6"] = active[1].String()
		}
	}
	c.log.WithFields(fields).Warn("unnamed FakeIP")
}
