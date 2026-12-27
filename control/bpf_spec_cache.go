/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"sync"
	"time"
	"weak"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const kernelBTFCacheIdleTTL = 10 * time.Second

type bpfSpecCache struct {
	mu       sync.Mutex
	specWeak weak.Pointer[ebpf.CollectionSpec]
	btfCache *btf.Cache
	timer    *time.Timer
	ttl      time.Duration
	flushFn  func()
	loadFn   func() (*ebpf.CollectionSpec, error)
}

func newBPFSpecCache(ttl time.Duration, loadFn func() (*ebpf.CollectionSpec, error), flushFn func()) *bpfSpecCache {
	return &bpfSpecCache{
		ttl:     ttl,
		loadFn:  loadFn,
		flushFn: flushFn,
	}
}

func (c *bpfSpecCache) load() (*ebpf.CollectionSpec, error) {
	c.mu.Lock()
	if spec := c.specWeak.Value(); spec != nil {
		c.resetTimerLocked()
		c.mu.Unlock()
		return spec, nil
	}
	loadFn := c.loadFn
	c.mu.Unlock()

	spec, err := loadFn()
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.specWeak = weak.Make(spec)
	c.resetTimerLocked()
	c.mu.Unlock()
	return spec, nil
}

func (c *bpfSpecCache) kernelBTF() (*btf.Spec, error) {
	c.mu.Lock()
	cache := c.btfCache
	if cache == nil {
		cache = btf.NewCache()
		c.btfCache = cache
	}
	c.resetTimerLocked()
	c.mu.Unlock()
	return cache.Kernel()
}

func (c *bpfSpecCache) resetTimerLocked() {
	if c.ttl <= 0 {
		return
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timer = time.AfterFunc(c.ttl, func() {
		c.mu.Lock()
		c.specWeak = weak.Pointer[ebpf.CollectionSpec]{}
		c.btfCache = nil
		c.timer = nil
		flush := c.flushFn
		c.mu.Unlock()
		if flush != nil {
			flush()
		}
	})
}

func (c *bpfSpecCache) flushNow() {
	c.mu.Lock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.specWeak = weak.Pointer[ebpf.CollectionSpec]{}
	c.btfCache = nil
	flush := c.flushFn
	c.mu.Unlock()
	if flush != nil {
		flush()
	}
}

var sharedBPFSpecCache = newBPFSpecCache(kernelBTFCacheIdleTTL, loadBpf, nil)
