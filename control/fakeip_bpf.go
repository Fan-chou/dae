/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
)

// Serialize map publication and pruning with range switches. Keep an
// independent map handle only while retired DNS prefixes exist: the owning
// control plane can be ejected and closed while the store is still serving.
// mu precedes FakeIPStore.mu. No map syscall runs under the store lock.
type fakeIPKernelPrefixes struct {
	mu sync.Mutex
	m  *ebpf.Map
	// Protected by FakeIPStore.mu so packet classification sees the same
	// prefixes until the kernel confirms their removal.
	retired []netip.Prefix
	dirty   bool
}

func (k *fakeIPKernelPrefixes) close() {
	if k.m != nil {
		_ = k.m.Close()
		k.m = nil
	}
}

func (s *FakeIPStore) pruneKernelPrefixes() {
	k := &s.kernel
	k.mu.Lock()
	defer k.mu.Unlock()
	s.mu.Lock()
	if !k.dirty {
		s.mu.Unlock()
		return
	}
	k.dirty = false
	pending := slices.Clone(k.retired)
	s.mu.Unlock()
	if k.m == nil {
		return
	}
	active, retired := s.Prefixes()
	for _, p := range pending {
		if slices.Contains(active, p) || slices.Contains(retired, p) {
			continue
		}
		err := k.m.Delete(cidrToBpfLpmKey(p))
		s.mu.Lock()
		if err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
			k.retired = slices.DeleteFunc(k.retired, func(q netip.Prefix) bool { return p == q })
		} else {
			// Retry on the next assignment. Until then, unknown synthetic
			// destinations still follow the normal fail-closed path.
			k.dirty = true
		}
		s.mu.Unlock()
	}
	if len(k.retired) == 0 {
		k.close()
	}
}

func (c *ControlPlane) syncFakeIPKernelPrefixes() error {
	if c == nil || c.core == nil {
		return nil
	}
	store := c.fakeIPStore()
	bpf := c.core.bpf.Load()
	if bpf == nil || bpf.FakeipLpmMap == nil {
		return nil
	}
	var active, retired, dnsRetired []netip.Prefix
	var handle *ebpf.Map
	if store != nil {
		store.kernel.mu.Lock()
		defer store.kernel.mu.Unlock()
		store.mu.RLock()
		closed := store.closed
		store.mu.RUnlock()
		if closed {
			return errFakeIPStoreClosed
		}
		active, retired = store.Prefixes()
		for _, p := range retired {
			if p.IsValid() && !slices.Contains(active, p) && !slices.Contains(dnsRetired, p) {
				dnsRetired = append(dnsRetired, p)
			}
		}
		if len(dnsRetired) > 0 {
			var err error
			handle, err = bpf.FakeipLpmMap.Clone()
			if err != nil {
				return fmt.Errorf("retain FakeIP prefix map: %w", err)
			}
			defer func() {
				if handle != nil {
					_ = handle.Close()
				}
			}()
		}
	}
	if c.udpCrossFamily != nil {
		a, r := c.udpCrossFamily.store.Prefixes()
		active = append(active, a...)
		retired = append(retired, r...)
	}
	seen := map[netip.Prefix]struct{}{}
	var prefixes []netip.Prefix
	for _, p := range append(append([]netip.Prefix{}, active...), retired...) {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, p)
	}
	// Install before removing obsolete prefixes: clearing the shared map would
	// briefly send synthetic destinations down the ordinary WAN route on reload.
	wanted := make(map[_bpfLpmKey]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		key := cidrToBpfLpmKey(prefix)
		wanted[key] = struct{}{}
		if err := bpf.FakeipLpmMap.Update(key, uint32(1), ebpf.UpdateAny); err != nil {
			if c.udpCrossFamily != nil {
				return fmt.Errorf("program synthetic UDP prefix %s: %w", prefix, err)
			}
			return fmt.Errorf("program fakeip LPM prefix %s: %w", prefix, err)
		}
	}
	iter := bpf.FakeipLpmMap.Iterate()
	var key _bpfLpmKey
	var value uint32
	var obsolete []_bpfLpmKey
	for iter.Next(&key, &value) {
		if _, ok := wanted[key]; !ok {
			obsolete = append(obsolete, key)
		}
	}
	if err := iter.Err(); err != nil {
		return err
	}
	for _, key := range obsolete {
		if err := bpf.FakeipLpmMap.Delete(key); err != nil {
			return err
		}
	}
	if store != nil {
		store.kernel.close()
		store.kernel.m, handle = handle, nil
		store.mu.Lock()
		store.kernel.retired = dnsRetired
		store.mu.Unlock()
	}
	return nil
}
