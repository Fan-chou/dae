/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/daeuniverse/dae/config"
)

type fakeIPStoreContextKey struct{}

func WithFakeIPStore(ctx context.Context, store *FakeIPStore) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, fakeIPStoreContextKey{}, store)
}

func fakeIPStoreFromContext(ctx context.Context) *FakeIPStore {
	if ctx == nil {
		return nil
	}
	store, _ := ctx.Value(fakeIPStoreContextKey{}).(*FakeIPStore)
	return store
}

type fakeIPConfigDirKey struct{}

// WithProcessFakeIPStore preserves the shared handle for rollback while
// letting the first enabled configuration choose the on-disk store.
func WithProcessFakeIPStore(ctx context.Context, store *FakeIPStore, configDir string) context.Context {
	return context.WithValue(WithFakeIPStore(ctx, store), fakeIPConfigDirKey{}, configDir)
}

func (s *FakeIPStore) dnsPath(ctx context.Context, cfg config.FakeIP) string {
	if dir, ok := ctx.Value(fakeIPConfigDirKey{}).(string); ok && cfg.Enable {
		return FakeIPStorePath(dir, cfg.Path)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dir
}

// ensureDNSOpen returns true only for the generation that opened the store.
// Callers supplying an explicit store without a config directory own its settings.
func (s *FakeIPStore) ensureDNSOpen(ctx context.Context, cfg config.FakeIP, v4, v6 netip.Prefix) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir, ok := ctx.Value(fakeIPConfigDirKey{}).(string); ok {
		path, limit := FakeIPStorePath(dir, cfg.Path), cfg.ResolvedMaxEntries()
		if s.ready && (path != s.dir || limit != s.maxLive) {
			return false, fmt.Errorf("changing dns.fakeip.path or max_entries requires a restart with the existing mappings")
		}
		if !s.ready {
			s.dir, s.maxLive = path, limit
		}
	}
	if s.ready {
		return false, nil
	}
	return true, s.openLocked(v4, v6)
}
