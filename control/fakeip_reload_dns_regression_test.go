/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestPreparedFakeIPRejectsRetainedUDPPoolOverlap(t *testing.T) {
	old := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(t.TempDir(), 8)
	if err := s.Open(old, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peer := openCrossFamilyTestStore(t, t.TempDir())
	if _, err := peer.reply(netip.MustParseAddrPort("[2001:db8::1]:53"), netip.MustParseAddrPort("192.0.2.1:53")); err != nil {
		t.Fatal(err)
	}
	// Simulate an older pool still referenced by persisted aliases.
	peer.store.ApplyRanges(netip.MustParsePrefix("198.21.0.0/24"), netip.MustParsePrefix("fd00:abcd::/120"))
	ctx := WithUDPCrossFamilyStore(WithFakeIPStore(t.Context(), s), peer)
	for _, tc := range []struct {
		name, v4, v6 string
		overlap      bool
	}{
		{"active", "198.21.0.0/24", "", true},
		{"retired IPv4", "198.19.0.128/25", "", true},
		{"retired IPv6", "198.20.0.0/24", "fd00:cafe::/112", true},
		{"disjoint", "198.20.0.0/24", "fd00:beef::/120", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &ControlPlane{preparedDatapathCommit: true}
			cfg := &config.Dns{FakeIP: config.FakeIP{Enable: true, Inet4Range: tc.v4, Inet6Range: tc.v6}}
			if err := c.initUDPCrossFamily(ctx, &config.Global{}, cfg); err != nil {
				t.Fatal(err)
			}
			if err := c.initFakeIP(ctx, nil, cfg, nil, nil); err != nil {
				t.Fatal(err)
			}
			err := c.validateUDPCrossFamilyPools()
			if tc.overlap {
				if err == nil || !strings.Contains(err.Error(), "overlaps") {
					t.Fatalf("expected pool overlap, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if active, _ := s.Prefixes(); len(active) != 2 || active[0] != old || active[1].IsValid() {
				t.Fatalf("validation changed the live pools: %v", active)
			}
		})
	}
}

func TestFakeIPRollbackDropsOnlyEmptyPools(t *testing.T) {
	dir := t.TempDir()
	old4 := netip.MustParsePrefix("198.18.0.0/24")
	old6 := netip.MustParsePrefix("fd00:1::/120")
	open := func() *FakeIPStore {
		s := NewFakeIPStore(dir, 8)
		if err := s.Open(old4, old6); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	s := open()
	v4, v6, _, err := s.Assign("live.example.")
	if err != nil {
		t.Fatal(err)
	}
	empty4 := netip.MustParsePrefix("198.19.0.0/24")
	empty6 := netip.MustParsePrefix("fd00:2::/120")
	s.ApplyRanges(empty4, empty6)
	s.ApplyRanges(old4, old6)
	s.ApplyRanges(old4, empty6)
	s.ApplyRanges(old4, old6)

	// An address issued during cutover must remain reversible after rollback.
	s.ApplyRanges(netip.MustParsePrefix("198.20.0.0/24"), netip.Prefix{})
	issued, _, _, err := s.Assign("issued.example.")
	if err != nil {
		t.Fatal(err)
	}
	s.ApplyRanges(old4, old6)
	check := func(s *FakeIPStore) {
		t.Helper()
		if s.Contains(empty4.Addr().Next()) || s.Contains(empty6.Addr().Next()) {
			t.Error("unused candidate still claims addresses")
		}
		for addr, want := range map[netip.Addr]string{v4: "live.example.", v6: "live.example.", issued: "issued.example."} {
			if name, ok := s.LookBack(addr); !ok || name != want {
				t.Errorf("LookBack(%s) = %q, %v, want %q", addr, name, ok, want)
			}
		}
		if !s.Contains(netip.MustParseAddr("198.20.0.7")) {
			t.Error("retired pool with issued addresses was lost")
		}
	}
	check(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check(open())
}

func TestFakeIPIgnoresEmptyRetiredPoolInSnapshot(t *testing.T) {
	dir := t.TempDir()
	s := NewFakeIPStore(dir, 8)
	active := netip.MustParsePrefix("198.18.0.0/24")
	empty := netip.MustParsePrefix("198.19.0.0/24")
	snap := fakeIPSnapshotData{active4: active, retired: []fakeIPPrefixPair{{inet4: empty}}}
	if err := writeFakeIPSnapshotFile(dir, snap, s.maxBytes); err != nil {
		t.Fatal(err)
	}
	if err := s.Open(active, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.LoadWarning(); err != nil {
		t.Fatal(err)
	}
	if !s.Contains(active.Addr().Next()) || s.Contains(empty.Addr().Next()) {
		t.Fatal("only the active empty pool should claim addresses")
	}
}

func BenchmarkFakeIPContainsAfterReload(b *testing.B) {
	s := NewFakeIPStore(b.TempDir(), 8)
	if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if _, _, _, err := s.Assign("retained.example."); err != nil {
		b.Fatal(err)
	}
	s.ApplyRanges(netip.MustParsePrefix("198.19.0.0/24"), netip.Prefix{})
	miss := netip.MustParseAddr("203.0.113.10")
	b.ReportAllocs()
	for b.Loop() {
		if s.Contains(miss) {
			b.Fatal("real address matched FakeIP")
		}
	}
}
