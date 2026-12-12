// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFakeIPRecoveryAfterCapacityReduction(t *testing.T) {
	// A single valid file larger than the old 8192-entry byte budget.
	// Encode directly so this test does not require thousands of fdatasyncs.
	pool := netip.MustParsePrefix("198.18.0.0/18")
	suffix := strings.Repeat(strings.Repeat("a", 58)+".", 4)
	owners := make([]fakeIPRecord, 15000)
	addr := pool.Addr()
	now := time.Now().Unix()
	for i := range owners {
		addr = addr.Next()
		owners[i] = fakeIPRecord{qname: fmt.Sprintf("n%d.%s", i, suffix), ipv4: addr, origin4: pool, seq: uint64(i + 1), updatedUnix: now}
	}
	for _, file := range []string{fakeIPSnapshotName, fakeIPWalName, fakeIPWalPrevName} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, file)
			if file == fakeIPSnapshotName {
				snap := fakeIPSnapshotData{active4: pool, live: owners, seq: uint64(len(owners))}
				if err := writeFakeIPSnapshotFile(dir, snap, NewFakeIPStore(dir, 32768).maxBytes); err != nil {
					t.Fatal(err)
				}
			} else {
				wal := make([]byte, 0, len(owners)*320)
				var buf [512]byte
				for _, rec := range owners {
					n := encodeFakeIPWalRecordV3(buf[:], rec)
					wal = append(wal, buf[:n]...)
				}
				if err := os.WriteFile(path, wal, fakeIPFileMode); err != nil {
					t.Fatal(err)
				}
			}
			if info, err := os.Stat(path); err != nil || info.Size() <= 64+8192*512 {
				t.Fatalf("fixture too small: %v, %v", info, err)
			}
			for _, limit := range []int{8192, 1024, 1024} {
				s := NewFakeIPStore(dir, limit)
				if err := s.Open(pool, netip.Prefix{}); err != nil {
					t.Fatal(err)
				}
				if err := s.LoadWarning(); err != nil {
					t.Fatal(err)
				}
				if got := s.AdminStats().LiveCount; got != limit {
					t.Fatalf("recovered %d active owners, want %d", got, limit)
				}
				if _, _, ok := s.Lookup(owners[0].qname); ok {
					t.Fatal("oldest owner remained active")
				}
				if _, _, ok := s.Lookup(owners[len(owners)-1].qname); !ok {
					t.Fatal("newest owner retired")
				}
				for _, rec := range owners {
					if name, ok := s.LookBack(rec.ipv4); !ok || name != rec.qname {
						t.Fatalf("lost %s -> %s", rec.ipv4, rec.qname)
					}
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestFakeIPRecoveryStartsRetirementGrace(t *testing.T) {
	for _, mode := range []string{"wal", "snapshot"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			open := func(prefix string) *FakeIPStore {
				s := NewFakeIPStore(dir, 8)
				if err := s.Open(netip.MustParsePrefix(prefix), netip.Prefix{}); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			}
			s := open("198.18.0.0/24")
			ip, _, _, err := s.Assign("old.example.")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "wal" {
				crashCloseWAL(t, s)
			} else if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			start := time.Now().Unix()
			const next = "198.19.0.0/24"
			s = open(next)
			at := s.records[0].retiredUnix
			if name, ok := s.LookBack(ip); !ok || name != "old.example." || at < start {
				t.Fatalf("recovered %q at %d", name, at)
			}
			// Make the timestamp distinct to catch a restart extending the grace period.
			s.records[0].retiredUnix = at - 120
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = open(next)
			if got := s.records[0].retiredUnix; got != at-120 {
				t.Fatalf("retirement time changed to %d", got)
			}
			s.mu.Lock()
			s.expireTombstonesLocked(time.Unix(at, 0).Add(fakeIPTombstoneGrace))
			s.mu.Unlock()
			if _, ok := s.LookBack(ip); ok || s.Contains(ip) {
				t.Fatal("recovered pool survived its grace period")
			}
		})
	}
}

func TestFakeIPAdminCountsCapacityOwners(t *testing.T) {
	s := NewFakeIPStore(t.TempDir(), 1)
	if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, name := range []string{"old.example.", "active.example."} {
		if _, _, _, err := s.Assign(name); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.AdminStats(); got.LiveCount != 1 || got.MaxLive != 1 {
		t.Fatalf("DNS owners: %+v", got)
	}
	s.ApplyRanges(netip.MustParsePrefix("198.19.0.0/24"), netip.Prefix{})
	if got := s.AdminStats().LiveCount; got != 0 {
		t.Fatalf("empty active generation: %d", got)
	}
	dir := t.TempDir()
	peer := openCrossFamilyTestStore(t, dir)
	if _, err := peer.store.peerMapping(netip.MustParseAddr("192.0.2.1"), true); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if got := openCrossFamilyTestStore(t, dir).store.AdminStats().LiveCount; got != 1 {
		t.Fatalf("recovered IPv6 alias: %d", got)
	}
}
