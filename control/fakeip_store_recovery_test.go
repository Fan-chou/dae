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
			for range 2 {
				s := NewFakeIPStore(dir, 8192)
				if err := s.Open(pool, netip.Prefix{}); err != nil {
					t.Fatal(err)
				}
				if err := s.LoadWarning(); err != nil {
					t.Fatal(err)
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
