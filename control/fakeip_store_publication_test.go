// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
)

func TestFakeIPInFlightOwnersCannotBeRecycled(t *testing.T) {
	s := NewFakeIPStore(t.TempDir(), 1)
	if err := s.Open(netip.MustParsePrefix("198.18.0.0/30"), netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	orig := fakeIPFdatasync
	gate := make(chan struct{})
	fakeIPFdatasync = func(fd int) error { <-gate; return orig(fd) }
	release := sync.OnceFunc(func() { close(gate) })
	defer func() {
		release()
		_ = s.Close()
		fakeIPFdatasync = orig
	}()
	type result struct {
		name string
		ip   netip.Addr
		err  error
	}
	done := make(chan result, 4)
	for i, name := range []string{"a.example.", "b.example.", "c.example."} {
		go func() { ip, _, _, err := s.Assign(name); done <- result{name, ip, err} }()
		deadline := time.Now().Add(3 * time.Second)
		for {
			s.mu.RLock()
			seq := s.seq
			s.mu.RUnlock()
			if seq == uint64(i+1) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("WAL append timed out")
			}
			time.Sleep(time.Millisecond)
		}
	}
	// All usable addresses are queued for publication. A fourth caller
	// must fail without waiting for the blocked group commit.
	go func() { ip, _, _, err := s.Assign("d.example."); done <- result{"d.example.", ip, err} }()
	select {
	case r := <-done:
		if r.name != "d.example." || r.err == nil {
			t.Fatalf("unexpected early result: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("assigned an address already reserved for publication")
	}
	release()
	for range 3 {
		r := <-done
		if owner, ok := s.LookBack(r.ip); r.err != nil || !ok || owner != r.name {
			t.Fatalf("published %+v for owner %q", r, owner)
		}
	}
}

func TestFakeIPDNSLifetimeAcrossEvictionAndRestart(t *testing.T) {
	// Exercise the DNS lifetime itself without the ordinary grace period
	// masking a missing hold on a cache hit.
	zeroFakeIPTombstoneGrace(t)
	for _, mode := range []string{"live", "snapshot", "wal"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			open := func() *FakeIPStore {
				s := NewFakeIPStore(dir, 1)
				if err := s.Open(netip.MustParsePrefix("198.18.0.0/30"), netip.Prefix{}); err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			defer func() { _ = s.Close() }()
			p := NewFakeIPPolicy(config.FakeIP{Enable: true}, s, nil, nil, 1)
			a, _, _, err := s.Assign("cached.example.")
			if err != nil {
				t.Fatal(err)
			}
			if ip, _, err := p.assign("cached.example."); err != nil || ip != a {
				t.Fatalf("cache hit %v: %v", ip, err)
			}
			for _, name := range []string{"second.example.", "third.example."} {
				if _, _, err := p.assign(name); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "snapshot":
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s = open()
			case "wal":
				crashCloseWAL(t, s)
				s = open()
			}
			if _, _, _, err := s.Assign("fourth.example."); err == nil {
				t.Fatal("reused an unexpired address")
			}
			if got, ok := s.LookBack(a); !ok || got != "cached.example." {
				t.Fatalf("cached owner: %q", got)
			}
			s.mu.Lock()
			s.expireTombstonesLocked(time.Now().Add((config.FakeIPMaxTTL + 2) * time.Second))
			s.mu.Unlock()
			if _, _, _, err := s.Assign("fourth.example."); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFakeIPRevivalAndWALShareCapacity(t *testing.T) {
	dir := t.TempDir()
	open := func(limit int) *FakeIPStore {
		s := NewFakeIPStore(dir, limit)
		if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open(1)
	defer func() { _ = s.Close() }()
	a, _, _, err := s.Assign("a.example.")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Assign("b.example."); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { fakeIPWalWriteHook = nil }()
		fault := errors.New("write failed")
		fakeIPWalWriteHook = func([]byte) error { return fault }
		if _, _, _, err := s.Assign("a.example."); !errors.Is(err, fault) {
			t.Fatalf("revive failure: %v", err)
		}
	}()
	if _, _, ok := s.Lookup("b.example."); !ok {
		t.Fatal("failed revival evicted the live owner")
	}
	for range 8 {
		for _, name := range []string{"a.example.", "b.example."} {
			if _, _, _, err := s.Assign(name); err != nil {
				t.Fatal(err)
			}
			if len(s.active.forward) != 1 {
				t.Fatalf("live owners: %v", s.active.forward)
			}
		}
	}
	if got, _, _, err := s.Assign("a.example."); err != nil || got != a {
		t.Fatalf("revived %v: %v", got, err)
	}
	crashCloseWAL(t, s)
	// Reopen with room for both, so a replay that simply trims the
	// active set to the configured capacity cannot pass.
	s = open(2)
	if got, _, ok := s.Lookup("a.example."); !ok || got != a {
		t.Fatalf("replayed %v", got)
	}
	if _, _, ok := s.Lookup("b.example."); ok {
		t.Fatal("WAL resurrected the victim")
	}
	if _, _, _, err := s.Assign("c.example."); err != nil {
		t.Fatal(err)
	}
	crashCloseWAL(t, s)
	s = open(1)
	if len(s.active.forward) != 1 {
		t.Fatalf("reduced live limit: %v", s.active.forward)
	}
}

func TestFakeIPSnapshotHistoryBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("large snapshot")
	}
	dir := t.TempDir()
	s := NewFakeIPStore(dir, 8192)
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	pools := []netip.Prefix{netip.MustParsePrefix("fd00:a::/96"), netip.MustParsePrefix("fd00:b::/96")}
	if err := s.Open(v4, pools[0]); err != nil {
		t.Fatal(err)
	}
	orig := fakeIPFdatasync
	defer func() { _ = s.Close(); fakeIPFdatasync = orig }()
	fakeIPFdatasync = func(int) error { return nil }
	suffix := strings.Repeat(strings.Repeat("a", 58)+".", 4)
	var addresses [2]netip.Addr
	for round := range 5 {
		s.ApplyRanges(v4, pools[round%2])
		for j := range 7000 {
			name := fmt.Sprintf("n%d.%s", j, suffix)
			_, v6, _, err := s.Assign(name)
			if err != nil {
				t.Fatalf("round %d index %d: %v", round, j, err)
			}
			if j == 0 {
				addresses[round%2] = v6
			}
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = NewFakeIPStore(dir, 8192)
	if err := s.Open(v4, pools[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadWarning(); err != nil {
		t.Fatal(err)
	}
	for _, ip := range addresses {
		if name, ok := s.LookBack(ip); !ok || name != "n0."+suffix {
			t.Fatalf("%v recovered as %q", ip, name)
		}
	}
	if _, _, _, err := s.Assign("fresh.example."); err != nil {
		t.Fatal(err)
	}
}

func TestFakeIPWALReleasesAreAtomic(t *testing.T) {
	for _, torn := range []bool{false, true} {
		t.Run(fmt.Sprintf("torn=%v", torn), func(t *testing.T) {
			dir := t.TempDir()
			open := func() *FakeIPStore {
				s := NewFakeIPStore(dir, 1)
				if err := s.Open(netip.MustParsePrefix("198.18.0.0/24"), netip.Prefix{}); err != nil {
					t.Fatal(err)
				}
				if err := s.LoadWarning(); err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			var first netip.Addr
			for i := range 4 {
				ip, _, _, err := s.Assign(fmt.Sprintf("d%d.example.", i))
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = ip
				}
			}
			if _, ok := s.LookBack(first); ok {
				t.Fatal("expired address still owned")
			}
			crashCloseWAL(t, s)
			if torn {
				path := filepath.Join(dir, fakeIPWalName)
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, info.Size()-1); err != nil {
					t.Fatal(err)
				}
			}
			s = open()
			defer s.Close()
			if _, ok := s.LookBack(first); ok != torn {
				t.Fatalf("first owner retained=%v, torn=%v", ok, torn)
			}
			want := "d3.example."
			if torn {
				want = "d2.example."
			}
			if _, _, ok := s.Lookup(want); !ok || len(s.active.forward) != 1 {
				t.Fatalf("active %v, want %s", s.active.forward, want)
			}
		})
	}
}

func TestFakeIPSnapshotAdmissionBeforeWAL(t *testing.T) {
	s := NewFakeIPStore(t.TempDir(), 2)
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	v6 := netip.MustParsePrefix("fd00:a::/120")
	if err := s.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, ip, seq, err := s.Assign("a.example.")
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.snapshotLimit = s.snapshotReserved + 64
	s.mu.Unlock()
	s.ApplyRanges(v4, netip.MustParsePrefix("fd00:b::/120"))
	if _, _, _, err := s.Assign("a.example."); err == nil {
		t.Fatal("uncheckpointable AAAA allocated")
	}
	if s.seq != seq {
		t.Fatalf("rejected assignment advanced WAL to %d", s.seq)
	}
	s.ApplyRanges(v4, v6)
	if _, got, _, err := s.Assign("a.example."); err != nil || got != ip {
		t.Fatalf("lost original owner %v, %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestFakeIPSnapshotPressureRespectsDNSAndLeases(t *testing.T) {
	s := newLeaseTestStore(t, 1)
	a, _, _, err := s.Assign("a.example.")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := s.AcquireLease(a, "a.example.")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	b, _, _, err := s.assign("b.example.", 60)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.snapshotLimit = s.snapshotReserved + 64
	s.mu.Unlock()
	if _, _, _, err := s.Assign("c.example."); err == nil {
		t.Fatal("overwrote a leased address")
	}
	lease.Release()
	if _, _, _, err := s.Assign("c.example."); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.LookBack(a); ok {
		t.Fatal("expired owner still held")
	}
	if _, _, _, err := s.Assign("d.example."); err == nil {
		t.Fatal("overwrote an unexpired DNS address")
	}
	if name, ok := s.LookBack(b); !ok || name != "b.example." {
		t.Fatalf("DNS owner %q", name)
	}
}

func TestFakeIPWALRecoveryRetiresSupersededActiveOwner(t *testing.T) {
	zeroFakeIPTombstoneGrace(t)
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")

	// A legacy v3 WAL can record a new IPv4 for the same active domain without
	// an explicit release record for the superseded IPv4. Recovery must retire
	// the superseded owner so it can expire instead of remaining orphaned.
	ip1 := netip.MustParseAddr("198.18.0.10")
	ip2 := netip.MustParseAddr("198.18.0.20")
	now := time.Now().Unix()
	var wal bytes.Buffer
	var buf [512]byte
	for i, ip := range []netip.Addr{ip1, ip2} {
		rec := fakeIPRecord{
			qname:       "dup.example.",
			ipv4:        ip,
			origin4:     v4,
			updatedUnix: now + int64(i),
			seq:         uint64(i + 1),
		}
		n := encodeFakeIPWalRecordV3(buf[:], rec)
		wal.Write(buf[:n])
	}
	if err := os.WriteFile(filepath.Join(dir, fakeIPWalName), wal.Bytes(), fakeIPFileMode); err != nil {
		t.Fatal(err)
	}

	s := NewFakeIPStore(dir, 8)
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if got, _, ok := s.Lookup("dup.example."); !ok || got != ip2 {
		t.Fatalf("active owner = (%v, %v), want (%v, true)", got, ok, ip2)
	}
	s.ApplyRanges(netip.MustParsePrefix("198.19.0.0/24"), netip.Prefix{})
	s.mu.Lock()
	s.expireTombstonesLocked(time.Now().Add((config.FakeIPMaxTTL + 10) * time.Second))
	_, ok1 := s.lookBackLocked(ip1)
	s.mu.Unlock()
	if ok1 {
		t.Fatalf("superseded active owner %v was never retired or expired", ip1)
	}
}

func TestFakeIPSnapshotRejectsOverflowingHistoryCount(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	var snap bytes.Buffer
	var hdr [20]byte
	copy(hdr[:8], fakeIPSnapshotMagic)
	binary.LittleEndian.PutUint32(hdr[8:12], fakeIPStoreVersion)
	binary.LittleEndian.PutUint64(hdr[12:20], 1)
	snap.Write(hdr[:])
	if err := writePrefixV2(&snap, v4); err != nil {
		t.Fatal(err)
	}
	if err := writePrefixV2(&snap, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	var countBuf [4]byte
	snap.Write(countBuf[:]) // retired count = 0
	binary.LittleEndian.PutUint32(countBuf[:], 1)
	snap.Write(countBuf[:]) // live count = 1
	rec := fakeIPRecord{
		qname:       "bad.example.",
		ipv4:        netip.MustParseAddr("198.18.0.5"),
		origin4:     v4,
		updatedUnix: time.Now().Unix(),
		seq:         1,
	}
	var buf [512]byte
	n := encodeFakeIPSnapshotRecordV4(buf[:], rec)
	snap.Write(buf[:n])
	// High-bit uint32 would become negative if cast to int on 32-bit targets.
	binary.LittleEndian.PutUint32(countBuf[:], 0x80000000)
	snap.Write(countBuf[:])

	s := NewFakeIPStore(dir, 8)
	s.resetMemoryLocked(v4, netip.Prefix{})
	if err := s.decodeSnapshotLocked(snap.Bytes()); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("decodeSnapshotLocked = %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

func TestFakeIPFinishCompactionSnapshotLimitNoRace(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	prevHook := fakeIPCompactBeforeWriteHook
	var once sync.Once
	fakeIPCompactBeforeWriteHook = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		_ = s.Close()
		fakeIPCompactBeforeWriteHook = prevHook
	}()

	triggered := false
	for i := range 32 {
		if _, _, _, err := s.Assign(fmt.Sprintf("limit-race-%02d.example.", i)); err != nil {
			t.Fatalf("Assign %d: %v", i, err)
		}
		select {
		case <-entered:
			triggered = true
		default:
		}
		if triggered {
			break
		}
	}
	if !triggered {
		t.Fatal("background compaction did not start")
	}

	close(release)
	s.mu.Lock()
	s.snapshotLimit = 64 << 20
	s.mu.Unlock()
}

func TestFakeIPCompactionDrainsReleasedAddressesAfterBulkExpiry(t *testing.T) {
	zeroFakeIPTombstoneGrace(t)
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/16")
	s := NewFakeIPStore(dir, 256)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for i := range 256 {
		if _, _, _, err := s.assign(fmt.Sprintf("bulk-%03d.example.", i), 1); err != nil {
			t.Fatalf("seed assign %d: %v", i, err)
		}
		s.mu.Lock()
		for s.compacting && s.compactDone != nil {
			done := s.compactDone
			s.mu.Unlock()
			<-done
			s.mu.Lock()
		}
		s.mu.Unlock()
	}
	s.ApplyRanges(netip.MustParsePrefix("198.19.0.0/16"), netip.Prefix{})

	// Expire all 256 retired owners at once under a WAL cap smaller than the
	// pending release list so compaction must absorb the releases and unblock.
	s.mu.Lock()
	for i := range s.records {
		s.records[i].validUntil = 1
	}
	s.maxBytes = 1024
	s.mu.Unlock()

	if _, _, _, err := s.Assign("trigger-expire.example."); err == nil {
		t.Fatal("expected initial Assign to fail when release payload exceeds maxBytes")
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		busy := s.compacting || s.walSyncRunning
		relLen := len(s.released)
		s.mu.Unlock()
		if !busy && relLen == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("compaction did not drain released list: busy=%v len(released)=%d", busy, relLen)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if _, _, _, err := s.Assign("after-compaction.example."); err != nil {
		t.Fatalf("Assign after compaction still failed: %v", err)
	}
}

func TestFakeIPUncommittedFirstEnableRevertsSharedStoreOnAbort(t *testing.T) {
	baseDir := t.TempDir()
	shared := NewFakeIPStore(FakeIPStorePath(baseDir, ""), config.FakeIPDefaultMaxEntries)
	defer shared.Close()
	ctx := WithProcessFakeIPStore(context.Background(), shared, baseDir)

	live := &ControlPlane{log: logrus.New()}
	if err := live.initFakeIP(ctx, live.log, &config.Dns{}, nil, nil); err != nil {
		t.Fatalf("live initFakeIP: %v", err)
	}

	cand1 := &ControlPlane{
		log:                    logrus.New(),
		preparedDatapathCommit: true,
		sharedBpfReload:        true,
	}
	if err := cand1.initFakeIP(ctx, cand1.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: "198.19.0.0/24",
			Path:       "persist.d/fakeip/cand1",
			MaxEntries: 128,
		},
	}, nil, nil); err != nil {
		t.Fatalf("cand1 initFakeIP: %v", err)
	}
	// Abort candidate before CommitPreparedDatapath.
	for i := len(cand1.deferFuncs) - 1; i >= 0; i-- {
		_ = cand1.deferFuncs[i]()
	}
	if shared.Ready() {
		t.Fatal("aborted uncommitted first enable left shared store ready")
	}

	cand2 := &ControlPlane{
		log:                    logrus.New(),
		preparedDatapathCommit: true,
		sharedBpfReload:        true,
	}
	if err := cand2.initFakeIP(ctx, cand2.log, &config.Dns{
		FakeIP: config.FakeIP{
			Enable:     true,
			Inet4Range: "198.19.0.0/24",
			Path:       "persist.d/fakeip/cand2",
			MaxEntries: 256,
		},
	}, nil, nil); err != nil {
		t.Fatalf("cand2 initFakeIP after uncommitted abort: %v", err)
	}
	if err := cand2.CommitPreparedDatapath(); err != nil {
		t.Fatalf("cand2 CommitPreparedDatapath: %v", err)
	}
	// Closing a committed candidate must leave the shared store open.
	for i := len(cand2.deferFuncs) - 1; i >= 0; i-- {
		_ = cand2.deferFuncs[i]()
	}
	if !shared.Ready() {
		t.Fatal("closing committed candidate reverted shared store")
	}
	if _, _, _, err := shared.Assign("committed.example."); err != nil {
		t.Fatalf("Assign after committed first enable: %v", err)
	}
}
