/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFakeIPStoreTruncatedWalTailRestoresDurableAndTruncatesOnReopen(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	v6 := netip.MustParsePrefix("fd00:daee::/96")

	s1 := NewFakeIPStore(dir, 16)
	if err := s1.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	a4, _, _, err := s1.Assign("alpha.example.com")
	if err != nil {
		t.Fatal(err)
	}
	b4, _, _, err := s1.Assign("beta.example.com")
	if err != nil {
		t.Fatal(err)
	}
	crashCloseWAL(t, s1)

	// Append a partial/truncated WAL tail after the two complete records.
	walPath := filepath.Join(dir, fakeIPWalName)
	origBody, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	validSize := len(origBody)
	corruptTail := []byte{fakeIPWalAllocV3, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 'c', 'u', 't'}
	if err := os.WriteFile(walPath, append(append([]byte(nil), origBody...), corruptTail...), 0o600); err != nil {
		t.Fatal(err)
	}

	s2 := NewFakeIPStore(dir, 16)
	if err := s2.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	// Both complete WAL records must be durable & readable immediately.
	if got, _, ok := s2.Lookup("alpha.example.com"); !ok || got != a4 {
		t.Fatalf("alpha lookup after truncated tail = %v %v, want %v", got, ok, a4)
	}
	if got, _, ok := s2.Lookup("beta.example.com"); !ok || got != b4 {
		t.Fatalf("beta lookup after truncated tail = %v %v, want %v", got, ok, b4)
	}
	info, err := os.Stat(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(validSize) {
		t.Fatalf("WAL size after reopen = %d, want truncated %d", info.Size(), validSize)
	}

	// Appending a third record after reopening must survive a subsequent crash/reopen.
	c4, _, _, err := s2.Assign("gamma.example.com")
	if err != nil {
		t.Fatal(err)
	}
	crashCloseWAL(t, s2)

	s3 := NewFakeIPStore(dir, 16)
	if err := s3.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	for name, want := range map[string]netip.Addr{
		"alpha.example.com": a4,
		"beta.example.com":  b4,
		"gamma.example.com": c4,
	} {
		if got, _, ok := s3.Lookup(name); !ok || got != want {
			t.Fatalf("after second crash lookup(%s) = %v %v, want %v", name, got, ok, want)
		}
	}
}

func TestFakeIPStoreWaitDurableSurfacesSyncErrorAndClose(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/15")

	s := NewFakeIPStore(dir, 16)
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	wantErr := errors.New("injected fdatasync I/O error")
	prevSync := fakeIPFdatasync
	fakeIPFdatasync = func(int) error { return wantErr }
	defer func() { fakeIPFdatasync = prevSync }()

	s.mu.Lock()
	s.seq = 1
	s.mu.Unlock()
	if err := s.WaitDurable(1); !errors.Is(err, wantErr) {
		t.Fatalf("WaitDurable on fdatasync failure = %v, want %v", err, wantErr)
	}

	// WaitDurable after Close on undurable seq must also fail, never return nil.
	s2 := NewFakeIPStore(t.TempDir(), 16)
	if err := s2.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	s2.mu.Lock()
	s2.seq = 5
	s2.mu.Unlock()
	_ = s2.Close()
	if err := s2.WaitDurable(5); err == nil {
		t.Fatal("WaitDurable after Close returned nil for undurable seq")
	}
}

func TestFakeIPStoreLockFreeCompactionPreservesConcurrentAssigns(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	v6 := netip.MustParsePrefix("fd00:daee::/96")

	// Small maxBytes lowers the compaction threshold so we trigger compaction quickly.
	s := NewFakeIPStore(dir, 256)
	s.maxBytes = 4 << 10
	if err := s.Open(v4, v6); err != nil {
		t.Fatal(err)
	}

	compactionEntered := make(chan struct{})
	releaseCompaction := make(chan struct{})
	var enterOnce sync.Once
	prevHook := fakeIPCompactBeforeWriteHook
	fakeIPCompactBeforeWriteHook = func() {
		enterOnce.Do(func() { close(compactionEntered) })
		<-releaseCompaction
	}
	defer func() { fakeIPCompactBeforeWriteHook = prevHook }()

	assigned := make(map[string]netip.Addr)
	triggered := false
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("pre-compact-%03d.example.com", i)
		ip4, _, _, err := s.Assign(name)
		if err != nil {
			t.Fatalf("assign %s: %v", name, err)
		}
		assigned[name] = ip4
		select {
		case <-compactionEntered:
			triggered = true
		default:
		}
		if triggered {
			break
		}
	}
	if !triggered {
		close(releaseCompaction)
		_ = s.Close()
		t.Fatal("compaction did not trigger")
	}

	// While compaction is paused outside s.mu, concurrent Assigns must succeed
	// promptly into the rotated mapping.wal without blocking on snapshot I/O.
	doneConcurrent := make(chan error, 1)
	go func() {
		for i := 0; i < 20; i++ {
			name := fmt.Sprintf("during-compact-%02d.example.com", i)
			ip4, _, _, err := s.Assign(name)
			if err != nil {
				doneConcurrent <- err
				return
			}
			assigned[name] = ip4
		}
		doneConcurrent <- nil
	}()

	select {
	case err := <-doneConcurrent:
		if err != nil {
			close(releaseCompaction)
			_ = s.Close()
			t.Fatalf("concurrent Assign during compaction failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		close(releaseCompaction)
		_ = s.Close()
		t.Fatal("concurrent Assign blocked while snapshot compaction was in flight")
	}

	// Release compaction and wait for it to finish, then simulate crash (no Close flush!)
	// to prove concurrent Assigns written into the new WAL were NOT truncated/lost.
	close(releaseCompaction)
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.RLock()
		c := s.compacting
		s.mu.RUnlock()
		if !c {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("compaction did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	crashCloseWAL(t, s)

	// Reopen and verify EVERY pre-compaction AND during-compaction mapping survived.
	s2 := NewFakeIPStore(dir, 256)
	s2.maxBytes = 2 << 20
	if err := s2.Open(v4, v6); err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	for name, want := range assigned {
		got, _, ok := s2.Lookup(name)
		if !ok || got != want {
			t.Fatalf("after compaction+crash lookup(%s) = %v %v, want %v", name, got, ok, want)
		}
	}
}

func TestFakeIPStoreLongQnameAndShortIPv6PrefixRoundTrip(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	// IPv6 /28 previously broke legacy decodePrefix (bits <= 32 treated as IPv4).
	v6Short := netip.MustParsePrefix("2001:db8::/28")

	s1 := NewFakeIPStore(dir, 16)
	if err := s1.Open(v4, v6Short); err != nil {
		t.Fatal(err)
	}
	longName := strings.Repeat("label12345.", 55) + "example.com"
	if len(longName) <= 512 {
		t.Fatalf("test setup error: longName len=%d, want >512", len(longName))
	}
	a4, a6, _, err := s1.Assign(longName)
	if err != nil {
		t.Fatalf("Assign >512B qname failed: %v", err)
	}
	if !v4.Contains(a4) || !v6Short.Contains(a6) {
		t.Fatalf("assigned (%v, %v), want in (%s, %s)", a4, a6, v4, v6Short)
	}
	if err := s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2 := NewFakeIPStore(dir, 16)
	if err := s2.Open(v4, v6Short); err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got4, got6, ok := s2.Lookup(longName)
	if !ok || got4 != a4 || got6 != a6 {
		t.Fatalf("reopen lookup = (%v, %v, %v), want (%v, %v, true)", got4, got6, ok, a4, a6)
	}
}

func TestFakeIPStoreReadsLegacyV3SnapshotAndV2Wal(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	v6 := netip.MustParsePrefix("fd00:daee::/96")
	snapIP4 := netip.MustParseAddr("198.18.0.42")
	snapIP6 := netip.MustParseAddr("fd00:daee::42")
	walIP4 := netip.MustParseAddr("198.18.0.99")
	walIP6 := netip.MustParseAddr("fd00:daee::99")

	// Build a legacy v3 snapshot on disk.
	var snap []byte
	var hdr [12]byte
	copy(hdr[:8], fakeIPSnapshotMagic)
	binary.LittleEndian.PutUint32(hdr[8:], fakeIPStoreVersionV3)
	snap = append(snap, hdr[:]...)
	snap = appendPrefix(snap, v4)
	snap = appendPrefix(snap, v6)
	snap = binary.LittleEndian.AppendUint32(snap, 0) // retiredN
	snap = binary.LittleEndian.AppendUint32(snap, 1) // count
	qSnap := "legacy-snap.example.com."
	snap = binary.LittleEndian.AppendUint16(snap, uint16(len(qSnap)))
	snap = append(snap, qSnap...)
	raw4 := snapIP4.As4()
	raw6 := snapIP6.As16()
	snap = append(snap, raw4[:]...)
	snap = append(snap, raw6[:]...)
	snap = binary.LittleEndian.AppendUint64(snap, uint64(time.Now().Unix()))
	snap = append(snap, 0) // flags
	snap = binary.LittleEndian.AppendUint64(snap, 1)
	snap = appendPrefix(snap, v4)
	snap = appendPrefix(snap, v6)
	snap = binary.LittleEndian.AppendUint64(snap, 0) // retiredUnix
	if err := os.WriteFile(filepath.Join(dir, fakeIPSnapshotName), snap, 0o600); err != nil {
		t.Fatal(err)
	}

	// Build a legacy v2 WAL record on disk.
	var wal []byte
	qWal := "legacy-wal.example.com."
	wal = append(wal, fakeIPWalAllocV2)
	wal = binary.LittleEndian.AppendUint64(wal, 2)
	wal = binary.LittleEndian.AppendUint16(wal, uint16(len(qWal)))
	wal = append(wal, qWal...)
	w4 := walIP4.As4()
	w6 := walIP6.As16()
	wal = append(wal, w4[:]...)
	wal = append(wal, w6[:]...)
	wal = binary.LittleEndian.AppendUint64(wal, uint64(time.Now().Unix()))
	wal = appendPrefix(wal, v4)
	wal = appendPrefix(wal, v6)
	if err := os.WriteFile(filepath.Join(dir, fakeIPWalName), wal, 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewFakeIPStore(dir, 16)
	if err := s.Open(v4, v6); err != nil {
		t.Fatalf("Open legacy v3+v2 failed: %v", err)
	}
	defer s.Close()
	if g4, g6, ok := s.Lookup("legacy-snap.example.com"); !ok || g4 != snapIP4 || g6 != snapIP6 {
		t.Fatalf("legacy snap lookup = (%v, %v, %v), want (%v, %v, true)", g4, g6, ok, snapIP4, snapIP6)
	}
	if g4, g6, ok := s.Lookup("legacy-wal.example.com"); !ok || g4 != walIP4 || g6 != walIP6 {
		t.Fatalf("legacy wal lookup = (%v, %v, %v), want (%v, %v, true)", g4, g6, ok, walIP4, walIP6)
	}
}

func TestFakeIPStoreSlotReuseAndRetiredCrossPrefixNoCollision(t *testing.T) {
	prev := fakeIPTombstoneGrace
	fakeIPTombstoneGrace = 0
	defer func() { fakeIPTombstoneGrace = prev }()

	dir := t.TempDir()
	old4 := netip.MustParsePrefix("198.18.0.0/24")
	new4 := netip.MustParsePrefix("198.19.0.0/24")

	s := NewFakeIPStore(dir, 4)
	if err := s.Open(old4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Allocate 4 names in old4, then switch to new4 (retiring old4).
	for i := 0; i < 4; i++ {
		if _, _, _, err := s.Assign(fmt.Sprintf("old-%d.example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	s.ApplyRanges(new4, netip.Prefix{})

	// Now churn 40 assignments in new4 with maxLive=4 and grace=0: slots must be
	// reused via freeIDs so len(s.records) stays tightly bounded.
	for i := 0; i < 40; i++ {
		ip4, _, _, err := s.Assign(fmt.Sprintf("churn-%d.example.com", i))
		if err != nil {
			t.Fatalf("churn assign %d: %v", i, err)
		}
		if !new4.Contains(ip4) {
			t.Fatalf("churn %d ip=%v not in %s", i, ip4, new4)
		}
	}
	s.mu.RLock()
	recLen := len(s.records)
	s.mu.RUnlock()
	if recLen > 12 {
		t.Fatalf("len(s.records) = %d after 40 churns with maxLive=4, expected slot reuse <= 12", recLen)
	}
}

func TestFakeIPStoreClosePreservesPrevWalOnSnapshotFailure(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = s.Close()
		fakeIPSnapshotWriteHook = nil
	}()

	// Inject persistent snapshot write failure before compaction and Close.
	snapErr := errors.New("injected disk full on snapshot write")
	fakeIPSnapshotWriteHook = func(string) error { return snapErr }

	// Assign mappings until WAL rotates into mapping.wal.prev (at 50% of maxBytes)
	// plus a few more records into the fresh WAL without exceeding maxBytes.
	assigned := make(map[string]netip.Addr)
	for i := range 28 {
		qname := fmt.Sprintf("durable-prev-%02d.example.com", i)
		ip4, _, seq, err := s.Assign(qname)
		if err != nil {
			t.Fatalf("Assign(%s): %v", qname, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("WaitDurable(%s): %v", qname, err)
		}
		assigned[qname] = ip4
	}
	// Wait for any background compaction goroutine to finish its failed write.
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.RLock()
		c := s.compacting
		s.mu.RUnlock()
		if !c || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); err != nil {
		t.Fatalf("expected failed compaction to leave mapping.wal.prev: %v", err)
	}

	// Close must surface the snapshot write failure and keep mapping.wal.prev intact.
	if err := s.Close(); !errors.Is(err, snapErr) {
		t.Fatalf("Close() err = %v, want %v", err, snapErr)
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); err != nil {
		t.Fatalf("mapping.wal.prev must be preserved when snapshot write fails: %v", err)
	}

	// Clear injected fault and reopen: every durable mapping must survive recovery.
	fakeIPSnapshotWriteHook = nil
	reopened := NewFakeIPStore(dir, 64)
	if err := reopened.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("reopen after failed close snapshot: %v", err)
	}
	defer reopened.Close()
	for qname, wantIP := range assigned {
		gotIP, _, ok := reopened.Lookup(qname)
		if !ok || gotIP != wantIP {
			t.Fatalf("after reopen Lookup(%s) = (%v, %v), want (%v, true)", qname, gotIP, ok, wantIP)
		}
	}
}

func TestFakeIPStoreRecoversCompactionAfterTransientSnapshotFailure(t *testing.T) {
	prevBackoff := fakeIPCompactRetryBackoff
	prevGrace := fakeIPTombstoneGrace
	fakeIPCompactRetryBackoff = 10 * time.Millisecond
	fakeIPTombstoneGrace = 0
	defer func() {
		fakeIPCompactRetryBackoff = prevBackoff
		fakeIPTombstoneGrace = prevGrace
		fakeIPSnapshotWriteHook = nil
	}()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	// Size capBytes comfortably above a 16-entry snapshot (~1KiB) but far below
	// 120 uncompacted WAL appends (~6KiB) so stalled compaction would overflow WAL.
	const capBytes = 4096
	s := NewFakeIPStore(dir, 16)
	s.maxBytes = capBytes
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}

	// Fail only the first snapshot write so mapping.wal.prev is left behind.
	var failedOnce atomic.Bool
	fakeIPSnapshotWriteHook = func(string) error {
		if failedOnce.CompareAndSwap(false, true) {
			return errors.New("transient disk full")
		}
		return nil
	}

	for i := range 120 {
		qname := fmt.Sprintf("recover-compact-%03d.example.com", i)
		_, _, seq, err := s.Assign(qname)
		if err != nil {
			t.Fatalf("Assign(%s): %v", qname, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("WaitDurable(%s): %v", qname, err)
		}
		if i == 40 {
			time.Sleep(15 * time.Millisecond)
		}
	}
	if !failedOnce.Load() {
		t.Fatal("expected initial snapshot failure to trigger")
	}

	// Wait for recovery compaction to finish and clean up mapping.wal.prev.
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.RLock()
		c := s.compacting
		s.mu.RUnlock()
		if !c {
			if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); os.IsNotExist(err) {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("compaction did not recover and clean up mapping.wal.prev")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Record all currently live mappings before simulating an abnormal crash.
	liveExpected := make(map[string]netip.Addr)
	s.mu.Lock()
	for name, id := range s.active.forward {
		liveExpected[name] = s.records[id].ipv4
	}
	if s.wal != nil {
		_ = s.wal.Close()
		s.wal = nil
	}
	s.closed = true
	s.mu.Unlock()
	// Wait for any background sync/compaction goroutine to exit cleanly.
	_ = s.Close()

	info, err := os.Stat(filepath.Join(dir, fakeIPWalName))
	if err != nil {
		t.Fatalf("stat wal: %v", err)
	}
	if info.Size() > capBytes {
		t.Fatalf("active WAL grew to %d bytes > maxBytes %d after transient snapshot failure", info.Size(), capBytes)
	}

	reopened := NewFakeIPStore(dir, 16)
	reopened.maxBytes = capBytes
	if err := reopened.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("reopen after crash: %v", err)
	}
	defer reopened.Close()
	if warn := reopened.LoadWarning(); warn != nil {
		t.Fatalf("reopen triggered quarantine warning: %v", warn)
	}
	for qname, wantIP := range liveExpected {
		gotIP, _, ok := reopened.Lookup(qname)
		if !ok || gotIP != wantIP {
			t.Fatalf("after crash reopen Lookup(%s) = (%v, %v), want (%v, true)", qname, gotIP, ok, wantIP)
		}
	}
}

func TestFakeIPStoreRotationWaitsForInFlightFdatasync(t *testing.T) {
	prevSync := fakeIPFdatasync
	prevCompactHook := fakeIPCompactBeforeWriteHook
	prevSnapHook := fakeIPSnapshotWriteHook
	prevBackoff := fakeIPCompactRetryBackoff
	fakeIPCompactRetryBackoff = 0
	defer func() {
		fakeIPFdatasync = prevSync
		fakeIPCompactBeforeWriteHook = prevCompactHook
		fakeIPSnapshotWriteHook = prevSnapHook
		fakeIPCompactRetryBackoff = prevBackoff
	}()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Step 1: force one failed compaction so mapping.wal.prev lingers on disk.
	var failFirst atomic.Bool
	fakeIPSnapshotWriteHook = func(string) error {
		if failFirst.CompareAndSwap(false, true) {
			return errors.New("transient snapshot error")
		}
		return nil
	}
	for i := range 24 {
		_, _, seq, err := s.Assign(fmt.Sprintf("seed-%02d.example.com", i))
		if err != nil {
			t.Fatalf("seed Assign %d: %v", i, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("seed WaitDurable %d: %v", i, err)
		}
		if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); err == nil {
			break
		}
	}
	// Wait for failed compaction goroutine to finish.
	for {
		s.mu.RLock()
		c := s.compacting
		s.mu.RUnlock()
		if !c {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); err != nil {
		t.Fatalf("expected lingering mapping.wal.prev: %v", err)
	}

	// Step 2: hold the retry compaction right before write, accumulate enough
	// active WAL bytes to cross the rotation threshold, then pause an active
	// fdatasync and let the retry compaction finish while fdatasync is in flight.
	retryEntered := make(chan struct{})
	releaseRetry := make(chan struct{})
	var retryOnce sync.Once
	fakeIPCompactBeforeWriteHook = func() {
		retryOnce.Do(func() {
			close(retryEntered)
			<-releaseRetry
		})
	}

	// Trigger retry compaction on next durable sync.
	_, _, seq0, err := s.Assign("trigger-retry.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WaitDurable(seq0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-retryEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("retry compaction did not start")
	}

	// Fill active WAL past 50% of maxBytes while retry compaction is paused.
	for i := range 20 {
		s.mu.RLock()
		ready := s.needsCompactLocked()
		s.mu.RUnlock()
		if ready {
			break
		}
		_, _, seq, err := s.Assign(fmt.Sprintf("fill-%02d.example.com", i))
		if err != nil {
			t.Fatalf("fill Assign %d: %v", i, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("fill WaitDurable %d: %v", i, err)
		}
	}

	// Pause the next fdatasync, record the current mapping.wal file identity,
	// and release retry compaction while fdatasync is still in flight.
	syncEntered := make(chan struct{})
	releaseSync := make(chan struct{})
	var syncOnce sync.Once
	var walReplacedDuringSync atomic.Bool

	s.mu.RLock()
	origWalFile := s.wal
	s.mu.RUnlock()
	origInfo, err := origWalFile.Stat()
	if err != nil {
		t.Fatal(err)
	}

	fakeIPFdatasync = func(fd int) error {
		entered := false
		syncOnce.Do(func() {
			entered = true
			close(syncEntered)
			<-releaseSync
			// Verify the active WAL file was NOT closed/replaced before fdatasync completed.
			s.mu.RLock()
			curWal := s.wal
			s.mu.RUnlock()
			if curWal != origWalFile {
				walReplacedDuringSync.Store(true)
			} else if curInfo, err := curWal.Stat(); err != nil || !os.SameFile(origInfo, curInfo) {
				walReplacedDuringSync.Store(true)
			}
		})
		if entered {
			return prevSync(fd)
		}
		return prevSync(fd)
	}

	waitDone := make(chan error, 1)
	go func() {
		_, _, finalSeq, err := s.Assign("during-sync.example.com")
		if err != nil {
			waitDone <- err
			return
		}
		waitDone <- s.WaitDurable(finalSeq)
	}()

	select {
	case <-syncEntered:
	case <-time.After(2 * time.Second):
		close(releaseRetry)
		close(releaseSync)
		t.Fatal("fdatasync did not enter")
	}

	// Let retry compaction finish and clear mapping.wal.prev while fdatasync is paused.
	close(releaseRetry)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			close(releaseSync)
			t.Fatal("retry compaction did not clear mapping.wal.prev")
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Give finishCompaction's defer time to execute while fdatasync is still blocked.
	time.Sleep(20 * time.Millisecond)

	// Now release fdatasync and assert the WAL was NOT rotated underneath it.
	close(releaseSync)
	if err := <-waitDone; err != nil {
		t.Fatalf("WaitDurable: %v", err)
	}
	if walReplacedDuringSync.Load() {
		t.Fatal("finishCompaction closed/rotated mapping.wal while fdatasync(fd) was still in flight")
	}
}

func TestFakeIPStoreAppendRefusesToExceedMaxBytes(t *testing.T) {
	prevHook := fakeIPCompactBeforeWriteHook
	defer func() { fakeIPCompactBeforeWriteHook = prevHook }()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	const capBytes = 1024
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = capBytes
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}

	// Stall background compaction so the active WAL cannot rotate away.
	releaseCompact := make(chan struct{})
	fakeIPCompactBeforeWriteHook = func() { <-releaseCompact }

	confirmed := make(map[string]netip.Addr)
	var rejected bool
	for i := range 64 {
		qname := fmt.Sprintf("cap-bound-%02d.example.com", i)
		ip4, _, seq, err := s.Assign(qname)
		if err != nil {
			rejected = true
			break
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("WaitDurable(%s): %v", qname, err)
		}
		confirmed[qname] = ip4
	}
	if !rejected {
		close(releaseCompact)
		_ = s.Close()
		t.Fatal("expected Assign to reject writes once active WAL would exceed maxBytes")
	}

	// Simulate abnormal crash while compaction is still stalled: WAL on disk must
	// be <= maxBytes so Open replays every confirmed mapping without quarantine.
	prevSnapHook := fakeIPSnapshotWriteHook
	fakeIPSnapshotWriteHook = func(string) error { return errors.New("crashed before snapshot") }
	s.mu.Lock()
	if s.wal != nil {
		_ = s.wal.Close()
		s.wal = nil
	}
	s.closed = true
	s.mu.Unlock()
	close(releaseCompact)
	_ = s.Close()
	fakeIPSnapshotWriteHook = prevSnapHook

	info, err := os.Stat(filepath.Join(dir, fakeIPWalName))
	if err != nil {
		t.Fatalf("stat wal: %v", err)
	}
	if info.Size() > capBytes {
		t.Fatalf("WAL on disk = %d bytes > maxBytes %d", info.Size(), capBytes)
	}

	reopened := NewFakeIPStore(dir, 64)
	reopened.maxBytes = capBytes
	if err := reopened.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("reopen after crash: %v", err)
	}
	defer reopened.Close()
	if warn := reopened.LoadWarning(); warn != nil {
		t.Fatalf("reopen quarantined WAL unexpectedly: %v", warn)
	}
	for qname, wantIP := range confirmed {
		gotIP, _, ok := reopened.Lookup(qname)
		if !ok || gotIP != wantIP {
			t.Fatalf("confirmed mapping lost after crash: Lookup(%s) = (%v, %v), want (%v, true)", qname, gotIP, ok, wantIP)
		}
	}
}

func TestFakeIPStoreNeverPublishesUnreadableOversizedSnapshot(t *testing.T) {
	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")

	// Start with a store that holds 24 mappings (encoded snapshot > 1024 bytes),
	// then shrink maxBytes below the encoded snapshot size so any snapshot write
	// would exceed loadLocked's read limit.
	s := NewFakeIPStore(dir, 64)
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	assigned := make(map[string]netip.Addr)
	for i := range 24 {
		qname := fmt.Sprintf("oversized-snap-check-%02d.example.com", i)
		ip4, _, seq, err := s.Assign(qname)
		if err != nil {
			t.Fatalf("Assign(%s): %v", qname, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("WaitDurable(%s): %v", qname, err)
		}
		assigned[qname] = ip4
	}

	// Verify writeFakeIPSnapshotFile rejects an oversized snapshot BEFORE rename,
	// leaving no oversized mapping.snap or leftover .tmp behind.
	s.mu.RLock()
	snap := s.captureSnapshotLocked()
	s.mu.RUnlock()
	if err := writeFakeIPSnapshotFile(dir, snap, 512); err == nil {
		t.Fatal("expected writeFakeIPSnapshotFile to reject snapshot exceeding maxBytes=512")
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPSnapshotName)); !os.IsNotExist(err) {
		t.Fatalf("oversized snapshot was unexpectedly published: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPSnapshotName+".tmp")); !os.IsNotExist(err) {
		t.Fatalf("oversized snapshot tmp file was not cleaned up: err=%v", err)
	}

	// Normal Close with default maxBytes publishes a readable snapshot; verify
	// default maxBytes for max_entries=8192 comfortably fits 8192 max-length 255B DNS names.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened := NewFakeIPStore(dir, 64)
	if err := reopened.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if warn := reopened.LoadWarning(); warn != nil {
		t.Fatalf("unexpected quarantine warning: %v", warn)
	}
	for qname, wantIP := range assigned {
		gotIP, _, ok := reopened.Lookup(qname)
		if !ok || gotIP != wantIP {
			t.Fatalf("reopen Lookup(%s) = (%v, %v), want (%v, true)", qname, gotIP, ok, wantIP)
		}
	}

	s8k := NewFakeIPStore(t.TempDir(), 8192)
	// Worst-case RFC 1035 255-byte qname record is ~338 bytes -> 8192 * 338 ~= 2.77MiB.
	if minNeed := 8192 * (83 + 255); s8k.maxBytes < minNeed {
		t.Fatalf("default maxBytes for 8192 entries = %d, want >= %d", s8k.maxBytes, minNeed)
	}
}

func TestFakeIPStoreRotationSyncsParentDirAndRollsBackOnError(t *testing.T) {
	prevFsyncDir := fakeIPFsyncDir
	prevCompactHook := fakeIPCompactBeforeWriteHook
	defer func() {
		fakeIPFsyncDir = prevFsyncDir
		fakeIPCompactBeforeWriteHook = prevCompactHook
	}()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Inject a parent dir fsync failure on the first rotation attempt: rotation
	// must roll back to the original mapping.wal without leaving mapping.wal.prev
	// behind or launching background compaction.
	var failOnce atomic.Bool
	var dirSyncedBeforeCompact atomic.Bool
	var compactEntered atomic.Bool
	fakeIPCompactBeforeWriteHook = func() {
		compactEntered.Store(true)
	}
	fakeIPFsyncDir = func(path string) error {
		if failOnce.CompareAndSwap(false, true) {
			return errors.New("injected parent dir fsync failure")
		}
		if !compactEntered.Load() {
			dirSyncedBeforeCompact.Store(true)
		}
		return prevFsyncDir(path)
	}

	var rotatedAttempted bool
	for i := range 24 {
		_, _, seq, err := s.Assign(fmt.Sprintf("dirsync-fail-%02d.example.com", i))
		if err != nil {
			t.Fatalf("Assign %d: %v", i, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("WaitDurable %d: %v", i, err)
		}
		if failOnce.Load() {
			rotatedAttempted = true
			break
		}
	}
	if !rotatedAttempted {
		t.Fatal("expected rotation to invoke fakeIPFsyncDir")
	}
	if compactEntered.Load() {
		t.Fatal("compaction started despite parent dir fsync failure")
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); !os.IsNotExist(err) {
		t.Fatalf("mapping.wal.prev left behind after rolled-back dir fsync failure: err=%v", err)
	}

	// Next Assign triggers rotation with a healthy fakeIPFsyncDir; parent
	// directory must be synced before background compaction begins.
	_, _, seq, err := s.Assign("dirsync-ok.example.com")
	if err != nil {
		t.Fatalf("Assign after dir fsync recovery: %v", err)
	}
	if err := s.WaitDurable(seq); err != nil {
		t.Fatalf("WaitDurable after dir fsync recovery: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !compactEntered.Load() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !compactEntered.Load() {
		t.Fatal("compaction did not run after dir fsync recovered")
	}
	if !dirSyncedBeforeCompact.Load() {
		t.Fatal("parent dir fsync did not run before launching compaction / activating new WAL")
	}
}

func TestFakeIPStoreDirFsyncRollbackFailureBlocksWritesUntilDirSynced(t *testing.T) {
	prevFsyncDir := fakeIPFsyncDir
	prevRemove := fakeIPWalRemove
	defer func() {
		fakeIPFsyncDir = prevFsyncDir
		fakeIPWalRemove = prevRemove
	}()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Fail parent dir fsync AND fail rollback Remove (works under both root and
	// non-root) so mapping.wal.prev stays on disk while mapping.wal is unsynced.
	var dirFsyncBlocked atomic.Bool
	dirFsyncBlocked.Store(true)
	var hitDirFsync atomic.Bool
	fakeIPFsyncDir = func(path string) error {
		if dirFsyncBlocked.Load() {
			hitDirFsync.Store(true)
			return errors.New("injected parent dir fsync failure")
		}
		return prevFsyncDir(path)
	}
	fakeIPWalRemove = func(path string) error {
		return errors.New("injected rollback remove failure")
	}

	confirmed := make(map[string]netip.Addr)
	for i := range 24 {
		qname := fmt.Sprintf("ro-rollback-%02d.example.com", i)
		ip4, _, seq, err := s.Assign(qname)
		if err != nil {
			t.Fatalf("seed Assign %d: %v", i, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("seed WaitDurable %d: %v", i, err)
		}
		confirmed[qname] = ip4
		if hitDirFsync.Load() {
			break
		}
	}
	if !hitDirFsync.Load() {
		t.Fatal("expected rotation to reach fakeIPFsyncDir")
	}

	// Verify rollback left mapping.wal.prev intact and blocked new writes.
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalPrevName)); err != nil {
		t.Fatalf("expected mapping.wal.prev to remain intact: %v", err)
	}
	if _, _, _, err := s.Assign("must-fail-unsynced.example.com"); err == nil {
		t.Fatal("Assign succeeded against an unsynced new WAL after rollback failure")
	}

	// Allow parent dir fsync to succeed: writes must resume safely once the
	// directory entry is durable.
	dirFsyncBlocked.Store(false)

	postIP, _, seq, err := s.Assign("after-dirsync-recovered.example.com")
	if err != nil {
		t.Fatalf("Assign after dir fsync recovery: %v", err)
	}
	if err := s.WaitDurable(seq); err != nil {
		t.Fatalf("WaitDurable after dir fsync recovery: %v", err)
	}
	confirmed["after-dirsync-recovered.example.com"] = postIP

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened := NewFakeIPStore(dir, 64)
	if err := reopened.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	for qname, wantIP := range confirmed {
		gotIP, _, ok := reopened.Lookup(qname)
		if !ok || gotIP != wantIP {
			t.Fatalf("reopen Lookup(%s) = (%v, %v), want (%v, true)", qname, gotIP, ok, wantIP)
		}
	}
}

func TestFakeIPStoreDirFsyncRecoveryCreatesWalBeforeSyncingDirAndOpenSyncsDir(t *testing.T) {
	prevFsyncDir := fakeIPFsyncDir
	prevRename := fakeIPWalRename
	prevSnapHook := fakeIPSnapshotWriteHook

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	var okStore *FakeIPStore
	defer func() {
		_ = s.Close()
		if okStore != nil {
			_ = okStore.Close()
		}
		fakeIPFsyncDir = prevFsyncDir
		fakeIPWalRename = prevRename
		fakeIPSnapshotWriteHook = prevSnapHook
	}()

	// Keep snapshot writes failing across both stores so background compaction
	// cannot race on fakeIPSnapshotWriteHook or delete mapping.wal.prev early.
	fakeIPSnapshotWriteHook = func(string) error { return errors.New("snapshot consolidation blocked") }

	// Allow the forward rename (wal -> prev) to succeed, fail parent dir fsync,
	// allow Remove(mapping.wal) to succeed, and fail the rollback rename
	// (prev -> wal) so only mapping.wal.prev exists on disk.
	var failRotationDirSync atomic.Bool
	failRotationDirSync.Store(true)
	var hitRotationDirSync atomic.Bool
	var recoverySawExistingWal atomic.Bool
	fakeIPWalRename = func(oldpath, newpath string) error {
		if filepath.Base(oldpath) == fakeIPWalPrevName {
			return errors.New("injected rollback rename failure")
		}
		return prevRename(oldpath, newpath)
	}
	fakeIPFsyncDir = func(path string) error {
		if failRotationDirSync.Load() {
			hitRotationDirSync.Store(true)
			return errors.New("injected rotation dir fsync failure")
		}
		if _, err := os.Stat(filepath.Join(path, fakeIPWalName)); err == nil {
			recoverySawExistingWal.Store(true)
		}
		return prevFsyncDir(path)
	}

	for i := range 24 {
		_, _, seq, err := s.Assign(fmt.Sprintf("rename-fail-%02d.example.com", i))
		if err != nil {
			t.Fatalf("seed Assign %d: %v", i, err)
		}
		if err := s.WaitDurable(seq); err != nil {
			t.Fatalf("seed WaitDurable %d: %v", i, err)
		}
		if hitRotationDirSync.Load() {
			break
		}
	}
	if !hitRotationDirSync.Load() {
		t.Fatal("expected rotation to reach fakeIPFsyncDir")
	}
	if _, err := os.Stat(filepath.Join(dir, fakeIPWalName)); !os.IsNotExist(err) {
		t.Fatalf("expected mapping.wal to be absent after Remove succeeded and Rename failed: err=%v", err)
	}

	// Allow recovery dir fsync: appendWalLocked MUST recreate mapping.wal BEFORE
	// calling fakeIPFsyncDir so the new file's directory entry is synced.
	failRotationDirSync.Store(false)
	_, _, seq, err := s.Assign("recreate-before-sync.example.com")
	if err != nil {
		t.Fatalf("Assign after rename-fail recovery: %v", err)
	}
	if err := s.WaitDurable(seq); err != nil {
		t.Fatalf("WaitDurable after rename-fail recovery: %v", err)
	}
	if !recoverySawExistingWal.Load() {
		t.Fatal("fakeIPFsyncDir ran before mapping.wal was recreated")
	}

	// Stop store s before mutating fakeIPFsyncDir for the Open sub-checks.
	_ = s.Close()

	// Open with only mapping.wal.prev on disk and snapshot consolidation failing:
	// Open must fail if syncing the recreated mapping.wal directory entry fails,
	// and must sync after creating mapping.wal when healthy.
	openDir := t.TempDir()
	prevBytes, err := os.ReadFile(filepath.Join(dir, fakeIPWalPrevName))
	if err != nil {
		t.Fatalf("read prev wal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(openDir, fakeIPWalPrevName), prevBytes, fakeIPFileMode); err != nil {
		t.Fatalf("seed openDir prev wal: %v", err)
	}
	fakeIPFsyncDir = func(path string) error {
		return errors.New("injected open dir fsync failure")
	}
	failStore := NewFakeIPStore(openDir, 64)
	if err := failStore.Open(v4, netip.Prefix{}); err == nil {
		_ = failStore.Close()
		t.Fatal("Open succeeded despite parent dir fsync failure for recreated mapping.wal")
	}
	if failStore.Ready() {
		t.Fatal("store marked ready despite Open parent dir fsync failure")
	}

	// Once dir fsync works, Open recreates mapping.wal and syncs parent dir even
	// when snapshot consolidation still fails.
	_ = os.Remove(filepath.Join(openDir, fakeIPWalName))
	var openSawRecreatedWal atomic.Bool
	fakeIPFsyncDir = func(path string) error {
		if _, err := os.Stat(filepath.Join(path, fakeIPWalName)); err == nil {
			openSawRecreatedWal.Store(true)
		}
		return prevFsyncDir(path)
	}
	okStore = NewFakeIPStore(openDir, 64)
	if err := okStore.Open(v4, netip.Prefix{}); err != nil {
		t.Fatalf("Open with healthy dir fsync failed: %v", err)
	}
	if !openSawRecreatedWal.Load() {
		t.Fatal("Open did not sync parent directory after recreating mapping.wal")
	}
}

func TestFakeIPStoreRollbackReopenFailureSelfHealsOnNextAssign(t *testing.T) {
	prevFsyncDir := fakeIPFsyncDir
	defer func() { fakeIPFsyncDir = prevFsyncDir }()

	dir := t.TempDir()
	v4 := netip.MustParsePrefix("198.18.0.0/24")
	s := NewFakeIPStore(dir, 64)
	s.maxBytes = 2048
	if err := s.Open(v4, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Simulate rollback leaving s.wal nil (e.g. reopen failed transiently after
	// rename rollback); store must recover on the next Assign by reopening +
	// syncing parent dir instead of staying permanently stuck with "wal is not open".
	s.mu.Lock()
	if s.wal != nil {
		_ = s.wal.Close()
		s.wal = nil
	}
	s.walDirUnsynced = true
	s.mu.Unlock()

	var syncedDir atomic.Bool
	fakeIPFsyncDir = func(path string) error {
		if _, err := os.Stat(filepath.Join(path, fakeIPWalName)); err == nil {
			syncedDir.Store(true)
		}
		return prevFsyncDir(path)
	}

	ip4, _, seq, err := s.Assign("self-heal-after-reopen-fail.example.com")
	if err != nil {
		t.Fatalf("Assign did not self-heal after nil WAL: %v", err)
	}
	if err := s.WaitDurable(seq); err != nil {
		t.Fatalf("WaitDurable: %v", err)
	}
	if !syncedDir.Load() {
		t.Fatal("expected self-heal reopen to sync parent directory")
	}
	if got, _, ok := s.Lookup("self-heal-after-reopen-fail.example.com"); !ok || got != ip4 {
		t.Fatalf("Lookup = (%v, %v), want (%v, true)", got, ok, ip4)
	}
}
