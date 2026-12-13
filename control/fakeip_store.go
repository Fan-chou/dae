/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/dae/config"
	"golang.org/x/sys/unix"
)

const (
	fakeIPSnapshotMagic      = "KDAEFAK1"
	fakeIPStoreVersionV1     = 1
	fakeIPStoreVersionV2     = 2
	fakeIPStoreVersionV3     = 3
	fakeIPStoreVersionV4     = 4
	fakeIPStoreVersion       = 5
	fakeIPHistoryEntryBytes  = 17 // unmasked IPv6 address and prefix bits
	fakeIPWalAlloc           = uint8(1)
	fakeIPWalAllocV2         = uint8(2)
	fakeIPWalAllocV3         = uint8(3)
	fakeIPWalReplace         = uint8(4) // V3 + victim IPv4, release count and released IPv4s
	fakeIPRecordRetired      = uint8(1)
	fakeIPFileMode           = 0o600
	fakeIPDirMode            = 0o700
	fakeIPSnapshotName       = "mapping.bin"
	fakeIPWalName            = "mapping.wal"
	fakeIPWalPrevName        = "mapping.wal.prev"
	fakeIPWalCompactMinBytes = 64 << 10
)

var (
	fakeIPDefaultInet4           = netip.MustParsePrefix("198.18.0.0/15")
	fakeIPDefaultInet6           = netip.MustParsePrefix("fd00:daee::/96")
	fakeIPTombstoneGrace         = 24 * time.Hour
	fakeIPFdatasync              = unix.Fdatasync
	fakeIPWalWriteHook           func([]byte) error
	fakeIPCompactBeforeWriteHook func()
	fakeIPSnapshotWriteHook      func(string) error
	fakeIPFsyncDir               = fsyncDir
	fakeIPWalRemove              = os.Remove
	fakeIPWalRename              = os.Rename
	fakeIPCompactRetryBackoff    = 2 * time.Second
	errFakeIPNotDurable          = errors.New("fakeip wal sync failed")
)

var (
	errFakeIPStoreClosed = errors.New("fakeip store is closed")
	errFakeIPNotReady    = errors.New("fakeip store is not ready")
)

type fakeIPInternID uint32

type fakeIPRecord struct {
	qname       string
	ipv4        netip.Addr
	ipv6        netip.Addr
	origin4     netip.Prefix
	origin6     netip.Prefix
	updatedUnix int64
	updatedNsec int32 // subsecond LRU order, only needed until the eviction is journaled
	retiredUnix int64
	seq         uint64
	retired     bool
	// Publication and DNS cache lifetimes protect ownership independently
	// of membership in the active LRU and long-lived flow leases.
	publishing int
	validUntil int64
}

type fakeIPGeneration struct {
	inet4   netip.Prefix
	inet6   netip.Prefix
	forward map[string]fakeIPInternID
	v4      map[uint32]fakeIPInternID
	v6      map[uint32]fakeIPInternID
	usedV4  map[uint32]struct{}
	usedV6  map[uint32]struct{}
}

// Empty retired generations (including those from older snapshots) must not
// claim addresses that the kernel prefix map no longer intercepts.
func (g *fakeIPGeneration) hasMappings() bool {
	return g != nil && (len(g.forward) != 0 || len(g.usedV4) != 0 || len(g.usedV6) != 0)
}

func newFakeIPGeneration(inet4, inet6 netip.Prefix) *fakeIPGeneration {
	return &fakeIPGeneration{
		inet4:   inet4,
		inet6:   inet6,
		forward: make(map[string]fakeIPInternID),
		v4:      make(map[uint32]fakeIPInternID),
		v6:      make(map[uint32]fakeIPInternID),
		usedV4:  make(map[uint32]struct{}),
		usedV6:  make(map[uint32]struct{}),
	}
}

// FakeIPStore is process-owned mapping state. ControlPlane generations share
// one store and only swap FakeIPPolicy.
type FakeIPStore struct {
	dir string
	// Stable peer aliases cannot be evicted, reused, or reset after disk corruption.
	stableAliases bool

	mu                      sync.RWMutex
	ready                   bool
	closed                  bool
	active                  *fakeIPGeneration
	retired                 []*fakeIPGeneration
	records                 []fakeIPRecord
	intern                  []string
	freeIDs                 []fakeIPInternID
	names                   map[string]fakeIPInternID
	rev4                    map[uint32]fakeIPInternID
	rev6                    map[[16]byte]fakeIPInternID
	seq                     uint64
	durable                 uint64
	syncErr                 error
	wal                     *os.File
	walBytes                int64
	walTruncateTo           int64
	walNeedsTrunc           bool
	walPrevLoaded           bool
	walDirUnsynced          bool
	walSyncRunning          bool
	walSyncDone             chan struct{}
	compactPending          bool
	compacting              bool
	compactDone             chan struct{}
	lastCompactFail         time.Time
	lastCompactFailWalBytes int64
	waiters                 map[uint64][]chan struct{}
	maxLive                 int
	initialDir              string
	initialMaxLive          int
	openSeq                 uint64
	maxBytes                int // WAL segment limit
	snapshotLimit           int
	snapshotReserved        int
	// Retired owners recycled since the last assignment. Persist these
	// with the next WAL record before any recycled address is published.
	released    [][4]byte
	releasedGen uint64
	diskOK      bool
	loadWarn    error
	// epoch changes whenever memory is reset; leases from an older table
	// never protect or release records in the new one.
	epoch      uint64
	leases     map[fakeIPInternID]int
	leaseCount int
	// Older AAAAs for a still-owned A record share its lease and lifetime.
	// Only owners that switched IPv6 pools need this extra state.
	previous6 map[fakeIPInternID][]netip.Prefix
	kernel    fakeIPKernelPrefixes
}

func NewFakeIPStore(dir string, maxEntries int) *FakeIPStore {
	if maxEntries <= 0 {
		maxEntries = config.FakeIPDefaultMaxEntries
	}
	if maxEntries > config.FakeIPHardMaxEntries {
		maxEntries = config.FakeIPHardMaxEntries
	}
	// max_entries limits active names. Files can also contain retired
	// owners from a larger configuration. Keep the same bounded format
	// budget across restarts so that a shrink cannot quarantine valid
	// mappings or prevent them from being compacted again.
	const fileLimit = 64 + config.FakeIPHardMaxEntries*512
	return &FakeIPStore{
		dir:            dir,
		initialDir:     dir,
		initialMaxLive: maxEntries,
		names:          make(map[string]fakeIPInternID),
		rev4:           make(map[uint32]fakeIPInternID),
		rev6:           make(map[[16]byte]fakeIPInternID),
		waiters:        make(map[uint64][]chan struct{}),
		maxLive:        maxEntries,
		maxBytes:       fileLimit,
		snapshotLimit:  fileLimit,
	}
}

func FakeIPStorePath(configDir, configured string) string {
	rel := configured
	if rel == "" {
		rel = config.FakeIPDefaultPath
	}
	if filepath.IsAbs(rel) {
		return rel
	}
	return filepath.Join(configDir, rel)
}

func (s *FakeIPStore) Open(inet4, inet6 netip.Prefix) error {
	if s == nil {
		return errFakeIPStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.openLocked(inet4, inet6)
}

func (s *FakeIPStore) openLocked(inet4, inet6 netip.Prefix) error {
	if s.closed {
		return errFakeIPStoreClosed
	}
	if err := os.MkdirAll(s.dir, fakeIPDirMode); err != nil {
		return fmt.Errorf("create fakeip dir: %w", err)
	}
	if err := os.Chmod(s.dir, fakeIPDirMode); err != nil {
		return fmt.Errorf("protect fakeip dir: %w", err)
	}
	s.resetMemoryLocked(inet4, inet6)
	loadErr := s.loadLocked()
	s.loadWarn = nil
	if loadErr != nil {
		if s.stableAliases {
			return fmt.Errorf("load stable UDP peer mappings: %w", loadErr)
		}
		s.quarantineDiskLocked()
		s.resetMemoryLocked(inet4, inet6)
		s.loadWarn = fmt.Errorf("fakeip store load failed; quarantined as *.corrupt-* under %s and reset: %w", s.dir, loadErr)
	}
	if err := s.openWalLocked(); err != nil {
		return err
	}
	if err := fakeIPFsyncDir(s.dir); err != nil {
		_ = s.wal.Close()
		s.wal = nil
		s.walBytes = 0
		return fmt.Errorf("sync fakeip wal directory: %w", err)
	}
	_, snapErr := os.Stat(filepath.Join(s.dir, fakeIPSnapshotName))
	s.diskOK = loadErr == nil || os.IsNotExist(snapErr)
	if s.walPrevLoaded && s.diskOK {
		// Consolidate any rotated WAL segment left by a crash mid-compaction so
		// steady-state rotations always start without a pre-existing prev file.
		_ = s.flushSnapshotLocked()
	}
	s.openSeq = s.seq
	s.ready = true
	return nil
}

// revertUncommittedOpen undoes a shared store's initial Open when the prepared
// reload candidate that opened it fails before commit and no new assignments
// were written to the store.
func (s *FakeIPStore) revertUncommittedOpen() {
	if s == nil {
		return
	}
	s.kernel.mu.Lock()
	s.mu.Lock()
	if s.closed || !s.ready || s.seq != s.openSeq {
		s.mu.Unlock()
		s.kernel.mu.Unlock()
		return
	}
	s.kernel.close()
	s.kernel.retired = nil
	s.kernel.dirty = false
	s.ready = false
	s.failUndurableWaitersLocked()
	for (s.walSyncRunning && s.walSyncDone != nil) || (s.compacting && s.compactDone != nil) {
		done := s.walSyncDone
		if done == nil {
			done = s.compactDone
		}
		s.mu.Unlock()
		s.kernel.mu.Unlock()
		<-done
		s.kernel.mu.Lock()
		s.mu.Lock()
	}
	if s.closed || s.seq != s.openSeq {
		s.mu.Unlock()
		s.kernel.mu.Unlock()
		return
	}
	if s.wal != nil {
		_ = s.wal.Close()
		s.wal = nil
		s.walBytes = 0
	}
	s.resetMemoryLocked(netip.Prefix{}, netip.Prefix{})
	s.active = nil
	s.dir = s.initialDir
	s.maxLive = s.initialMaxLive
	s.mu.Unlock()
	s.kernel.mu.Unlock()
}

func (s *FakeIPStore) resetMemoryLocked(inet4, inet6 netip.Prefix) {
	s.active = newFakeIPGeneration(inet4, inet6)
	s.retired = nil
	s.records = nil
	s.intern = nil
	s.freeIDs = nil
	s.names = make(map[string]fakeIPInternID)
	s.rev4 = make(map[uint32]fakeIPInternID)
	s.rev6 = make(map[[16]byte]fakeIPInternID)
	s.previous6 = nil
	s.snapshotReserved = 0
	s.released = nil
	s.releasedGen++
	s.seq = 0
	s.durable = 0
	s.syncErr = nil
	s.walBytes = 0
	s.walTruncateTo = 0
	s.walNeedsTrunc = false
	s.walPrevLoaded = false
	s.epoch++
	s.leases = nil
	s.leaseCount = 0
}

func (s *FakeIPStore) quarantineDiskLocked() {
	ts := fmt.Sprintf("%d", time.Now().UnixNano())
	for _, name := range []string{fakeIPSnapshotName, fakeIPWalName, fakeIPWalPrevName} {
		src := filepath.Join(s.dir, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		_ = os.Rename(src, src+".corrupt-"+ts)
	}
}

func (s *FakeIPStore) Close() error {
	if s == nil {
		return nil
	}
	s.kernel.mu.Lock()
	s.kernel.close()
	s.mu.Lock()
	s.closed = true
	s.kernel.mu.Unlock()
	s.ready = false
	s.failUndurableWaitersLocked()
	for (s.walSyncRunning && s.walSyncDone != nil) || (s.compacting && s.compactDone != nil) {
		var done chan struct{}
		if s.walSyncRunning && s.walSyncDone != nil {
			done = s.walSyncDone
		} else {
			done = s.compactDone
		}
		s.mu.Unlock()
		<-done
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	if s.wal != nil || s.walDirUnsynced {
		flushErr := s.flushSnapshotLocked()
		var closeErr error
		if s.wal != nil {
			closeErr = s.wal.Close()
			s.wal = nil
			s.walBytes = 0
		}
		if flushErr == nil {
			s.walDirUnsynced = false
		}
		return errors.Join(flushErr, closeErr)
	}
	return nil
}

func (s *FakeIPStore) Ready() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready && !s.closed
}

func (s *FakeIPStore) LoadWarning() error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadWarn
}

func (s *FakeIPStore) HasActiveInet6() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	has := s.active != nil && s.active.inet6.IsValid() && s.active.inet6.Addr().Is6() && !s.active.inet6.Addr().Is4In6()
	s.mu.RUnlock()
	return has
}

func (s *FakeIPStore) Prefixes() (active []netip.Prefix, retired []netip.Prefix) {
	if s == nil {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.active != nil {
		active = []netip.Prefix{s.active.inet4, s.active.inet6}
	}
	for _, gen := range s.retired {
		if !gen.hasMappings() {
			continue
		}
		retired = append(retired, gen.inet4, gen.inet6)
	}
	return active, retired
}

func (s *FakeIPStore) Contains(addr netip.Addr) bool {
	return s.prefixContains(addr)
}

func (s *FakeIPStore) prefixContains(addr netip.Addr) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.prefixContainsLocked(addr)
}

func (s *FakeIPStore) prefixContainsLocked(addr netip.Addr) bool {
	if _, ok := s.lookBackLocked(addr); ok {
		return true
	}
	if s.active != nil && (s.active.inet4.Contains(addr) || s.active.inet6.Contains(addr)) {
		return true
	}
	for _, gen := range s.retired {
		if (gen.inet4.Contains(addr) || gen.inet6.Contains(addr)) && gen.hasMappings() {
			return true
		}
	}
	// A retired prefix remains synthetic until its kernel deletion succeeds.
	for _, p := range s.kernel.retired {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *FakeIPStore) LookBack(addr netip.Addr) (string, bool) {
	if s == nil || !addr.IsValid() {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.ready {
		return "", false
	}
	id, ok := s.lookBackLocked(addr)
	if !ok || int(id) >= len(s.intern) {
		return "", false
	}
	// Reservations block collisions immediately. Stable UDP aliases become
	// routable only after WAL sync, including when decoded by another endpoint.
	// DNS records may already have published addresses from an earlier seq.
	if s.stableAliases && s.records[id].seq > s.durable {
		return "", false
	}
	return s.intern[id], true
}

// Touch records DNS-time activity so eviction prefers idle names over popular
// ones that were assigned first. Packet LookBack stays read-only.
func (s *FakeIPStore) Touch(qname string) {
	qname = canonicalizeFakeIPQname(qname)
	if s == nil || qname == "" {
		return
	}
	s.mu.Lock()
	s.touchLocked(qname, time.Now())
	s.mu.Unlock()
}

func (s *FakeIPStore) touchLocked(qname string, now time.Time) {
	if s.active == nil {
		return
	}
	id, hit := s.active.forward[qname]
	if !hit || int(id) >= len(s.records) {
		return
	}
	rec := &s.records[id]
	if !rec.retired && rec.qname == qname {
		rec.updatedUnix, rec.updatedNsec = now.Unix(), int32(now.Nanosecond())
	}
}

func (s *FakeIPStore) Lookup(qname string) (v4, v6 netip.Addr, ok bool) {
	qname = canonicalizeFakeIPQname(qname)
	if s == nil || qname == "" {
		return netip.Addr{}, netip.Addr{}, false
	}
	s.mu.RLock()
	if !s.ready || s.active == nil {
		s.mu.RUnlock()
		return netip.Addr{}, netip.Addr{}, false
	}
	id, hit := s.active.forward[qname]
	if !hit || int(id) >= len(s.records) {
		s.mu.RUnlock()
		return netip.Addr{}, netip.Addr{}, false
	}
	rec := s.records[id]
	if rec.retired || rec.seq > s.durable {
		s.mu.RUnlock()
		return netip.Addr{}, netip.Addr{}, false
	}
	v4, v6 = s.liveAddrsLocked(rec)
	ok = v4.IsValid() || v6.IsValid()
	s.mu.RUnlock()
	if ok {
		s.Touch(qname)
	}
	return v4, v6, ok
}

func (s *FakeIPStore) Assign(qname string) (netip.Addr, netip.Addr, uint64, error) {
	return s.assign(qname, 0)
}

// assign holds the owner across group commit. A concurrent eviction may
// retire it, but cannot recycle either address before DNS publication.
func (s *FakeIPStore) assign(qname string, ttl uint32) (netip.Addr, netip.Addr, uint64, error) {
	qname = canonicalizeFakeIPQname(qname)
	if s == nil {
		return netip.Addr{}, netip.Addr{}, 0, errFakeIPStoreClosed
	}
	if qname == "" {
		return netip.Addr{}, netip.Addr{}, 0, fmt.Errorf("empty qname")
	}
	s.mu.Lock()
	defer func() {
		prune := s.kernel.dirty
		s.mu.Unlock()
		if prune {
			s.pruneKernelPrefixes()
		}
	}()
	if !s.ready || s.closed || s.active == nil || !s.active.inet4.IsValid() {
		return netip.Addr{}, netip.Addr{}, 0, errFakeIPNotReady
	}
	id, err := s.reserveDNSLocked(qname)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, 0, err
	}
	rec := s.records[id]
	v4, v6 := s.liveAddrsLocked(rec)
	var seq uint64
	if rec.seq > s.durable {
		seq = rec.seq
		epoch := s.epoch
		s.records[id].publishing++
		ch := s.waiterLocked(seq)
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
		if s.epoch != epoch {
			return netip.Addr{}, netip.Addr{}, 0, errFakeIPLeaseMappingChanged
		}
		s.records[id].publishing--
		if s.closed {
			return netip.Addr{}, netip.Addr{}, 0, errFakeIPStoreClosed
		}
		if s.durable < seq {
			err := s.syncErr
			if err == nil {
				err = errFakeIPNotDurable
			}
			return netip.Addr{}, netip.Addr{}, 0, fmt.Errorf("fakeip mapping not durable: %w", err)
		}
		for _, addr := range []netip.Addr{v4, v6} {
			if !addr.IsValid() {
				continue
			}
			if owner, ok := s.lookBackLocked(addr); !ok || owner != id || s.records[id].qname != qname {
				return netip.Addr{}, netip.Addr{}, 0, errFakeIPLeaseMappingChanged
			}
		}
	}
	if ttl > 0 {
		// Round up: a response issued late in a second gets its full TTL.
		s.records[id].validUntil = max(s.records[id].validUntil, time.Now().Unix()+int64(ttl)+1)
	}
	return v4, v6, seq, nil
}

// Both new and revived owners consume a live slot. Select the victim
// without mutating the table, then commit both sides in one WAL record.
func (s *FakeIPStore) reserveDNSLocked(qname string) (fakeIPInternID, error) {
	now := time.Now()
	id, active := s.active.forward[qname]
	if active && (!s.active.inet6.IsValid() || s.active.inet6.Contains(s.records[id].ipv6)) {
		s.touchLocked(qname, now)
		return id, nil
	}
	s.expireTombstonesLocked(now)
	found := active
	victim := -1
	if !active {
		id, found = s.revivableOwnerLocked(qname)
		if s.stableAliases {
			// Legacy peer records allocated a pair through Assign. They
			// obey the same non-recycling rule as single-family aliases.
			if !found {
				if err := s.checkPeerCapacityLocked(); err != nil {
					return 0, err
				}
			}
		} else {
			victim = s.evictionCandidateLocked()
		}
		// Allow one admission beyond the live and tombstone budgets:
		// expiry runs before this assignment retires its victim. Leases
		// have a separate hard cap and cannot be reclaimed for space.
		if !found && len(s.records)-len(s.freeIDs) >= 2*s.maxLive+len(s.leases)+1 {
			return 0, fmt.Errorf("fakeip table full: outstanding publications or DNS TTLs")
		}
	}
	var rec fakeIPRecord
	if found {
		rec = s.records[id]
	} else {
		v4, err := s.allocateLocked(qname, true)
		if err != nil {
			return 0, err
		}
		rec = fakeIPRecord{qname: qname, ipv4: v4, origin4: s.active.inet4}
	}
	if s.active.inet6.IsValid() && !s.active.inet6.Contains(rec.ipv6) {
		v6, err := s.nextIPv6Locked(id, rec)
		if err != nil {
			return 0, err
		}
		rec.ipv6, rec.origin6 = v6, s.active.inet6
	}
	rec.retired, rec.retiredUnix = false, 0
	rec.updatedUnix, rec.updatedNsec, rec.seq = now.Unix(), int32(now.Nanosecond()), s.seq+1
	var evicted netip.Addr
	if victim >= 0 {
		evicted = s.records[victim].ipv4
	}
	if err := s.checkSnapshotBudgetLocked(id, found, rec); err != nil {
		return 0, err
	}
	if err := s.appendAssignmentLocked(rec, evicted); err != nil {
		return 0, err
	}
	s.seq = rec.seq
	if victim >= 0 {
		s.retireOwnerLocked(fakeIPInternID(victim), rec.updatedUnix)
	}
	if !found {
		id = s.internNewLocked(qname)
	} else if !active {
		// A revived owner may still be linked from a previous generation
		// with the same IPv4 pool. Restoring it must not reactivate a
		// later eviction.
		for _, gen := range s.retired {
			if prior, ok := gen.forward[qname]; ok && prior == id {
				delete(gen.forward, qname)
			}
		}
	}
	s.installRecordLocked(id, rec)
	s.active.forward[qname] = id
	s.markUsedLocked(s.active, id, rec)
	return id, nil
}

func (s *FakeIPStore) revivableOwnerLocked(qname string) (fakeIPInternID, bool) {
	id, ok := s.names[qname]
	if !ok || int(id) >= len(s.records) || s.active == nil {
		return 0, false
	}
	rec := s.records[id]
	return id, rec.qname == qname && rec.origin4 == s.active.inet4 && s.active.inet4.Contains(rec.ipv4)
}

func (s *FakeIPStore) liveAddrsLocked(rec fakeIPRecord) (v4, v6 netip.Addr) {
	if s.active != nil && s.active.inet4.Contains(rec.ipv4) {
		v4 = rec.ipv4
	}
	if s.active != nil && s.active.inet6.IsValid() && s.active.inet6.Contains(rec.ipv6) {
		v6 = rec.ipv6
	}
	return v4, v6
}

func (s *FakeIPStore) WaitDurable(seq uint64) error {
	if s == nil {
		return errFakeIPStoreClosed
	}
	if seq == 0 {
		return nil
	}
	s.mu.Lock()
	if s.durable >= seq {
		s.mu.Unlock()
		return nil
	}
	if s.closed {
		err := s.syncErr
		if err == nil {
			err = errFakeIPStoreClosed
		}
		s.mu.Unlock()
		return fmt.Errorf("fakeip mapping not durable: %w", err)
	}
	ch := s.waiterLocked(seq)
	s.mu.Unlock()
	<-ch

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.durable >= seq {
		return nil
	}
	err := s.syncErr
	if err == nil {
		if s.closed {
			err = errFakeIPStoreClosed
		} else {
			err = errFakeIPNotDurable
		}
	}
	return fmt.Errorf("fakeip mapping not durable: %w", err)
}

func (s *FakeIPStore) ApplyRanges(inet4, inet6 netip.Prefix) {
	if s == nil {
		return
	}
	s.kernel.mu.Lock()
	defer s.kernel.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyRangesLocked(inet4, inet6, false)
}

func (s *FakeIPStore) RetireActive(next4, next6 netip.Prefix) {
	if s == nil {
		return
	}
	s.kernel.mu.Lock()
	defer s.kernel.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyRangesLocked(next4, next6, true)
}

func (s *FakeIPStore) applyRangesLocked(inet4, inet6 netip.Prefix, force bool) {
	if s.active == nil {
		s.active = newFakeIPGeneration(inet4, inet6)
		s.restoreMatchingRetiredLocked(inet4, inet6)
		return
	}
	if force {
		s.retireActiveGenerationLocked()
		s.active = newFakeIPGeneration(inet4, inet6)
		return
	}
	if s.active.inet4 == inet4 && s.active.inet6 == inet6 {
		if len(s.active.forward) == 0 {
			s.restoreMatchingRetiredLocked(inet4, inet6)
		}
		return
	}
	if s.active.inet4 == inet4 {
		// IPv4 pool did not move: keep live A mappings. Only the IPv6 pool
		// is parked so old fake AAAA still LookBack, and new AAAA is not
		// advertised until inet6 matches again.
		s.replaceActiveInet6Locked(inet6)
		return
	}
	s.retireActiveGenerationLocked()
	s.active = newFakeIPGeneration(inet4, inet6)
	s.restoreMatchingRetiredLocked(inet4, inet6)
}

func (s *FakeIPStore) retireActiveGenerationLocked() {
	if !s.active.hasMappings() {
		return
	}
	now := time.Now().Unix()
	s.retired = append(s.retired, s.active)
	for _, id := range s.active.forward {
		s.records[id].retired = true
		s.records[id].retiredUnix = now
	}
}

func (s *FakeIPStore) replaceActiveInet6Locked(inet6 netip.Prefix) {
	old6 := s.active.inet6
	if old6 == inet6 {
		return
	}
	if old6.IsValid() {
		s.parkInet6Locked(old6)
	}
	s.active.inet6 = inet6
	if inet6.IsValid() {
		s.adoptParkedInet6Locked(inet6)
	}
}

func (s *FakeIPStore) parkInet6Locked(old6 netip.Prefix) {
	if s.active == nil || !old6.IsValid() || len(s.active.usedV6) == 0 {
		return
	}
	parked := newFakeIPGeneration(netip.Prefix{}, old6)
	parked.usedV6 = s.active.usedV6
	parked.v6 = s.active.v6
	s.retired = append(s.retired, parked)
	s.active.usedV6 = make(map[uint32]struct{})
	s.active.v6 = make(map[uint32]fakeIPInternID)
}

func (s *FakeIPStore) adoptParkedInet6Locked(inet6 netip.Prefix) {
	if s.active == nil || !inet6.IsValid() {
		return
	}
	for i := len(s.retired) - 1; i >= 0; i-- {
		gen := s.retired[i]
		if !gen.hasMappings() || gen.inet6 != inet6 || gen.inet4.IsValid() {
			continue
		}
		s.active.usedV6 = gen.usedV6
		s.active.v6 = gen.v6
		s.retired = append(s.retired[:i], s.retired[i+1:]...)
		break
	}
	if s.active.usedV6 == nil {
		s.active.usedV6 = make(map[uint32]struct{})
	}
	if s.active.v6 == nil {
		s.active.v6 = make(map[uint32]fakeIPInternID)
	}
	for _, id := range s.active.forward {
		rec := s.records[id]
		if off, ok := fakeIPOffset(s.active.inet6, rec.ipv6); ok {
			s.active.v6[off] = id
			s.active.usedV6[off] = struct{}{}
		}
	}
}

func (s *FakeIPStore) ensureParkedInet6Locked(origin6 netip.Prefix, id fakeIPInternID, rec fakeIPRecord) {
	if !rec.ipv6.IsValid() {
		return
	}
	p6 := origin6
	if !p6.IsValid() || !p6.Contains(rec.ipv6) {
		if fakeIPDefaultInet6.Contains(rec.ipv6) {
			p6 = fakeIPDefaultInet6
		} else {
			p6, _ = rec.ipv6.Prefix(96)
		}
	}
	if !p6.IsValid() {
		return
	}
	var parked *fakeIPGeneration
	for _, gen := range s.retired {
		if gen != nil && gen.inet6 == p6 && !gen.inet4.IsValid() {
			parked = gen
			break
		}
	}
	if parked == nil {
		parked = newFakeIPGeneration(netip.Prefix{}, p6)
		s.retired = append(s.retired, parked)
	}
	s.markUsedLocked(parked, id, rec)
}

func (s *FakeIPStore) nextIPv6Locked(id fakeIPInternID, rec fakeIPRecord) (netip.Addr, error) {
	if rec.ipv6.IsValid() {
		for _, prior := range s.previous6[id] {
			if s.active.inet6.Contains(prior.Addr()) {
				return prior.Addr(), nil
			}
		}
	}
	return s.allocateLocked(rec.qname, false)
}

func (s *FakeIPStore) restoreMatchingRetiredLocked(inet4, inet6 netip.Prefix) {
	for i := len(s.retired) - 1; i >= 0; i-- {
		gen := s.retired[i]
		if !gen.hasMappings() || gen.inet4 != inet4 || gen.inet6 != inet6 {
			continue
		}
		s.active = gen
		s.retired = append(s.retired[:i], s.retired[i+1:]...)
		for name, id := range gen.forward {
			s.records[id].retired = false
			s.records[id].retiredUnix = 0
			s.names[name] = id
		}
		s.trimActiveLocked(time.Now().Unix())
		return
	}
}

func (s *FakeIPStore) internLocked(qname string) fakeIPInternID {
	if id, ok := s.names[qname]; ok {
		return id
	}
	return s.internNewLocked(qname)
}

func (s *FakeIPStore) internNewLocked(qname string) fakeIPInternID {
	for len(s.freeIDs) > 0 {
		last := len(s.freeIDs) - 1
		id := s.freeIDs[last]
		s.freeIDs = s.freeIDs[:last]
		if int(id) < len(s.records) && s.records[id].qname == "" && !s.leasedLocked(int(id)) {
			s.records[id] = fakeIPRecord{}
			if int(id) < len(s.intern) {
				s.intern[id] = qname
			}
			s.names[qname] = id
			return id
		}
	}
	id := fakeIPInternID(len(s.intern))
	s.intern = append(s.intern, qname)
	s.names[qname] = id
	for int(id) >= len(s.records) {
		s.records = append(s.records, fakeIPRecord{})
	}
	return id
}

func (s *FakeIPStore) lookBackLocked(addr netip.Addr) (fakeIPInternID, bool) {
	if addr.Is4() || addr.Is4In6() {
		id, ok := s.rev4[fakeIPv4Key(addr)]
		return id, ok
	}
	id, ok := s.rev6[addr.As16()]
	return id, ok
}

func (s *FakeIPStore) allocateLocked(qname string, ipv4 bool) (netip.Addr, error) {
	gen := s.active
	var prefix netip.Prefix
	var activeUsed map[uint32]struct{}
	if ipv4 {
		prefix = gen.inet4
		activeUsed = gen.usedV4
	} else {
		prefix = gen.inet6
		activeUsed = gen.usedV6
	}
	size := fakeIPPoolSize(prefix)
	if size == 0 {
		return netip.Addr{}, fmt.Errorf("empty fakeip pool %s", prefix)
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(qname))
	if ipv4 {
		_, _ = h.Write([]byte{4})
	} else {
		_, _ = h.Write([]byte{6})
	}
	start := uint32(h.Sum64() % uint64(size))
	for i := uint32(0); i < size; i++ {
		off := (start + i) % size
		if off == 0 {
			continue
		}
		// Fast zero-copy check on the active generation offset table. When retired
		// generations exist, s.lookBackLocked(addr) below checks actual IPs in
		// rev4/rev6, avoiding both O(N) map copying and cross-prefix offset clashes.
		if _, taken := activeUsed[off]; taken {
			continue
		}
		addr, err := fakeIPFromOffset(prefix, off)
		if err != nil {
			return netip.Addr{}, err
		}
		if _, hit := s.lookBackLocked(addr); hit {
			continue
		}
		return addr, nil
	}
	return netip.Addr{}, fmt.Errorf("fakeip pool exhausted")
}

// Break last-use ties by WAL sequence so rapid bursts evict oldest first.
func (s *FakeIPStore) compareAge(i, j fakeIPInternID) int {
	a, b := &s.records[i], &s.records[j]
	if c := cmp.Compare(a.updatedUnix, b.updatedUnix); c != 0 {
		return c
	}
	if c := cmp.Compare(a.updatedNsec, b.updatedNsec); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

func (s *FakeIPStore) evictionCandidateLocked() int {
	if len(s.active.forward) < s.maxLive {
		return -1
	}
	victim := -1
	for _, id := range s.active.forward {
		if victim < 0 || s.compareAge(id, fakeIPInternID(victim)) < 0 {
			victim = int(id)
		}
	}
	return victim
}

func (s *FakeIPStore) retireOwnerLocked(id fakeIPInternID, at int64) {
	rec := &s.records[id]
	rec.retired, rec.retiredUnix = true, at
	if current, ok := s.active.forward[rec.qname]; ok && current == id {
		delete(s.active.forward, rec.qname)
	}
}

// A pending publication, cached DNS answer or live flow still needs the
// reverse mapping, even under memory or snapshot pressure.
func (s *FakeIPStore) reclaimableLocked(i int, now int64) bool {
	r := &s.records[i]
	return r.retired && r.publishing == 0 && r.validUntil <= now && !s.leasedLocked(i)
}

func (s *FakeIPStore) compareRetirement(i, j int) int {
	a, b := s.records[i], s.records[j]
	at, bt := a.retiredUnix, b.retiredUnix
	if at == 0 {
		at = a.updatedUnix
	}
	if bt == 0 {
		bt = b.updatedUnix
	}
	if c := cmp.Compare(at, bt); c != 0 {
		return c
	}
	return cmp.Compare(a.seq, b.seq)
}

func (s *FakeIPStore) expireTombstonesLocked(now time.Time) {
	if s.stableAliases || (s.active != nil && len(s.records)-len(s.freeIDs) <= len(s.active.forward)) {
		return
	}
	graceSec := int64(fakeIPTombstoneGrace / time.Second)
	nowUnix := now.Unix()
	var live []int
	for i := range s.records {
		if !s.reclaimableLocked(i, nowUnix) {
			continue
		}
		at := s.records[i].retiredUnix
		if at > 0 && (graceSec <= 0 || nowUnix-at >= graceSec) {
			s.releaseOwnerLocked(i)
			continue
		}
		live = append(live, i)
	}
	extra := len(live) - s.maxLive
	if extra == 1 {
		s.releaseOwnerLocked(slices.MinFunc(live, s.compareRetirement))
	} else if extra > 1 {
		// Many TTLs can expire together. Avoid one full scan per release.
		slices.SortFunc(live, s.compareRetirement)
		for _, i := range live[:extra] {
			s.releaseOwnerLocked(i)
		}
	}
}

func (s *FakeIPStore) releaseOwnerLocked(i int) {
	if i < 0 || i >= len(s.records) || s.records[i].qname == "" || s.records[i].publishing != 0 || s.leasedLocked(i) {
		return
	}
	id := fakeIPInternID(i)
	rec := s.records[i]
	if rec.ipv4.IsValid() && s.rev4[fakeIPv4Key(rec.ipv4)] == id {
		if s.ready && !s.stableAliases {
			s.released = append(s.released, rec.ipv4.As4())
		}
		delete(s.rev4, fakeIPv4Key(rec.ipv4))
	}
	if rec.ipv6.IsValid() && s.rev6[rec.ipv6.As16()] == id {
		delete(s.rev6, rec.ipv6.As16())
	}
	history := s.previous6[id]
	s.snapshotReserved -= snapshotOwnerBudget(rec, len(history))
	for _, prior := range history {
		if key := prior.Addr().As16(); s.rev6[key] == id {
			delete(s.rev6, key)
		}
	}
	// A name can have a different owner in another generation. Unlink
	// only this slot's entries before making the ID available for reuse.
	unlink := func(gen *fakeIPGeneration) {
		if off, ok := fakeIPOffset(gen.inet4, rec.ipv4); ok && gen.v4[off] == id {
			delete(gen.v4, off)
			delete(gen.usedV4, off)
		}
		if gen.forward[rec.qname] == id {
			delete(gen.forward, rec.qname)
		}
		gen.releaseIPv6(id, rec.ipv6)
		for _, prior := range history {
			gen.releaseIPv6(id, prior.Addr())
		}
	}
	if s.active != nil {
		unlink(s.active)
	}
	for _, gen := range s.retired {
		hadMappings := gen.hasMappings()
		unlink(gen)
		if hadMappings && !gen.hasMappings() {
			s.kernel.dirty = true
		}
	}
	delete(s.previous6, id)
	if s.names[rec.qname] == id {
		delete(s.names, rec.qname)
	}
	s.records[i] = fakeIPRecord{}
	s.intern[i] = ""
	s.freeIDs = append(s.freeIDs, id)
}

func (g *fakeIPGeneration) releaseIPv6(id fakeIPInternID, addr netip.Addr) {
	if off, ok := fakeIPOffset(g.inet6, addr); ok && g.v6[off] == id {
		delete(g.v6, off)
		delete(g.usedV6, off)
	}
}

func (s *FakeIPStore) waiterLocked(seq uint64) chan struct{} {
	if s.durable >= seq {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	ch := make(chan struct{})
	s.waiters[seq] = append(s.waiters[seq], ch)
	s.ensureWalSyncLoopLocked()
	return ch
}

func (s *FakeIPStore) ensureWalSyncLoopLocked() {
	if s.walSyncRunning || s.closed || s.wal == nil {
		return
	}
	s.walSyncRunning = true
	done := make(chan struct{})
	s.walSyncDone = done
	go s.runWalSyncLoop(done)
}

// runWalSyncLoop serializes WAL fdatasync calls so concurrent Assign bursts
// coalesce into group commits instead of racing parallel fdatasync syscalls.
// All active WAL rotations also run serially here after fdatasync completes so
// a rotation can never close/reuse the fd underneath an in-flight fdatasync.
func (s *FakeIPStore) runWalSyncLoop(done chan struct{}) {
	exitLocked := func() {
		s.walSyncRunning = false
		if s.walSyncDone == done {
			s.walSyncDone = nil
		}
		close(done)
		s.mu.Unlock()
	}
	for {
		s.mu.Lock()
		if s.wal == nil || s.closed {
			s.failUndurableWaitersLocked()
			exitLocked()
			return
		}
		if s.durable >= s.seq {
			s.broadcastLocked()
			if s.compactPending {
				s.compactPending = false
				_ = s.maybeCompactLocked()
				if s.seq > s.durable || s.compactPending {
					s.mu.Unlock()
					continue
				}
			}
			exitLocked()
			return
		}
		toSync := s.seq
		fd := int(s.wal.Fd())
		s.mu.Unlock()

		err := fakeIPFdatasync(fd)

		s.mu.Lock()
		if s.wal == nil || s.closed {
			s.failUndurableWaitersLocked()
			exitLocked()
			return
		}
		if err != nil {
			s.syncErr = err
			s.failUndurableWaitersLocked()
			exitLocked()
			return
		}
		if s.durable < toSync {
			s.durable = toSync
			s.syncErr = nil
		}
		s.broadcastLocked()
		if s.seq > s.durable {
			s.mu.Unlock()
			continue
		}
		s.compactPending = false
		if err := s.maybeCompactLocked(); err != nil {
			// Mapping is already durable; snapshot retry happens on Close.
			_ = err
		}
		if s.seq > s.durable || s.compactPending {
			s.mu.Unlock()
			continue
		}
		exitLocked()
		return
	}
}

func (s *FakeIPStore) failUndurableWaitersLocked() {
	for seq, waiters := range s.waiters {
		if s.durable >= seq {
			continue
		}
		for _, ch := range waiters {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
		delete(s.waiters, seq)
	}
}

func (s *FakeIPStore) broadcastLocked() {
	for seq, waiters := range s.waiters {
		if s.durable < seq {
			continue
		}
		for _, ch := range waiters {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
		delete(s.waiters, seq)
	}
}

func canonicalizeFakeIPQname(qname string) string {
	qname = stringsToLowerASCII(qname)
	if qname == "" {
		return ""
	}
	if !stringsHasSuffixByte(qname, '.') {
		qname += "."
	}
	return qname
}

func stringsToLowerASCII(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func stringsHasSuffixByte(s string, c byte) bool {
	return len(s) > 0 && s[len(s)-1] == c
}

func fakeIPPoolSize(prefix netip.Prefix) uint32 {
	bits := prefix.Bits()
	host := prefix.Addr().BitLen() - bits
	if host <= 0 {
		return 0
	}
	if host >= 32 {
		return ^uint32(0)
	}
	return uint32(1) << host
}

func fakeIPOffset(prefix netip.Prefix, addr netip.Addr) (uint32, bool) {
	if !prefix.Contains(addr) {
		return 0, false
	}
	base := prefix.Addr()
	if addr.Is4() || addr.Is4In6() {
		a := addr.As4()
		b := base.As4()
		off := binary.BigEndian.Uint32(a[:]) - binary.BigEndian.Uint32(b[:])
		return off, true
	}
	aa := addr.As16()
	bb := base.As16()
	off := binary.BigEndian.Uint32(aa[12:]) - binary.BigEndian.Uint32(bb[12:])
	return off, true
}

func fakeIPFromOffset(prefix netip.Prefix, off uint32) (netip.Addr, error) {
	addr := prefix.Addr()
	if addr.Is4() {
		raw4 := addr.As4()
		base := binary.BigEndian.Uint32(raw4[:])
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], base+off)
		return netip.AddrFrom4(raw), nil
	}
	raw := addr.As16()
	base := binary.BigEndian.Uint32(raw[12:])
	binary.BigEndian.PutUint32(raw[12:], base+off)
	return netip.AddrFrom16(raw), nil
}

func (s *FakeIPStore) openWalLocked() error {
	path := filepath.Join(s.dir, fakeIPWalName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, fakeIPFileMode)
	if err != nil {
		return fmt.Errorf("open fakeip wal: %w", err)
	}
	if err := os.Chmod(path, fakeIPFileMode); err != nil {
		_ = f.Close()
		return err
	}
	if s.walNeedsTrunc {
		if err := f.Truncate(s.walTruncateTo); err != nil {
			_ = f.Close()
			return fmt.Errorf("truncate fakeip wal crash tail: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync truncated fakeip wal: %w", err)
		}
		s.walNeedsTrunc = false
		s.walTruncateTo = 0
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return err
	}
	s.wal = f
	s.walBytes = size
	return nil
}

func fakeIPv4Key(addr netip.Addr) uint32 {
	a := addr.Unmap().As4()
	return binary.BigEndian.Uint32(a[:])
}

func fakeIPAddrFrom4(raw [4]byte) netip.Addr {
	if raw == [4]byte{} {
		return netip.Addr{}
	}
	return netip.AddrFrom4(raw)
}

func fakeIPAddrFrom16(raw [16]byte) netip.Addr {
	var zero [16]byte
	if raw == zero {
		return netip.Addr{}
	}
	return netip.AddrFrom16(raw)
}

// Budget for the largest encoded origin pair (6 + 18 bytes), including a
// retired generation and a separately parked AAAA pool per owner. Reserve
// room for later range changes even when today's generation is shared.
func snapshotOwnerBudget(rec fakeIPRecord, history int) int {
	if rec.qname == "" {
		return 0
	}
	const prefixPair = 6 + 18
	return fakeIPSnapshotRecordMaxLen(len(rec.qname)) + 4 + 2*prefixPair + history*(fakeIPHistoryEntryBytes+prefixPair)
}

func (s *FakeIPStore) checkSnapshotBudgetLocked(id fakeIPInternID, found bool, rec fakeIPRecord) error {
	const header = 8 + 4 + 8 + 6 + 18 + 4 + 4
	delta := snapshotOwnerBudget(rec, 0)
	if found {
		old := s.records[id]
		delta -= snapshotOwnerBudget(old, 0)
		if old.ipv6.IsValid() && old.ipv6 != rec.ipv6 {
			if !slices.ContainsFunc(s.previous6[id], func(p netip.Prefix) bool { return p.Addr() == rec.ipv6 }) {
				delta += snapshotOwnerBudget(rec, 1) - snapshotOwnerBudget(rec, 0)
			}
		}
	}
	need := header + s.snapshotReserved + delta - s.snapshotLimit
	if delta <= 0 || need <= 0 {
		return nil
	}

	// Long names and pool histories can exhaust bytes before the count
	// limit. Reclaim eligible tombstones in the same order as count-based
	// expiry, without losing the owner being revived or its old AAAAs.
	var candidates []int
	for i := range s.records {
		if (!found || i != int(id)) && s.reclaimableLocked(i, rec.updatedUnix) {
			candidates = append(candidates, i)
		}
	}
	slices.SortFunc(candidates, s.compareRetirement)
	for n, i := range candidates {
		need -= snapshotOwnerBudget(s.records[i], len(s.previous6[fakeIPInternID(i)]))
		if need <= 0 {
			for _, idx := range candidates[:n+1] {
				s.releaseOwnerLocked(idx)
			}
			return nil
		}
	}
	return fmt.Errorf("fakeip snapshot capacity exhausted (limit %d bytes)", s.snapshotLimit)
}

// installRecordLocked is shared by assignment and recovery. An IPv6 pool
// change updates one owner, even when a WAL or snapshot contains both pairs.
func (s *FakeIPStore) installRecordLocked(id fakeIPInternID, rec fakeIPRecord) {
	old := s.records[id]
	s.snapshotReserved -= snapshotOwnerBudget(old, len(s.previous6[id]))
	if old.ipv6.IsValid() && old.ipv6 != rec.ipv6 {
		// Keep host bits so each address carries its original pool length.
		prior := netip.PrefixFrom(old.ipv6, old.origin6.Bits())
		if !prior.IsValid() {
			prior = netip.PrefixFrom(old.ipv6, 96)
		}
		if s.previous6 == nil {
			s.previous6 = make(map[fakeIPInternID][]netip.Prefix)
		}
		history := s.previous6[id]
		for i, p := range history {
			if p.Addr() == rec.ipv6 {
				history = append(history[:i], history[i+1:]...)
				break
			}
		}
		s.previous6[id] = append(history, prior)
	}
	s.snapshotReserved += snapshotOwnerBudget(rec, len(s.previous6[id]))
	s.records[id] = rec
	s.indexReverseLocked(id, rec)
}

func (s *FakeIPStore) indexReverseLocked(id fakeIPInternID, rec fakeIPRecord) {
	if rec.ipv4.IsValid() {
		s.rev4[fakeIPv4Key(rec.ipv4)] = id
	}
	if rec.ipv6.IsValid() {
		s.rev6[rec.ipv6.As16()] = id
	}
}

func (s *FakeIPStore) appendWalLocked(rec fakeIPRecord) error {
	return s.appendAssignmentLocked(rec, netip.Addr{})
}

func (s *FakeIPStore) appendAssignmentLocked(rec fakeIPRecord, evicted netip.Addr) error {
	if s.wal == nil || s.walDirUnsynced {
		if s.wal == nil {
			if err := s.openWalLocked(); err != nil {
				s.walDirUnsynced = true
				return err
			}
		}
		if err := fakeIPFsyncDir(s.dir); err != nil {
			_ = s.wal.Close()
			s.wal = nil
			s.walBytes = 0
			s.walDirUnsynced = true
			return fmt.Errorf("fakeip wal directory not synced: %w", err)
		}
		s.walDirUnsynced = false
	}
	if len(rec.qname) > math.MaxUint16 {
		return fmt.Errorf("fakeip qname too long: %d bytes", len(rec.qname))
	}
	off, err := s.wal.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	need := fakeIPWalRecordMaxLen(len(rec.qname)) + 8 + 4*len(s.released)
	var stackBuf [512]byte
	buf := stackBuf[:]
	if need > len(buf) {
		buf = make([]byte, need)
	}
	n := encodeFakeIPWalRecordV3(buf, rec)
	if evicted.IsValid() || len(s.released) > 0 {
		buf[0] = fakeIPWalReplace
		var raw [4]byte
		if evicted.IsValid() {
			raw = evicted.As4()
		}
		n += copy(buf[n:], raw[:])
		binary.LittleEndian.PutUint32(buf[n:], uint32(len(s.released)))
		n += 4
		for _, addr := range s.released {
			n += copy(buf[n:], addr[:])
		}
	}
	if s.maxBytes > 0 && s.walBytes+int64(n) > int64(s.maxBytes) {
		// Enforce the same WAL size cap as loadLocked so Assign never confirms a
		// mapping into a WAL file that crash recovery would quarantine as too large.
		if !s.compacting {
			s.compactPending = true
			s.ensureWalSyncLoopLocked()
		}
		return fmt.Errorf("fakeip wal size %d exceeds max %d", s.walBytes+int64(n), s.maxBytes)
	}
	if fakeIPWalWriteHook != nil {
		if hookErr := fakeIPWalWriteHook(buf[:n]); hookErr != nil {
			return hookErr
		}
	}
	nw, err := s.wal.Write(buf[:n])
	if err != nil || nw != n {
		_ = s.wal.Truncate(off)
		_, _ = s.wal.Seek(off, io.SeekStart)
		if err == nil {
			err = io.ErrShortWrite
		}
		return err
	}
	s.released = s.released[:0]
	s.releasedGen++
	s.walBytes += int64(nw)
	return nil
}

func fakeIPWalRecordMaxLen(qlen int) int {
	return 1 + 8 + 2 + qlen + 4 + 16 + 8 + 18 + 18
}

func encodeFakeIPWalRecordV3(dst []byte, rec fakeIPRecord) int {
	q := []byte(rec.qname)
	dst[0] = fakeIPWalAllocV3
	binary.LittleEndian.PutUint64(dst[1:9], rec.seq)
	binary.LittleEndian.PutUint16(dst[9:11], uint16(len(q)))
	copy(dst[11:], q)
	off := 11 + len(q)
	var v4 [4]byte
	if rec.ipv4.IsValid() {
		v4 = rec.ipv4.As4()
	}
	copy(dst[off:], v4[:])
	off += 4
	var v6 [16]byte
	if rec.ipv6.IsValid() {
		v6 = rec.ipv6.As16()
	}
	copy(dst[off:], v6[:])
	off += 16
	binary.LittleEndian.PutUint64(dst[off:], uint64(rec.updatedUnix))
	off += 8
	off += encodePrefixV2To(dst[off:], rec.origin4)
	off += encodePrefixV2To(dst[off:], rec.origin6)
	return off
}

func encodePrefixV2To(dst []byte, p netip.Prefix) int {
	if !p.IsValid() {
		dst[0] = 0
		return 1
	}
	if p.Addr().Is4() || p.Addr().Is4In6() {
		dst[0] = 4
		dst[1] = byte(p.Bits())
		raw := p.Addr().Unmap().As4()
		copy(dst[2:], raw[:])
		return 6
	}
	dst[0] = 6
	dst[1] = byte(p.Bits())
	raw := p.Addr().As16()
	copy(dst[2:], raw[:])
	return 18
}

func decodePrefixV2(b []byte) (netip.Prefix, int, error) {
	if len(b) < 1 {
		return netip.Prefix{}, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case 0:
		return netip.Prefix{}, 1, nil
	case 4:
		if len(b) < 6 {
			return netip.Prefix{}, 0, io.ErrUnexpectedEOF
		}
		bits := int(b[1])
		if bits > 32 {
			return netip.Prefix{}, 0, fmt.Errorf("invalid ipv4 prefix bits %d", bits)
		}
		var raw [4]byte
		copy(raw[:], b[2:6])
		p, err := netip.AddrFrom4(raw).Prefix(bits)
		return p, 6, err
	case 6:
		if len(b) < 18 {
			return netip.Prefix{}, 0, io.ErrUnexpectedEOF
		}
		bits := int(b[1])
		if bits > 128 {
			return netip.Prefix{}, 0, fmt.Errorf("invalid ipv6 prefix bits %d", bits)
		}
		var raw [16]byte
		copy(raw[:], b[2:18])
		p, err := netip.AddrFrom16(raw).Prefix(bits)
		return p, 18, err
	default:
		return netip.Prefix{}, 0, fmt.Errorf("unknown fakeip prefix family %d", b[0])
	}
}

func (s *FakeIPStore) loadLocked() error {
	snap := filepath.Join(s.dir, fakeIPSnapshotName)
	body, err := os.ReadFile(snap)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(body) > s.snapshotLimit {
		return fmt.Errorf("fakeip snapshot too large")
	}
	if len(body) > 0 {
		if err := s.decodeSnapshotLocked(body); err != nil {
			return err
		}
	}
	snapSeq := s.seq

	prevPath := filepath.Join(s.dir, fakeIPWalPrevName)
	prevBody, err := os.ReadFile(prevPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(prevBody) > s.maxBytes {
		return fmt.Errorf("fakeip prev wal too large")
	}
	if err == nil {
		s.walPrevLoaded = true
		if len(prevBody) > 0 {
			if _, err := s.replayWalLocked(prevBody, snapSeq); err != nil {
				return err
			}
		}
	}

	walPath := filepath.Join(s.dir, fakeIPWalName)
	walBody, err := os.ReadFile(walPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(walBody) > s.maxBytes {
		return fmt.Errorf("fakeip wal too large")
	}
	if len(walBody) > 0 {
		validOff, err := s.replayWalLocked(walBody, snapSeq)
		if err != nil {
			return err
		}
		if validOff < int64(len(walBody)) {
			s.walTruncateTo = validOff
			s.walNeedsTrunc = true
		}
	}
	s.durable = s.seq
	s.restoreDNSCapacityLocked(time.Now())
	return nil
}

func (s *FakeIPStore) decodeSnapshotLocked(body []byte) error {
	if len(body) < 8+4 {
		return io.ErrUnexpectedEOF
	}
	if string(body[:8]) != fakeIPSnapshotMagic {
		return fmt.Errorf("bad fakeip magic")
	}
	off := 8
	ver := binary.LittleEndian.Uint32(body[off:])
	off += 4
	if ver < fakeIPStoreVersionV1 || ver > fakeIPStoreVersion {
		return fmt.Errorf("unsupported fakeip version %d", ver)
	}
	decodePref := decodePrefix
	var snapSeq uint64
	if ver >= fakeIPStoreVersionV4 {
		decodePref = decodePrefixV2
		if off+8 > len(body) {
			return io.ErrUnexpectedEOF
		}
		snapSeq = binary.LittleEndian.Uint64(body[off:])
		off += 8
	}
	inet4, n, err := decodePref(body[off:])
	if err != nil {
		return err
	}
	off += n
	inet6, n, err := decodePref(body[off:])
	if err != nil {
		return err
	}
	off += n

	wanted4, wanted6 := netip.Prefix{}, netip.Prefix{}
	if s.active != nil {
		wanted4, wanted6 = s.active.inet4, s.active.inet6
	}
	fileActive := newFakeIPGeneration(inet4, inet6)
	inet4Changed := s.active != nil && wanted4 != inet4

	if ver >= fakeIPStoreVersionV2 {
		if off+4 > len(body) {
			return io.ErrUnexpectedEOF
		}
		retiredN := binary.LittleEndian.Uint32(body[off:])
		off += 4
		for i := uint32(0); i < retiredN; i++ {
			r4, n, err := decodePref(body[off:])
			if err != nil {
				return err
			}
			off += n
			r6, n, err := decodePref(body[off:])
			if err != nil {
				return err
			}
			off += n
			s.retired = append(s.retired, newFakeIPGeneration(r4, r6))
		}
	}

	if off+4 > len(body) {
		return io.ErrUnexpectedEOF
	}
	count := binary.LittleEndian.Uint32(body[off:])
	off += 4
	if inet4Changed {
		s.retired = append(s.retired, fileActive)
	} else {
		s.active = fileActive
	}
	for i := uint32(0); i < count; i++ {
		rec, n, err := decodeFakeIPRecord(body[off:], ver)
		if err != nil {
			return err
		}
		off += n
		if !rec.origin4.IsValid() {
			rec.origin4 = inet4
		}
		if !rec.origin6.IsValid() {
			rec.origin6 = inet6
		}
		if rec.ipv4.IsValid() && rec.origin4.IsValid() && !rec.origin4.Contains(rec.ipv4) {
			rec.origin4, rec.origin6 = inferOrphanFakeIPPrefixes(rec)
		}
		if ver >= fakeIPStoreVersion {
			if len(body)-off < 4 {
				return io.ErrUnexpectedEOF
			}
			histCount := binary.LittleEndian.Uint32(body[off:])
			off += 4
			if uint64(histCount)*fakeIPHistoryEntryBytes > uint64(len(body)-off) {
				return io.ErrUnexpectedEOF
			}
			for range histCount {
				older := rec
				older.ipv6 = netip.AddrFrom16([16]byte(body[off : off+16]))
				older.origin6 = netip.PrefixFrom(older.ipv6, int(body[off+16])).Masked()
				if !older.origin6.IsValid() || older.ipv6.Is4In6() {
					return fmt.Errorf("invalid fakeip IPv6 history")
				}
				off += fakeIPHistoryEntryBytes
				s.placeRecordLocked(older)
			}
		}
		s.placeRecordLocked(rec)
	}
	if snapSeq > s.seq {
		s.seq = snapSeq
	}
	s.applyRangesLocked(wanted4, wanted6, false)
	s.durable = s.seq
	return nil
}

func (s *FakeIPStore) markUsedLocked(gen *fakeIPGeneration, id fakeIPInternID, rec fakeIPRecord) {
	if gen == nil {
		return
	}
	if v4off, ok := fakeIPOffset(gen.inet4, rec.ipv4); ok {
		gen.v4[v4off] = id
		gen.usedV4[v4off] = struct{}{}
	}
	if v6off, ok := fakeIPOffset(gen.inet6, rec.ipv6); ok {
		gen.v6[v6off] = id
		gen.usedV6[v6off] = struct{}{}
	}
}

func inferOrphanFakeIPPrefixes(rec fakeIPRecord) (netip.Prefix, netip.Prefix) {
	var p4, p6 netip.Prefix
	if rec.ipv4.IsValid() {
		a := rec.ipv4.Unmap()
		if fakeIPDefaultInet4.Contains(a) {
			p4 = fakeIPDefaultInet4
		} else {
			p4, _ = a.Prefix(16)
		}
	}
	if rec.ipv6.IsValid() {
		if fakeIPDefaultInet6.Contains(rec.ipv6) {
			p6 = fakeIPDefaultInet6
		} else {
			p6, _ = rec.ipv6.Prefix(96)
		}
	}
	return p4, p6
}

func (s *FakeIPStore) genMatchingOriginLocked(p4, p6 netip.Prefix) *fakeIPGeneration {
	if s.active != nil && s.active.inet4 == p4 && s.active.inet6 == p6 {
		return s.active
	}
	for _, gen := range s.retired {
		if gen.inet4 == p4 && gen.inet6 == p6 {
			return gen
		}
	}
	return nil
}

// DNS ownership is identified by the name and its A address. The WAL has
// no expiry records in older formats, so a later assignment of either
// address to another owner is evidence that the old lifetime ended.
func (s *FakeIPStore) recoveredOwnerLocked(rec fakeIPRecord) fakeIPInternID {
	if s.stableAliases || !rec.ipv4.IsValid() {
		return s.internLocked(rec.qname)
	}
	for _, addr := range []netip.Addr{rec.ipv4, rec.ipv6} {
		if !addr.IsValid() {
			continue
		}
		if id, ok := s.lookBackLocked(addr); ok {
			old := s.records[id]
			if old.qname != rec.qname || old.ipv4 != rec.ipv4 {
				s.releaseOwnerLocked(int(id))
			}
		}
	}
	if id, ok := s.lookBackLocked(rec.ipv4); ok {
		s.names[rec.qname] = id
		return id
	}
	return s.internNewLocked(rec.qname)
}

func (s *FakeIPStore) placeRecordLocked(rec fakeIPRecord) {
	if rec.qname == "" {
		return
	}
	rec.qname = canonicalizeFakeIPQname(rec.qname)
	// Existing on-disk records encode an absent IPv4 address as zero bytes.
	// DNS records always have IPv4; single-family peer records need this
	// sentinel restored before reverse indexing or inferring old pools.
	if s.stableAliases && rec.ipv4.IsUnspecified() {
		rec.ipv4 = netip.Addr{}
	}
	if !rec.origin4.IsValid() && !rec.origin6.IsValid() {
		rec.origin4, rec.origin6 = inferOrphanFakeIPPrefixes(rec)
	}
	id := s.recoveredOwnerLocked(rec)
	if rec.seq > s.seq {
		s.seq = rec.seq
	}
	s.installRecordLocked(id, rec)
	if s.active != nil && !rec.retired && rec.origin4 == s.active.inet4 && s.active.inet4.Contains(rec.ipv4) {
		if prev, exists := s.active.forward[rec.qname]; exists && prev != id {
			at := rec.updatedUnix
			if at == 0 {
				at = time.Now().Unix()
			}
			s.retireOwnerLocked(prev, at)
		}
		s.active.forward[rec.qname] = id
		s.markUsedLocked(s.active, id, rec)
		if rec.ipv6.IsValid() && (!s.active.inet6.IsValid() || !s.active.inet6.Contains(rec.ipv6)) {
			s.ensureParkedInet6Locked(rec.origin6, id, rec)
		}
		return
	}
	gen := s.genMatchingOriginLocked(rec.origin4, rec.origin6)
	if gen == nil {
		gen = newFakeIPGeneration(rec.origin4, rec.origin6)
		if s.active != nil && rec.origin4 == s.active.inet4 && rec.origin6 == s.active.inet6 {
			gen = s.active
		} else {
			s.retired = append(s.retired, gen)
		}
	}
	s.records[id].retired = true
	// A WAL allocation or a snapshot taken before a pool switch has no
	// retirement time. Start its grace period at recovery, since even an
	// old allocation could have been served just before the switch.
	if !s.stableAliases && rec.retiredUnix == 0 {
		s.records[id].retiredUnix = time.Now().Unix()
	}
	s.markUsedLocked(gen, id, rec)
}

func (s *FakeIPStore) replayWalLocked(body []byte, snapSeq uint64) (validOff int64, err error) {
	defer func() {
		s.durable = s.seq
	}()
	off := 0
	for off < len(body) {
		recStart := off
		if off+11 > len(body) {
			// Truncated tail after a crash: keep complete records before recStart.
			return int64(recStart), nil
		}
		recType := body[off]
		if recType < fakeIPWalAlloc || recType > fakeIPWalReplace {
			return 0, fmt.Errorf("unknown fakeip wal type %d", recType)
		}
		seq := binary.LittleEndian.Uint64(body[off+1 : off+9])
		qlen := int(binary.LittleEndian.Uint16(body[off+9 : off+11]))
		need := 11 + qlen + 4 + 16 + 8
		switch recType {
		case fakeIPWalAllocV2:
			need += 5 + 5
		case fakeIPWalAllocV3, fakeIPWalReplace:
			need += 1 + 1
		}
		if off+need > len(body) {
			return int64(recStart), nil
		}
		off += 11
		qname := string(body[off : off+qlen])
		off += qlen
		var v4raw [4]byte
		copy(v4raw[:], body[off:off+4])
		off += 4
		var v6raw [16]byte
		copy(v6raw[:], body[off:off+16])
		off += 16
		updated := int64(binary.LittleEndian.Uint64(body[off : off+8]))
		off += 8
		rec := fakeIPRecord{
			qname:       canonicalizeFakeIPQname(qname),
			ipv4:        fakeIPAddrFrom4(v4raw),
			ipv6:        fakeIPAddrFrom16(v6raw),
			updatedUnix: updated,
			seq:         seq,
		}
		if recType >= fakeIPWalAllocV2 {
			decodePref := decodePrefix
			if recType >= fakeIPWalAllocV3 {
				decodePref = decodePrefixV2
			}
			origin4, n, prefErr := decodePref(body[off:])
			if prefErr != nil {
				if errors.Is(prefErr, io.ErrUnexpectedEOF) {
					return int64(recStart), nil
				}
				return 0, prefErr
			}
			off += n
			origin6, n, prefErr := decodePref(body[off:])
			if prefErr != nil {
				if errors.Is(prefErr, io.ErrUnexpectedEOF) {
					return int64(recStart), nil
				}
				return 0, prefErr
			}
			off += n
			rec.origin4 = origin4
			rec.origin6 = origin6
		}
		var evicted netip.Addr
		var releases []byte
		if recType == fakeIPWalReplace {
			if len(body)-off < 8 {
				return int64(recStart), nil
			}
			evicted = netip.AddrFrom4([4]byte(body[off : off+4]))
			count := binary.LittleEndian.Uint32(body[off+4:])
			off += 8
			if uint64(count)*4 > uint64(len(body)-off) {
				return int64(recStart), nil
			}
			releases = body[off : off+int(count)*4]
			off += len(releases)
		}
		// Records already covered by the snapshot (seq <= snapSeq) must not
		// resurrect entries that were later evicted before the snapshot.
		if rec.seq > 0 && rec.seq <= snapSeq {
			continue
		}
		// Apply only complete records. A torn release list cannot partially
		// discard the previous snapshot's owners.
		for len(releases) > 0 {
			addr := netip.AddrFrom4([4]byte(releases[:4]))
			if id, ok := s.lookBackLocked(addr); ok {
				s.releaseOwnerLocked(int(id))
			}
			releases = releases[4:]
		}
		if evicted.IsValid() && !evicted.IsUnspecified() {
			if id, ok := s.lookBackLocked(evicted); ok {
				s.retireOwnerLocked(id, rec.updatedUnix)
			}
		}
		s.placeRecordLocked(rec)
	}
	return int64(off), nil
}

func decodePrefix(b []byte) (netip.Prefix, int, error) {
	if len(b) < 1 {
		return netip.Prefix{}, 0, io.ErrUnexpectedEOF
	}
	bits := int(b[0])
	if bits > 128 {
		if len(b) < 17 {
			return netip.Prefix{}, 0, io.ErrUnexpectedEOF
		}
		return netip.Prefix{}, 17, nil
	}
	if bits <= 32 {
		if len(b) < 5 {
			return netip.Prefix{}, 0, io.ErrUnexpectedEOF
		}
		var raw [4]byte
		copy(raw[:], b[1:5])
		addr := netip.AddrFrom4(raw)
		p, err := addr.Prefix(bits)
		return p, 5, err
	}
	if len(b) < 17 {
		return netip.Prefix{}, 0, io.ErrUnexpectedEOF
	}
	var raw [16]byte
	copy(raw[:], b[1:17])
	addr := netip.AddrFrom16(raw)
	p, err := addr.Prefix(bits)
	return p, 17, err
}

func decodeFakeIPRecord(b []byte, ver uint32) (fakeIPRecord, int, error) {
	if len(b) < 2 {
		return fakeIPRecord{}, 0, io.ErrUnexpectedEOF
	}
	qlen := int(binary.LittleEndian.Uint16(b[:2]))
	need := 2 + qlen + 4 + 16 + 8
	if ver >= fakeIPStoreVersionV4 {
		need += 1 + 8 + 1 + 1 + 8
	} else if ver >= fakeIPStoreVersionV3 {
		need += 1 + 8 + 5 + 5 + 8
	} else if ver >= fakeIPStoreVersionV2 {
		need += 1 + 8 + 5 + 5
	}
	if len(b) < need {
		return fakeIPRecord{}, 0, io.ErrUnexpectedEOF
	}
	qname := canonicalizeFakeIPQname(string(b[2 : 2+qlen]))
	off := 2 + qlen
	var v4raw [4]byte
	copy(v4raw[:], b[off:off+4])
	off += 4
	var v6raw [16]byte
	copy(v6raw[:], b[off:off+16])
	off += 16
	updated := int64(binary.LittleEndian.Uint64(b[off : off+8]))
	off += 8
	rec := fakeIPRecord{
		qname:       qname,
		ipv4:        fakeIPAddrFrom4(v4raw),
		ipv6:        fakeIPAddrFrom16(v6raw),
		updatedUnix: updated,
	}
	if ver >= fakeIPStoreVersionV2 {
		flags := b[off]
		off++
		rec.retired = flags&fakeIPRecordRetired != 0
		rec.seq = binary.LittleEndian.Uint64(b[off : off+8])
		off += 8
		decodePref := decodePrefix
		if ver >= fakeIPStoreVersionV4 {
			decodePref = decodePrefixV2
		}
		origin4, n, err := decodePref(b[off:])
		if err != nil {
			return fakeIPRecord{}, 0, err
		}
		off += n
		origin6, n, err := decodePref(b[off:])
		if err != nil {
			return fakeIPRecord{}, 0, err
		}
		off += n
		rec.origin4 = origin4
		rec.origin6 = origin6
		if ver >= fakeIPStoreVersionV3 {
			if off+8 > len(b) {
				return fakeIPRecord{}, 0, io.ErrUnexpectedEOF
			}
			rec.retiredUnix = int64(binary.LittleEndian.Uint64(b[off : off+8]))
			off += 8
		} else if rec.retired {
			rec.retiredUnix = rec.updatedUnix
		}
	}
	return rec, off, nil
}

type fakeIPPrefixPair struct {
	inet4 netip.Prefix
	inet6 netip.Prefix
}

type fakeIPSnapshotData struct {
	seq     uint64
	active4 netip.Prefix
	active6 netip.Prefix
	retired []fakeIPPrefixPair
	live    []fakeIPRecord
	history map[int][]netip.Prefix // indexed by position in live, not reusable intern ID
}

func (s *FakeIPStore) captureSnapshotLocked() fakeIPSnapshotData {
	retired := make([]fakeIPPrefixPair, 0, len(s.retired))
	for _, gen := range s.retired {
		if gen.hasMappings() {
			retired = append(retired, fakeIPPrefixPair{inet4: gen.inet4, inet6: gen.inet6})
		}
	}
	live := make([]fakeIPRecord, 0, len(s.records))
	history := make(map[int][]netip.Prefix, len(s.previous6))
	for i, rec := range s.records {
		if rec.qname == "" {
			continue
		}
		// The compactor writes after dropping s.mu. Pool switches may
		// mutate the backing array of previous6 during that write.
		if prior := s.previous6[fakeIPInternID(i)]; len(prior) > 0 {
			history[len(live)] = slices.Clone(prior)
		}
		live = append(live, rec)
	}
	return fakeIPSnapshotData{
		seq:     s.seq,
		active4: s.active.inet4,
		active6: s.active.inet6,
		retired: retired,
		live:    live,
		history: history,
	}
}

func (s *FakeIPStore) flushSnapshotLocked() error {
	if s.active == nil || !s.diskOK {
		return nil
	}
	snap := s.captureSnapshotLocked()
	if err := writeFakeIPSnapshotFile(s.dir, snap, s.snapshotLimit); err != nil {
		return err
	}
	s.released = s.released[:0]
	s.releasedGen++
	// Only drop the previous rotated WAL segment after the replacement snapshot
	// is durably renamed on disk; if snapshot write fails, keep mapping.wal.prev
	// intact so recovery on the next Open replays all durable mappings.
	_ = os.Remove(filepath.Join(s.dir, fakeIPWalPrevName))
	_ = fsyncDir(s.dir)
	s.walPrevLoaded = false
	if s.wal != nil {
		if err := s.wal.Truncate(0); err != nil {
			return err
		}
		if _, err := s.wal.Seek(0, io.SeekStart); err != nil {
			return err
		}
		s.walBytes = 0
	}
	return nil
}

func (s *FakeIPStore) needsCompactLocked() bool {
	pending := s.walBytes + int64(len(s.released)*4)
	return pending >= int64(fakeIPWalCompactMinBytes) || (s.maxBytes > 0 && pending*2 >= int64(s.maxBytes))
}

func (s *FakeIPStore) compactRetryDeltaLocked() int64 {
	delta := int64(fakeIPWalCompactMinBytes)
	if s.maxBytes > 0 {
		delta = min(delta, max(int64(64), int64(s.maxBytes)/8))
	}
	return delta
}

// maybeCompactLocked rotates the active WAL segment to mapping.wal.prev under
// s.mu, captures an immutable in-memory snapshot, opens a fresh mapping.wal for
// concurrent Assign calls, and performs buffered snapshot write + fsync + atomic
// rename + old WAL deletion completely outside s.mu.
func (s *FakeIPStore) maybeCompactLocked() error {
	if s.wal == nil || s.active == nil || !s.diskOK || s.closed || s.compacting {
		return nil
	}
	walPath := filepath.Join(s.dir, fakeIPWalName)
	prevPath := filepath.Join(s.dir, fakeIPWalPrevName)
	if _, err := os.Stat(prevPath); err == nil {
		// A previous compaction rotated mapping.wal -> mapping.wal.prev and
		// failed to write mapping.snap. Retry writing the full in-memory
		// snapshot (covering both prevPath and the active WAL) so prevPath can
		// be removed and normal WAL rotation resumes before walBytes exceeds
		// maxBytes.
		if !s.lastCompactFail.IsZero() &&
			time.Since(s.lastCompactFail) < fakeIPCompactRetryBackoff &&
			s.walBytes-s.lastCompactFailWalBytes < s.compactRetryDeltaLocked() {
			return nil
		}
		snap := s.captureSnapshotLocked()
		limit := s.snapshotLimit
		relGen, relN := s.releasedGen, len(s.released)
		done := make(chan struct{})
		s.compacting = true
		s.compactDone = done
		hook := fakeIPCompactBeforeWriteHook
		go s.finishCompaction(snap, limit, relGen, relN, prevPath, done, hook)
		return nil
	}
	if !s.needsCompactLocked() {
		return nil
	}

	oldWal := s.wal
	s.wal = nil
	s.walBytes = 0
	if err := oldWal.Close(); err != nil {
		s.rollbackRotationLocked(walPath, prevPath, false)
		return err
	}
	if err := fakeIPWalRename(walPath, prevPath); err != nil {
		s.rollbackRotationLocked(walPath, prevPath, false)
		return err
	}
	if err := s.openWalLocked(); err != nil {
		s.rollbackRotationLocked(walPath, prevPath, true)
		return err
	}
	if err := fakeIPFsyncDir(s.dir); err != nil {
		s.rollbackRotationLocked(walPath, prevPath, true)
		return err
	}

	snap := s.captureSnapshotLocked()
	limit := s.snapshotLimit
	relGen, relN := s.releasedGen, len(s.released)
	done := make(chan struct{})
	s.compacting = true
	s.compactDone = done
	hook := fakeIPCompactBeforeWriteHook
	go s.finishCompaction(snap, limit, relGen, relN, prevPath, done, hook)
	return nil
}

// rollbackRotationLocked restores a single invariant after any WAL rotation
// failure: either s.wal is open on a directory-synced mapping.wal, or s.wal is
// nil with s.walDirUnsynced=true so the next Assign retries openWalLocked +
// fakeIPFsyncDir before acknowledging any write.
func (s *FakeIPStore) rollbackRotationLocked(walPath, prevPath string, renamedToPrev bool) {
	if s.wal != nil {
		_ = s.wal.Close()
		s.wal = nil
		s.walBytes = 0
	}
	if renamedToPrev {
		if rmErr := fakeIPWalRemove(walPath); rmErr == nil || os.IsNotExist(rmErr) {
			if renErr := fakeIPWalRename(prevPath, walPath); renErr == nil {
				if err := s.openWalLocked(); err == nil {
					if err := fakeIPFsyncDir(s.dir); err == nil {
						s.walDirUnsynced = false
						return
					}
					_ = s.wal.Close()
					s.wal = nil
					s.walBytes = 0
				}
			}
		}
		s.walDirUnsynced = true
		return
	}
	if err := s.openWalLocked(); err != nil {
		s.walDirUnsynced = true
		return
	}
	s.walDirUnsynced = false
}

func (s *FakeIPStore) finishCompaction(snap fakeIPSnapshotData, snapshotLimit int, relGen uint64, relN int, prevPath string, done chan struct{}, beforeWrite func()) {
	var writeErr error
	var prevRemoved bool
	defer func() {
		s.mu.Lock()
		s.compacting = false
		if s.compactDone == done {
			s.compactDone = nil
		}
		if writeErr != nil {
			s.lastCompactFail = time.Now()
			s.lastCompactFailWalBytes = s.walBytes
		} else {
			s.lastCompactFail = time.Time{}
			s.lastCompactFailWalBytes = 0
			if relN > 0 && s.releasedGen == relGen && relN <= len(s.released) {
				s.released = append(s.released[:0], s.released[relN:]...)
				s.releasedGen++
			}
		}
		close(done)
		// If a retry just cleared a lingering mapping.wal.prev while the active
		// WAL already crossed the compaction threshold, schedule rotation via
		// runWalSyncLoop so it always runs serially after any in-flight fdatasync.
		if prevRemoved && !s.closed && s.needsCompactLocked() {
			s.compactPending = true
			s.ensureWalSyncLoopLocked()
		}
		s.mu.Unlock()
	}()
	if beforeWrite != nil {
		beforeWrite()
	}
	if err := writeFakeIPSnapshotFile(s.dir, snap, snapshotLimit); err != nil {
		// Leave prevPath intact so crash recovery still replays all rotated records.
		writeErr = err
		return
	}
	if err := os.Remove(prevPath); err == nil || os.IsNotExist(err) {
		prevRemoved = true
	}
	_ = fsyncDir(s.dir)
}

func writeFakeIPSnapshotFile(dir string, snap fakeIPSnapshotData, maxBytes int) error {
	if hook := fakeIPSnapshotWriteHook; hook != nil {
		if err := hook(dir); err != nil {
			return err
		}
	}
	tmp := filepath.Join(dir, fakeIPSnapshotName+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, fakeIPFileMode)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 64<<10)
	if err := writeFakeIPSnapshotData(bw, snap); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if maxBytes > 0 {
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
		if info.Size() > int64(maxBytes) {
			_ = f.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("fakeip snapshot size %d exceeds max %d", info.Size(), maxBytes)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, fakeIPSnapshotName)); err != nil {
		return err
	}
	return fsyncDir(dir)
}

func writeFakeIPSnapshot(w io.Writer, s *FakeIPStore) error {
	if s == nil || s.active == nil {
		return nil
	}
	return writeFakeIPSnapshotData(w, s.captureSnapshotLocked())
}

func writeFakeIPSnapshotData(w io.Writer, snap fakeIPSnapshotData) error {
	var hdr [8 + 4 + 8]byte
	copy(hdr[:8], fakeIPSnapshotMagic)
	version := uint32(fakeIPStoreVersionV4)
	if len(snap.history) > 0 {
		version = fakeIPStoreVersion
	}
	binary.LittleEndian.PutUint32(hdr[8:12], version)
	binary.LittleEndian.PutUint64(hdr[12:20], snap.seq)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if err := writePrefixV2(w, snap.active4); err != nil {
		return err
	}
	if err := writePrefixV2(w, snap.active6); err != nil {
		return err
	}
	var retiredN [4]byte
	binary.LittleEndian.PutUint32(retiredN[:], uint32(len(snap.retired)))
	if _, err := w.Write(retiredN[:]); err != nil {
		return err
	}
	for _, gen := range snap.retired {
		if err := writePrefixV2(w, gen.inet4); err != nil {
			return err
		}
		if err := writePrefixV2(w, gen.inet6); err != nil {
			return err
		}
	}
	var count [4]byte
	binary.LittleEndian.PutUint32(count[:], uint32(len(snap.live)))
	if _, err := w.Write(count[:]); err != nil {
		return err
	}
	var stackBuf [512]byte
	for i, rec := range snap.live {
		need := fakeIPSnapshotRecordMaxLen(len(rec.qname))
		buf := stackBuf[:]
		if need > len(buf) {
			buf = make([]byte, need)
		}
		n := encodeFakeIPSnapshotRecordV4(buf, rec)
		if _, err := w.Write(buf[:n]); err != nil {
			return err
		}
		if version >= fakeIPStoreVersion {
			prior := snap.history[i]
			binary.LittleEndian.PutUint32(buf, uint32(len(prior)))
			if _, err := w.Write(buf[:4]); err != nil {
				return err
			}
			for _, p := range prior {
				raw := p.Addr().As16()
				copy(buf, raw[:])
				buf[16] = byte(p.Bits())
				if _, err := w.Write(buf[:fakeIPHistoryEntryBytes]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func fakeIPSnapshotRecordMaxLen(qlen int) int {
	return 2 + qlen + 4 + 16 + 8 + 1 + 8 + 18 + 18 + 8
}

func encodeFakeIPSnapshotRecordV4(dst []byte, rec fakeIPRecord) int {
	q := []byte(rec.qname)
	binary.LittleEndian.PutUint16(dst[:2], uint16(len(q)))
	copy(dst[2:], q)
	off := 2 + len(q)
	var v4 [4]byte
	if rec.ipv4.IsValid() {
		v4 = rec.ipv4.As4()
	}
	copy(dst[off:], v4[:])
	off += 4
	var v6 [16]byte
	if rec.ipv6.IsValid() {
		v6 = rec.ipv6.As16()
	}
	copy(dst[off:], v6[:])
	off += 16
	binary.LittleEndian.PutUint64(dst[off:], uint64(rec.updatedUnix))
	off += 8
	flags := uint8(0)
	if rec.retired {
		flags |= fakeIPRecordRetired
	}
	dst[off] = flags
	off++
	binary.LittleEndian.PutUint64(dst[off:], rec.seq)
	off += 8
	off += encodePrefixV2To(dst[off:], rec.origin4)
	off += encodePrefixV2To(dst[off:], rec.origin6)
	binary.LittleEndian.PutUint64(dst[off:], uint64(rec.retiredUnix))
	return off + 8
}

func writePrefixV2(w io.Writer, p netip.Prefix) error {
	var b [18]byte
	n := encodePrefixV2To(b[:], p)
	_, err := w.Write(b[:n])
	return err
}

func fsyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Fsync(int(f.Fd()))
}

// AdminFakeIPStats reports FakeIP pool and lease status for GET /api/v1/metrics.
type AdminFakeIPStats struct {
	Ready              bool   `json:"ready"`
	DiskOK             bool   `json:"disk_ok"`
	LiveCount          int    `json:"live_count"`
	MaxLive            int    `json:"max_live"`
	Leases             int    `json:"leases"`
	RetainedTombstones int    `json:"retained_tombstones"`
	LeaseLimit         int    `json:"lease_limit"`
	LoadWarn           string `json:"load_warn,omitempty"`
}

func (s *FakeIPStore) AdminStats() AdminFakeIPStats {
	if s == nil {
		return AdminFakeIPStats{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// DNS retains reverse-only owners after eviction. Stable UDP aliases
	// instead consume capacity even when their original pool is retired.
	live := len(s.names)
	if !s.stableAliases && s.active != nil {
		live = len(s.active.forward)
	}
	retained := 0
	for id := range s.leases {
		if int(id) < len(s.records) && s.records[id].retired {
			retained++
		}
	}
	warn := ""
	if s.loadWarn != nil {
		warn = s.loadWarn.Error()
		if strings.Contains(warn, "://") {
			warn = "fakeip store load warning"
		}
	}
	return AdminFakeIPStats{
		Ready:              s.ready,
		DiskOK:             s.diskOK,
		LiveCount:          live,
		MaxLive:            s.maxLive,
		Leases:             s.leaseCount,
		RetainedTombstones: retained,
		LeaseLimit:         s.leaseLimitLocked(),
		LoadWarn:           warn,
	}
}
