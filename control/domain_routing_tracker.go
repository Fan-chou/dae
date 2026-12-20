/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	stderrors "errors"
	"fmt"
	"slices"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/common/consts"
)

// ErrBpfMapFull reports that a BPF map rejected an insertion because it is at
// max_entries. domain_routing_map is a plain hash so that userspace accounting
// stays authoritative, which means a full map surfaces here instead of being
// papered over by LRU eviction.
var ErrBpfMapFull = stderrors.New("bpf map is full")

func isBpfMapFullError(err error) bool {
	return stderrors.Is(err, syscall.E2BIG) || stderrors.Is(err, syscall.ENOSPC)
}

// domainRoutingFingerprint is the DNS-time routing outcome for one owner on one
// destination IP, ignoring connection identity (MAC/port/process). Zero value
// (valid=false) is ignored when detecting conflicts so tests without a matcher
// keep the historical OR-only merge.
type domainRoutingFingerprint struct {
	mark     uint32
	outbound consts.OutboundIndex
	must     bool
	// identitySensitive is set when the dest-only fingerprint skipped an
	// identity conjunct (L4/source/MAC/port/process/DSCP) on the hitting
	// rule. Two owners that agree on dest-only outbound can still split
	// once those facts are known.
	identitySensitive bool
	valid             bool
}

type domainRoutingOwnerIP struct {
	ip          [4]uint32
	fingerprint domainRoutingFingerprint
}

type domainRoutingOwnerSnapshot struct {
	bitmap  bpfDomainRouting
	entries []domainRoutingOwnerIP // sorted by ip, unique
}

type domainRoutingIPState struct {
	singleOwner string
	extraOwners []string
}

type domainRoutingTracker struct {
	mu             sync.Mutex
	owners         map[string]domainRoutingOwnerSnapshot
	ips            map[[4]uint32]domainRoutingIPState
	pendingRepairs map[bpfRoutingEpochIp]struct{}
}

func newDomainRoutingTracker() *domainRoutingTracker {
	return &domainRoutingTracker{
		owners: make(map[string]domainRoutingOwnerSnapshot),
		ips:    make(map[[4]uint32]domainRoutingIPState),
	}
}

func compareDomainRoutingIP(a, b [4]uint32) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func domainRoutingEntriesSortedUnique(entries []domainRoutingOwnerIP) bool {
	for i := 1; i < len(entries); i++ {
		if compareDomainRoutingIP(entries[i-1].ip, entries[i].ip) >= 0 {
			return false
		}
	}
	return true
}

func sortAndDedupeDomainRoutingEntries(entries []domainRoutingOwnerIP) []domainRoutingOwnerIP {
	if len(entries) <= 1 {
		return entries
	}
	if domainRoutingEntriesSortedUnique(entries) {
		return entries
	}
	slices.SortStableFunc(entries, func(a, b domainRoutingOwnerIP) int {
		return compareDomainRoutingIP(a.ip, b.ip)
	})
	w := 0
	for _, entry := range entries {
		if w > 0 && entries[w-1].ip == entry.ip {
			entries[w-1] = entry
			continue
		}
		entries[w] = entry
		w++
	}
	clear(entries[w:])
	return entries[:w]
}

func (s domainRoutingOwnerSnapshot) indexOf(key [4]uint32) int {
	if len(s.entries) <= 8 {
		for i := range s.entries {
			if s.entries[i].ip == key {
				return i
			}
		}
		return -1
	}
	lo, hi := 0, len(s.entries)
	for lo < hi {
		mid := lo + (hi-lo)/2
		cmp := compareDomainRoutingIP(s.entries[mid].ip, key)
		switch {
		case cmp < 0:
			lo = mid + 1
		case cmp > 0:
			hi = mid
		default:
			return mid
		}
	}
	return -1
}

func (s domainRoutingOwnerSnapshot) lookup(key [4]uint32) (domainRoutingFingerprint, bool) {
	idx := s.indexOf(key)
	if idx < 0 {
		return domainRoutingFingerprint{}, false
	}
	return s.entries[idx].fingerprint, true
}

func isZeroDomainRoutingBitmap(bitmap bpfDomainRouting) bool {
	for _, word := range bitmap.Bitmap {
		if word != 0 {
			return false
		}
	}
	return true
}

func orDomainRoutingBitmap(dst *bpfDomainRouting, src bpfDomainRouting) {
	for i := range dst.Bitmap {
		dst.Bitmap[i] |= src.Bitmap[i]
	}
}

type domainRoutingMerger struct {
	merged               bpfDomainRouting
	seen                 domainRoutingFingerprint
	firstBitmap          [len(bpfDomainRouting{}.Bitmap)]uint32
	seenBitmap           bool
	bitmapsMatch         bool
	seenValid            bool
	ambiguous            bool
	anyIdentitySensitive bool
	validCount           int
	present              bool
}

func (m *domainRoutingMerger) add(bitmap bpfDomainRouting, fp domainRoutingFingerprint) {
	m.present = true
	orDomainRoutingBitmap(&m.merged, bitmap)
	if !m.seenBitmap {
		m.firstBitmap = bitmap.Bitmap
		m.seenBitmap = true
		m.bitmapsMatch = true
	} else if bitmap.Bitmap != m.firstBitmap {
		m.bitmapsMatch = false
	}
	if !fp.valid {
		return
	}
	m.validCount++
	if fp.identitySensitive {
		m.anyIdentitySensitive = true
	}
	if !m.seenValid {
		m.seen = fp
		m.seenValid = true
		return
	}
	if fp != m.seen {
		m.ambiguous = true
	}
}

func (m *domainRoutingMerger) finish() (bpfDomainRouting, bool) {
	if !m.present {
		return bpfDomainRouting{}, false
	}
	// Multiple owners sharing an IP only diverge under identity-sensitive rules
	// when their compiled routing bitmaps differ; identical bitmaps with equal
	// dest-only fingerprints select the exact same eBPF route() branch regardless
	// of port, L4 protocol, or source identity.
	if m.validCount > 1 && m.anyIdentitySensitive && !m.bitmapsMatch {
		m.ambiguous = true
	}
	if m.ambiguous {
		m.merged.Ambiguous = 1
	}
	return m.merged, true
}

func buildDomainRoutingOwnerSnapshot(cache *DnsCache) (domainRoutingOwnerSnapshot, error) {
	if cache == nil {
		return domainRoutingOwnerSnapshot{}, nil
	}
	if len(cache.DomainBitmap) != len(bpfDomainRouting{}.Bitmap) {
		return domainRoutingOwnerSnapshot{}, fmt.Errorf("domain bitmap length not sync with kern program")
	}
	var snapshot domainRoutingOwnerSnapshot
	copy(snapshot.bitmap.Bitmap[:], cache.DomainBitmap)
	ips := extractIPsFromDnsCache(cache)
	if len(ips) == 0 {
		return snapshot, nil
	}
	entries := make([]domainRoutingOwnerIP, len(ips))
	for i, ip := range ips {
		ip6 := ip.As16()
		entries[i].ip = common.Ipv6ByteSliceToUint32Array(ip6[:])
	}
	snapshot.entries = sortAndDedupeDomainRoutingEntries(entries)
	return snapshot, nil
}

func (t *domainRoutingTracker) addOwnerToMergerLocked(m *domainRoutingMerger, key [4]uint32, ownerKey string) {
	snap, ok := t.owners[ownerKey]
	if !ok {
		return
	}
	fp, _ := snap.lookup(key)
	m.add(snap.bitmap, fp)
}

func (t *domainRoutingTracker) mergedForStateLocked(key [4]uint32, state domainRoutingIPState) bpfDomainRouting {
	if len(state.extraOwners) == 0 {
		snap, ok := t.owners[state.singleOwner]
		if !ok {
			return bpfDomainRouting{}
		}
		merged := snap.bitmap
		merged.Ambiguous = 0
		return merged
	}
	var m domainRoutingMerger
	t.addOwnerToMergerLocked(&m, key, state.singleOwner)
	for _, ownerKey := range state.extraOwners {
		t.addOwnerToMergerLocked(&m, key, ownerKey)
	}
	merged, _ := m.finish()
	return merged
}

func (t *domainRoutingTracker) desiredBitmapForKeyLocked(
	key [4]uint32,
	ownerKey string,
	snapshot domainRoutingOwnerSnapshot,
) (bitmap bpfDomainRouting, present bool) {
	var m domainRoutingMerger
	if state, ok := t.ips[key]; ok {
		if state.singleOwner != ownerKey {
			t.addOwnerToMergerLocked(&m, key, state.singleOwner)
		}
		for _, existingOwnerKey := range state.extraOwners {
			if existingOwnerKey == ownerKey {
				continue
			}
			t.addOwnerToMergerLocked(&m, key, existingOwnerKey)
		}
	}
	if len(snapshot.entries) > 0 && !isZeroDomainRoutingBitmap(snapshot.bitmap) {
		if fp, ok := snapshot.lookup(key); ok {
			m.add(snapshot.bitmap, fp)
		}
	}
	return m.finish()
}

func (t *domainRoutingTracker) applyOwnerSnapshotLocked(ownerKey string, snapshot domainRoutingOwnerSnapshot) {
	if ownerKey == "" {
		return
	}
	if old, ok := t.owners[ownerKey]; ok {
		for _, entry := range old.entries {
			state, exists := t.ips[entry.ip]
			if !exists {
				continue
			}
			if state.singleOwner == ownerKey {
				if len(state.extraOwners) == 0 {
					delete(t.ips, entry.ip)
					continue
				}
				last := len(state.extraOwners) - 1
				state.singleOwner = state.extraOwners[last]
				state.extraOwners[last] = ""
				if last == 0 {
					state.extraOwners = nil
				} else {
					state.extraOwners = state.extraOwners[:last]
				}
				t.ips[entry.ip] = state
				continue
			}
			if idx := slices.Index(state.extraOwners, ownerKey); idx >= 0 {
				last := len(state.extraOwners) - 1
				state.extraOwners[idx] = state.extraOwners[last]
				state.extraOwners[last] = ""
				if last == 0 {
					state.extraOwners = nil
				} else {
					state.extraOwners = state.extraOwners[:last]
				}
				t.ips[entry.ip] = state
			}
		}
		delete(t.owners, ownerKey)
	}
	entries := sortAndDedupeDomainRoutingEntries(slices.Clone(snapshot.entries))
	if len(entries) == 0 || isZeroDomainRoutingBitmap(snapshot.bitmap) {
		return
	}
	t.owners[ownerKey] = domainRoutingOwnerSnapshot{
		bitmap:  snapshot.bitmap,
		entries: entries,
	}
	for _, entry := range entries {
		state, exists := t.ips[entry.ip]
		if !exists {
			t.ips[entry.ip] = domainRoutingIPState{singleOwner: ownerKey}
			continue
		}
		if state.singleOwner != ownerKey && !slices.Contains(state.extraOwners, ownerKey) {
			state.extraOwners = append(state.extraOwners, ownerKey)
			t.ips[entry.ip] = state
		}
	}
}

// A failed batch may have modified a prefix of its input. Restore the
// committed view before retrying, freeing newly inserted keys first so a
// full map has room for previously deleted entries. Remember only failed
// repairs. A later identical owner snapshot must not skip those keys.
func (t *domainRoutingTracker) repairLocked(m *ebpf.Map, slot uint32, touched ...[]bpfRoutingEpochIp) error {
	for _, keys := range touched {
		for _, key := range keys {
			if t.pendingRepairs == nil {
				t.pendingRepairs = make(map[bpfRoutingEpochIp]struct{})
			}
			t.pendingRepairs[key] = struct{}{}
		}
	}
	var firstErr error
	for _, restore := range []bool{false, true} {
		for key := range t.pendingRepairs {
			old, exists := t.ips[key.Addr]
			if key.Slot != slot || exists != restore {
				continue
			}
			var err error
			if exists {
				err = m.Update(key, t.mergedForStateLocked(key.Addr, old), ebpf.UpdateAny)
			} else {
				err = m.Delete(key)
				if stderrors.Is(err, ebpf.ErrKeyNotExist) {
					err = nil
				}
			}
			if err == nil {
				delete(t.pendingRepairs, key)
			} else if firstErr == nil {
				firstErr = fmt.Errorf("restore domain_routing_map: %w", err)
			}
		}
	}
	if len(t.pendingRepairs) == 0 {
		t.pendingRepairs = nil
	}
	return firstErr
}

func (t *domainRoutingTracker) syncOwnerForSlot(
	m *ebpf.Map,
	slot uint32,
	ownerKey string,
	snapshot domainRoutingOwnerSnapshot,
) error {
	if ownerKey == "" {
		return fmt.Errorf("empty domain routing owner key")
	}
	if !validRoutingEpochSlot(slot) {
		return fmt.Errorf("invalid domain routing epoch slot %d", slot)
	}

	if !domainRoutingEntriesSortedUnique(snapshot.entries) {
		snapshot.entries = sortAndDedupeDomainRoutingEntries(slices.Clone(snapshot.entries))
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	oldSnapshot := t.owners[ownerKey]
	var affectedBuf [8][4]uint32
	affected := affectedBuf[:0]
	for i, j := 0, 0; i < len(oldSnapshot.entries) || j < len(snapshot.entries); {
		var key [4]uint32
		switch {
		case j >= len(snapshot.entries):
			key = oldSnapshot.entries[i].ip
			i++
		case i >= len(oldSnapshot.entries):
			key = snapshot.entries[j].ip
			j++
		default:
			cmp := compareDomainRoutingIP(oldSnapshot.entries[i].ip, snapshot.entries[j].ip)
			switch {
			case cmp < 0:
				key = oldSnapshot.entries[i].ip
				i++
			case cmp > 0:
				key = snapshot.entries[j].ip
				j++
			default:
				key = oldSnapshot.entries[i].ip
				i++
				j++
			}
		}
		affected = append(affected, key)
	}

	keysToUpdate := make([]bpfRoutingEpochIp, 0, len(affected))
	valuesToUpdate := make([]bpfDomainRouting, 0, len(affected))
	keysToDelete := make([]bpfRoutingEpochIp, 0, len(affected))

	for _, key := range affected {
		desiredBitmap, present := t.desiredBitmapForKeyLocked(key, ownerKey, snapshot)
		current, hasCurrent := t.ips[key]
		switch {
		case !present:
			if hasCurrent {
				keysToDelete = append(keysToDelete, bpfRoutingEpochIp{Slot: slot, Addr: key})
			}
		case !hasCurrent || t.mergedForStateLocked(key, current) != desiredBitmap:
			keysToUpdate = append(keysToUpdate, bpfRoutingEpochIp{Slot: slot, Addr: key})
			valuesToUpdate = append(valuesToUpdate, desiredBitmap)
		}
	}

	if m != nil {
		if len(t.pendingRepairs) > 0 {
			if err := t.repairLocked(m, slot); err != nil {
				return err
			}
		}
		// Delete before update: retiring stale entries frees room in a map that
		// is close to full, so the update below is more likely to fit.
		if len(keysToDelete) > 0 {
			if _, err := BpfMapBatchDelete(m, keysToDelete); err != nil {
				return stderrors.Join(fmt.Errorf("delete domain_routing_map: %w", err), t.repairLocked(m, slot, keysToDelete))
			}
		}
		if len(keysToUpdate) > 0 {
			if _, err := BpfMapBatchUpdate(m, keysToUpdate, valuesToUpdate, &ebpf.BatchOptions{
				ElemFlags: uint64(ebpf.UpdateAny),
			}); err != nil {
				repairErr := t.repairLocked(m, slot, keysToDelete, keysToUpdate)
				if isBpfMapFullError(err) {
					// Leave the tracker untouched so the desired state is
					// recomputed and retried once DNS cache expiry frees
					// entries. Reporting a distinguishable error lets the
					// caller keep serving the answer instead of failing it.
					return stderrors.Join(fmt.Errorf("update domain_routing_map: %w: %w", ErrBpfMapFull, err), repairErr)
				}
				return stderrors.Join(fmt.Errorf("update domain_routing_map: %w", err), repairErr)
			}
		}
	}

	t.applyOwnerSnapshotLocked(ownerKey, snapshot)
	return nil
}
