/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

func TestDomainRoutingTrackerZeroFingerprintORsBitmaps(t *testing.T) {
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(0x2))

	if err := projectDnsCacheToTracker(tracker, 0, cacheA); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDnsCacheToTracker(tracker, 0, cacheB); err != nil {
		t.Fatalf("project B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x3 {
		t.Fatalf("merged bitmap = %#x, want 0x3", merged.Bitmap[0])
	}
	if merged.Ambiguous != 0 {
		t.Fatalf("ambiguous = %d, want 0 for zero fingerprints", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerSameFingerprintKeepsKernelOR(t *testing.T) {
	tracker := newDomainRoutingTracker()
	same := domainRoutingFingerprint{outbound: consts.OutboundDirect, valid: true}
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(0x2))

	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, same); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, same); err != nil {
		t.Fatalf("project B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x3 {
		t.Fatalf("merged bitmap = %#x, want 0x3", merged.Bitmap[0])
	}
	if merged.Ambiguous != 0 {
		t.Fatalf("ambiguous = %d, want 0 when fingerprints match", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerDifferentFingerprintMarksAmbiguous(t *testing.T) {
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(0x2))

	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, domainRoutingFingerprint{
		outbound: consts.OutboundDirect,
		valid:    true,
	}); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, domainRoutingFingerprint{
		outbound: consts.OutboundUserDefinedMin,
		valid:    true,
	}); err != nil {
		t.Fatalf("project B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x3 {
		t.Fatalf("merged bitmap = %#x, want 0x3 (OR must be kept)", merged.Bitmap[0])
	}
	if merged.Ambiguous != 1 {
		t.Fatalf("ambiguous = %d, want 1", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerDropOwnerClearsAmbiguous(t *testing.T) {
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(0x2))

	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, domainRoutingFingerprint{
		outbound: consts.OutboundDirect,
		valid:    true,
	}); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, domainRoutingFingerprint{
		outbound: consts.OutboundUserDefinedMin,
		valid:    true,
	}); err != nil {
		t.Fatalf("project B: %v", err)
	}
	if err := removeDnsCacheFromTracker(tracker, 0, cacheB); err != nil {
		t.Fatalf("remove B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x1 {
		t.Fatalf("merged bitmap = %#x, want 0x1 after dropping B", merged.Bitmap[0])
	}
	if merged.Ambiguous != 0 {
		t.Fatalf("ambiguous = %d, want 0 after a single owner remains", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerIdentityPrefixMarksAmbiguous(t *testing.T) {
	matcher := identityPrefixConflictMatcher()
	core := &controlPlaneCore{}
	core.bindDomainRoutingFingerprinter(matcher)
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(1<<3))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(1<<4))
	for _, cache := range []*DnsCache{cacheA, cacheB} {
		snapshot, err := buildDomainRoutingOwnerSnapshot(cache)
		if err != nil {
			t.Fatalf("snapshot %q: %v", cache.RouteOwnerKey, err)
		}
		core.attachDomainRoutingFingerprints(cache, &snapshot)
		if err := tracker.syncOwnerForSlot(nil, 0, cache.RouteOwnerKey, snapshot); err != nil {
			t.Fatalf("project %q: %v", cache.RouteOwnerKey, err)
		}
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != (1<<3)|(1<<4) {
		t.Fatalf("merged bitmap = %#x, want bits 3 and 4", merged.Bitmap[0])
	}
	if merged.Ambiguous != 1 {
		t.Fatalf("ambiguous = %d, want 1 with sip/dscp prefix in front of domain rules", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerIdentitySensitiveMarksAmbiguous(t *testing.T) {
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(0x2))
	sameSensitive := domainRoutingFingerprint{
		outbound:          consts.OutboundDirect,
		identitySensitive: true,
		valid:             true,
	}

	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, sameSensitive); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, sameSensitive); err != nil {
		t.Fatalf("project B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x3 {
		t.Fatalf("merged bitmap = %#x, want 0x3", merged.Bitmap[0])
	}
	if merged.Ambiguous != 1 {
		t.Fatalf("ambiguous = %d, want 1 when dest-only fingerprints match but identity can split", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerIdentitySensitiveSameBitmapNotAmbiguous(t *testing.T) {
	tracker := newDomainRoutingTracker()
	sharedBitmap := domainRoutingBitmap(0x5)
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.78", sharedBitmap)
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.78", sharedBitmap)
	sameSensitive := domainRoutingFingerprint{
		outbound:          consts.OutboundDirect,
		identitySensitive: true,
		valid:             true,
	}

	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, sameSensitive); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, sameSensitive); err != nil {
		t.Fatalf("project B: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Bitmap[0] != 0x5 {
		t.Fatalf("merged bitmap = %#x, want 0x5", merged.Bitmap[0])
	}
	if merged.Ambiguous != 0 {
		t.Fatalf("ambiguous = %d, want 0 when owners share identical bitmap and dest-only fingerprint", merged.Ambiguous)
	}
}

func TestDomainRoutingTrackerIdentitySensitiveAttachedFromMatcher(t *testing.T) {
	matcher := l4SplitConflictMatcher()
	core := &controlPlaneCore{}
	core.bindDomainRoutingFingerprinter(matcher)
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.77", domainRoutingBitmap(1<<0|1<<2))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.77", domainRoutingBitmap(1<<4|1<<6))
	for _, cache := range []*DnsCache{cacheA, cacheB} {
		snapshot, err := buildDomainRoutingOwnerSnapshot(cache)
		if err != nil {
			t.Fatalf("snapshot %q: %v", cache.RouteOwnerKey, err)
		}
		core.attachDomainRoutingFingerprints(cache, &snapshot)
		if err := tracker.syncOwnerForSlot(nil, 0, cache.RouteOwnerKey, snapshot); err != nil {
			t.Fatalf("project %q: %v", cache.RouteOwnerKey, err)
		}
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Ambiguous != 1 {
		t.Fatalf("ambiguous = %d, want 1 for shared-IP domain+l4proto split", merged.Ambiguous)
	}
}

func projectDomainRoutingWithFingerprint(
	tracker *domainRoutingTracker,
	slot uint32,
	cache *DnsCache,
	fp domainRoutingFingerprint,
) error {
	snapshot, err := buildDomainRoutingOwnerSnapshot(cache)
	if err != nil {
		return err
	}
	for i := range snapshot.entries {
		snapshot.entries[i].fingerprint = fp
	}
	return tracker.syncOwnerForSlot(nil, slot, cache.RouteOwnerKey, snapshot)
}

func requireTrackerMerged(t *testing.T, tracker *domainRoutingTracker, cache *DnsCache) bpfDomainRouting {
	t.Helper()
	snapshot, err := buildDomainRoutingOwnerSnapshot(cache)
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	if len(snapshot.entries) != 1 {
		t.Fatalf("ip count = %d, want 1", len(snapshot.entries))
	}
	key := snapshot.entries[0].ip
	tracker.mu.Lock()
	state, ok := tracker.ips[key]
	var merged bpfDomainRouting
	if ok {
		merged = tracker.mergedForStateLocked(key, state)
	}
	tracker.mu.Unlock()
	if !ok {
		t.Fatalf("domain routing state for %q is absent", cache.RouteOwnerKey)
	}
	return merged
}

func TestDomainRoutingTrackerCompactLifecycleAndPromotion(t *testing.T) {
	tracker := newDomainRoutingTracker()
	cacheA := domainRoutingACache("a.example.:1", "203.0.113.88", domainRoutingBitmap(0x1))
	cacheB := domainRoutingACache("b.example.:1", "203.0.113.88", domainRoutingBitmap(0x2))
	cacheC := domainRoutingACache("c.example.:1", "203.0.113.88", domainRoutingBitmap(0x2))

	fpA := domainRoutingFingerprint{outbound: consts.OutboundDirect, valid: true}
	fpB := domainRoutingFingerprint{outbound: consts.OutboundUserDefinedMin, valid: true}

	// Single owner add -> remove leaves tracker maps empty.
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, fpA); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := removeDnsCacheFromTracker(tracker, 0, cacheA); err != nil {
		t.Fatalf("remove A: %v", err)
	}
	if len(tracker.owners) != 0 || len(tracker.ips) != 0 {
		t.Fatalf("tracker not empty after single-owner remove: owners=%d ips=%d", len(tracker.owners), len(tracker.ips))
	}

	// Three owners sharing one IP: removing singleOwner (A) promotes from extraOwners
	// and clears Ambiguous because B and C agree on both bitmap and fingerprint.
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheA, fpA); err != nil {
		t.Fatalf("project A: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheB, fpB); err != nil {
		t.Fatalf("project B: %v", err)
	}
	if err := projectDomainRoutingWithFingerprint(tracker, 0, cacheC, fpB); err != nil {
		t.Fatalf("project C: %v", err)
	}
	merged := requireTrackerMerged(t, tracker, cacheA)
	if merged.Ambiguous != 1 || merged.Bitmap[0] != 0x3 {
		t.Fatalf("merged with A+B+C = (bitmap=%#x, ambiguous=%d), want (0x3, 1)", merged.Bitmap[0], merged.Ambiguous)
	}
	if err := removeDnsCacheFromTracker(tracker, 0, cacheA); err != nil {
		t.Fatalf("remove A: %v", err)
	}
	merged = requireTrackerMerged(t, tracker, cacheB)
	if merged.Ambiguous != 0 || merged.Bitmap[0] != 0x2 {
		t.Fatalf("merged after removing A = (bitmap=%#x, ambiguous=%d), want (0x2, 0)", merged.Bitmap[0], merged.Ambiguous)
	}
	// Remove extra owner C, then remaining singleOwner B -> empty.
	if err := removeDnsCacheFromTracker(tracker, 0, cacheC); err != nil {
		t.Fatalf("remove C: %v", err)
	}
	if err := removeDnsCacheFromTracker(tracker, 0, cacheB); err != nil {
		t.Fatalf("remove B: %v", err)
	}
	if len(tracker.owners) != 0 || len(tracker.ips) != 0 {
		t.Fatalf("tracker not empty after removing all owners: owners=%d ips=%d", len(tracker.owners), len(tracker.ips))
	}
}

func TestDomainRoutingTrackerUnsortedAndDuplicateEntries(t *testing.T) {
	tracker := newDomainRoutingTracker()
	var bitmap bpfDomainRouting
	bitmap.Bitmap[0] = 0x5
	snap := domainRoutingOwnerSnapshot{
		bitmap: bitmap,
		entries: []domainRoutingOwnerIP{
			{ip: [4]uint32{0, 0, 0, 3}, fingerprint: domainRoutingFingerprint{outbound: consts.OutboundDirect, valid: true}},
			{ip: [4]uint32{0, 0, 0, 1}, fingerprint: domainRoutingFingerprint{outbound: consts.OutboundDirect, valid: true}},
			{ip: [4]uint32{0, 0, 0, 3}, fingerprint: domainRoutingFingerprint{outbound: consts.OutboundUserDefinedMin, valid: true}},
		},
	}
	if err := tracker.syncOwnerForSlot(nil, 0, "dup-owner", snap); err != nil {
		t.Fatalf("sync unsorted/dup snapshot: %v", err)
	}
	tracker.mu.Lock()
	stored := tracker.owners["dup-owner"]
	ipCount := len(tracker.ips)
	tracker.mu.Unlock()
	if len(stored.entries) != 2 || ipCount != 2 {
		t.Fatalf("stored entries=%d ips=%d, want 2 and 2", len(stored.entries), ipCount)
	}
	if stored.entries[0].ip != [4]uint32{0, 0, 0, 1} || stored.entries[1].ip != [4]uint32{0, 0, 0, 3} {
		t.Fatalf("stored entries not sorted: %+v", stored.entries)
	}
	if stored.entries[1].fingerprint.outbound != consts.OutboundUserDefinedMin {
		t.Fatalf("duplicate IP kept outbound=%v, want last-write-wins %v", stored.entries[1].fingerprint.outbound, consts.OutboundUserDefinedMin)
	}
}
