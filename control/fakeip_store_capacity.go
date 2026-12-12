// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"slices"
	"time"

	"github.com/daeuniverse/dae/config"
)

// Reconcile only after both WAL segments have been replayed. The persisted
// last-use time has second precision, so use the sequence to break ties.
func (s *FakeIPStore) restoreDNSCapacityLocked(now time.Time) {
	if s.stableAliases {
		return
	}
	s.trimActiveLocked(now.Unix())
	// A cache hit just before shutdown leaves no WAL entry. Even if the
	// new capacity is smaller than the retired set, keep every recovered
	// address reversible for one full DNS lifetime.
	until := now.Unix() + config.FakeIPMaxTTL + 1
	for i := range s.records {
		if s.records[i].qname != "" {
			s.records[i].validUntil = until
		}
	}
}

func (s *FakeIPStore) trimActiveLocked(at int64) {
	if s.stableAliases || s.active == nil || len(s.active.forward) <= s.maxLive {
		return
	}
	ids := make([]fakeIPInternID, 0, len(s.active.forward))
	for _, id := range s.active.forward {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, s.compareAge)
	for _, id := range ids[:len(ids)-s.maxLive] {
		rec := &s.records[id]
		rec.retired, rec.retiredUnix = true, at
		delete(s.active.forward, rec.qname)
	}
}
