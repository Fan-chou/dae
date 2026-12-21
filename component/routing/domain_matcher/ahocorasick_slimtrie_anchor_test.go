/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package domain_matcher

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/sirupsen/logrus"
)

func TestAnchorCharsInNameForgeNoMatch(t *testing.T) {
	m := NewAhocorasickSlimtrie(logrus.New(), 1)
	m.AddSet(0, []string{"example.com"}, consts.RoutingDomainKey_Full)
	m.AddSet(0, []string{"example.org"}, consts.RoutingDomainKey_Suffix)
	if err := m.Build(); err != nil {
		t.Fatalf("Build: %v", err)
	}

	if bm := m.MatchDomainBitmap("example.com"); bm[0]&1 == 0 {
		t.Fatal("expected exact full domain example.com to match")
	}
	if bm := m.MatchDomainBitmap("x^example.com"); bm[0]&1 != 0 {
		t.Fatal("forged '^' anchor matched full:example.com")
	}
	if bm := m.MatchDomainBitmap("example.org$x"); bm[0]&1 != 0 {
		t.Fatal("forged '$' anchor matched suffix:example.org")
	}
}

func TestAnchorInPatternIsRejected(t *testing.T) {
	m := NewAhocorasickSlimtrie(logrus.New(), 1)
	m.AddSet(0, []string{"bad^example.com", "good.example.com"}, consts.RoutingDomainKey_Full)
	m.AddSet(0, []string{"bad^suffix.org"}, consts.RoutingDomainKey_Suffix)
	if err := m.Build(); err != nil {
		t.Fatalf("Build: %v", err)
	}

	if bm := m.MatchDomainBitmap("good.example.com"); bm[0]&1 == 0 {
		t.Fatal("expected good.example.com to match")
	}
	if bm := m.MatchDomainBitmap("bad^example.com"); bm[0]&1 != 0 {
		t.Fatal("pattern containing '^' should have been rejected")
	}
	if bm := m.MatchDomainBitmap("sub.bad^suffix.org"); bm[0]&1 != 0 {
		t.Fatal("suffix pattern containing '^' should have been rejected")
	}
}
