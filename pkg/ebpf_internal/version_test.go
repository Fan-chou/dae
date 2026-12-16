/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package internal

import "testing"

func TestVersionParsingAndComparison(t *testing.T) {
	v, err := NewVersion("6.12.94-arch1-1")
	if err != nil {
		t.Fatalf("NewVersion: %v", err)
	}
	if v != (Version{6, 12, 94}) {
		t.Fatalf("NewVersion = %v, want v6.12.94", v)
	}
	if got := NewVersionFromCode(v.Kernel()); got != v {
		t.Fatalf("NewVersionFromCode(Kernel()) = %v, want %v", got, v)
	}
	if !v.Less(Version{6, 12, 95}) || v.Less(Version{6, 12, 94}) || v.Less(Version{6, 12, 93}) {
		t.Fatalf("unexpected Less results for %v", v)
	}
	if clamped := (Version{6, 1, 300}).Kernel(); NewVersionFromCode(clamped) != (Version{6, 1, 255}) {
		t.Fatalf("clamped sublevel = %v, want v6.1.255", NewVersionFromCode(clamped))
	}
	if _, err := NewVersion("not-a-version"); err == nil {
		t.Fatal("expected error for invalid version string")
	}
}
