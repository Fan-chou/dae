/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import "testing"

func TestGlobalEcmpPolicyDefaultsAndCustomRange(t *testing.T) {
	p, err := (Global{}).EcmpPolicy()
	if err != nil {
		t.Fatalf("default EcmpPolicy error: %v", err)
	}
	if p.Enabled || p.PortMin != DefaultEcmpPortMin || p.PortMax != DefaultEcmpPortMax || p.IPv6FlowLabel {
		t.Fatalf("unexpected zero-value policy: %+v", p)
	}

	p, err = (Global{
		EcmpSourcePortOpt:   true,
		EcmpSourcePortRange: "21000-24000",
		EcmpIPv6FlowLabel:   true,
	}).EcmpPolicy()
	if err != nil {
		t.Fatalf("custom EcmpPolicy error: %v", err)
	}
	if !p.Enabled || p.PortMin != 21000 || p.PortMax != 24000 || !p.IPv6FlowLabel {
		t.Fatalf("unexpected custom policy: %+v", p)
	}
}

func TestGlobalEcmpPolicyValidation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "missing dash", raw: "20000"},
		{name: "extra dash", raw: "20000-21000-22000"},
		{name: "non numeric start", raw: "abc-22000"},
		{name: "non numeric end", raw: "20000-xyz"},
		{name: "overflow port", raw: "20000-70000"},
		{name: "privileged start", raw: "80-22000"},
		{name: "reversed", raw: "25000-20000"},
		{name: "equal", raw: "20000-20000"},
		{name: "too small", raw: "20000-20100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := (Global{EcmpSourcePortRange: tc.raw}).EcmpPolicy(); err == nil {
				t.Fatalf("expected error for range %q, got nil", tc.raw)
			}
		})
	}
}
