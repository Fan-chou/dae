/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import "testing"

func TestPatchCrashFailsafePolicy(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "direct", false},
		{"direct", "direct", false},
		{"BLOCK", "block", false},
		{"invalid", "", true},
	} {
		cfg := &Config{Global: Global{CrashFailsafePolicy: tc.in}}
		err := patchCrashFailsafePolicy(cfg)
		if (err != nil) != tc.wantErr {
			t.Fatalf("in=%q err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if err == nil && cfg.Global.CrashFailsafePolicy != tc.want {
			t.Fatalf("in=%q got=%q want=%q", tc.in, cfg.Global.CrashFailsafePolicy, tc.want)
		}
	}
}

func TestPatchDomainRegistryPath(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"persist.d/domains.json", "persist.d/domains.json", false},
		{"/tmp/domains.json", "", true},
		{"persist.d/../escape.json", "", true},
		{"other/domains.json", "", true},
	} {
		cfg := &Config{Dns: Dns{DomainRegistryPath: tc.in}}
		err := patchDomainRegistryPath(cfg)
		if (err != nil) != tc.wantErr {
			t.Fatalf("in=%q err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
		if err == nil && cfg.Dns.DomainRegistryPath != tc.want {
			t.Fatalf("in=%q got=%q want=%q", tc.in, cfg.Dns.DomainRegistryPath, tc.want)
		}
	}
}
