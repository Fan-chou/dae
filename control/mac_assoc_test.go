/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
)

func TestRulesUseMacAssoc(t *testing.T) {
	if rulesUseMacAssoc(nil) {
		t.Fatal("nil snapshot should not enable mac_assoc")
	}
	noMac := &routingKernspaceSnapshot{
		rules: []bpfMatchSet{
			{Type: uint8(consts.MatchType_IpSet)},
			{Type: uint8(consts.MatchType_SourceIpSet)},
			{Type: uint8(consts.MatchType_Port)},
		},
	}
	if rulesUseMacAssoc(noMac) {
		t.Fatal("rules without mac/sip(mac) should not enable mac_assoc")
	}
	withMac := &routingKernspaceSnapshot{
		rules: []bpfMatchSet{
			{Type: uint8(consts.MatchType_IpSet)},
			{Type: uint8(consts.MatchType_Mac)},
		},
	}
	if !rulesUseMacAssoc(withMac) {
		t.Fatal("MatchType_Mac must enable mac_assoc")
	}
	withSrcMac := &routingKernspaceSnapshot{
		rules: []bpfMatchSet{
			{Type: uint8(consts.MatchType_SourceIpSetMatchMac)},
		},
	}
	if !rulesUseMacAssoc(withSrcMac) {
		t.Fatal("MatchType_SourceIpSetMatchMac must enable mac_assoc")
	}
}

func TestAdminRequiresMacLearningWithoutRoutingPredicates(t *testing.T) {
	for _, tc := range []struct {
		listen, secret string
		want           bool
	}{
		{"127.0.0.1:9999", "test", true},
		{"127.0.0.1:9999", "  ", false},
		{"", "test", false},
	} {
		if got := needsMacAssoc(nil, tc.listen, tc.secret); got != tc.want {
			t.Errorf("listen=%q, want learning=%v", tc.listen, tc.want)
		}
	}
	if !needsMacAssoc(&routingKernspaceSnapshot{rules: []bpfMatchSet{{Type: uint8(consts.MatchType_Mac)}}}, "", "") {
		t.Fatal("disabled admin must not disable MAC routing")
	}
}
