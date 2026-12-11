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
