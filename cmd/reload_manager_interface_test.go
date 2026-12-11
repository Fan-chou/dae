/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"reflect"
	"testing"

	"github.com/daeuniverse/dae/config"
)

func TestPreserveReloadInterfaceBindingsPreservesDualRole(t *testing.T) {
	oldConf := &config.Config{
		Global: config.Global{
			LanInterface: []string{"eth0"},
			WanInterface: []string{"eth0"},
		},
	}
	newConf := &config.Config{
		Global: config.Global{
			LanInterface: []string{"eth0"},
			WanInterface: []string{"eth0"},
		},
	}

	deferred := preserveReloadInterfaceBindings(oldConf, newConf)
	if len(deferred) != 0 {
		t.Fatalf("deferred = %v, want empty for unchanged dual-role interface", deferred)
	}
	if !reflect.DeepEqual(newConf.Global.LanInterface, []string{"eth0"}) {
		t.Fatalf("LanInterface = %v, want [eth0]", newConf.Global.LanInterface)
	}
	if !reflect.DeepEqual(newConf.Global.WanInterface, []string{"eth0"}) {
		t.Fatalf("WanInterface = %v, want [eth0]", newConf.Global.WanInterface)
	}

	// Dropping one role from a previously dual-role interface must preserve both
	// roles until full restart and report the deferred role change.
	dropWAN := &config.Config{
		Global: config.Global{
			LanInterface: []string{"eth0"},
			WanInterface: nil,
		},
	}
	deferred = preserveReloadInterfaceBindings(oldConf, dropWAN)
	if !reflect.DeepEqual(deferred, []string{"wan:eth0"}) {
		t.Fatalf("deferred = %v, want [wan:eth0]", deferred)
	}
	if !reflect.DeepEqual(dropWAN.Global.LanInterface, []string{"eth0"}) ||
		!reflect.DeepEqual(dropWAN.Global.WanInterface, []string{"eth0"}) {
		t.Fatalf("bindings = lan:%v wan:%v, want both [eth0]", dropWAN.Global.LanInterface, dropWAN.Global.WanInterface)
	}

	// Single-role LAN/WAN swaps must still prevent cross-role reassignment during reload.
	oldSeparate := &config.Config{
		Global: config.Global{
			LanInterface: []string{"br-lan"},
			WanInterface: []string{"eth0"},
		},
	}
	newSwapped := &config.Config{
		Global: config.Global{
			LanInterface: []string{"eth0"},
			WanInterface: []string{"br-lan"},
		},
	}
	deferred = preserveReloadInterfaceBindings(oldSeparate, newSwapped)
	if !reflect.DeepEqual(deferred, []string{"lan:br-lan", "wan:eth0"}) {
		t.Fatalf("deferred = %v, want [lan:br-lan wan:eth0]", deferred)
	}
	if !reflect.DeepEqual(newSwapped.Global.LanInterface, []string{"br-lan"}) ||
		!reflect.DeepEqual(newSwapped.Global.WanInterface, []string{"eth0"}) {
		t.Fatalf("bindings = lan:%v wan:%v, want lan:[br-lan] wan:[eth0]",
			newSwapped.Global.LanInterface, newSwapped.Global.WanInterface)
	}
}
