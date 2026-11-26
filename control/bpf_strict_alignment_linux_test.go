//go:build linux && !dae_stub_ebpf

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// TestProductionProgramsLoadStrictAlignment verifies that every mandatory
// production BPF program (including all L3 TC hooks) passes the kernel verifier
// with BPF_F_STRICT_ALIGNMENT enabled, matching strict-alignment kernels such
// as LoongArch and ARM32 without efficient unaligned packet access.
func TestProductionProgramsLoadStrictAlignment(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs requires root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}

	for _, strictAlign := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict_align=%t", strictAlign), func(t *testing.T) {
			spec, err := loadBpf()
			if err != nil {
				t.Fatalf("loadBpf: %v", err)
			}
			for _, name := range tcpRelayOffloadPrograms {
				delete(spec.Programs, name)
			}
			for _, name := range tcpRelayOffloadMaps {
				delete(spec.Maps, name)
			}
			for _, m := range spec.Maps {
				m.Pinning = ebpf.PinNone
			}
			if strictAlign {
				for _, p := range spec.Programs {
					p.Flags |= unix.BPF_F_STRICT_ALIGNMENT
				}
			}
			// Keep offload-excluded spec consistent with production loadBpfObjects.
			for name := range spec.Programs {
				if slices.Contains(tcpRelayOffloadPrograms, name) {
					delete(spec.Programs, name)
				}
			}
			coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
			if err != nil {
				t.Fatalf("load production BPF collection (strict_align=%t): %v", strictAlign, err)
			}
			coll.Close()
		})
	}
}
