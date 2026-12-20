//go:build linux && !dae_stub_ebpf

// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestDomainRoutingPartialBatchRollback(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, MaxEntries: 1, KeySize: uint32(binary.Size(bpfRoutingEpochIp{})), ValueSize: uint32(binary.Size(bpfDomainRouting{}))})
	if errors.Is(err, unix.EPERM) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	tracker := newDomainRoutingTracker()
	old := domainRoutingOwnerSnapshot{entries: []domainRoutingOwnerIP{{ip: [4]uint32{1}}}}
	old.bitmap.Bitmap[0] = 42
	if err := tracker.syncOwnerForSlot(m, 0, "test", old); err != nil {
		t.Fatal(err)
	}
	next := domainRoutingOwnerSnapshot{entries: []domainRoutingOwnerIP{{ip: [4]uint32{2}}, {ip: [4]uint32{3}}}}
	next.bitmap.Bitmap[0] = 7
	if err := tracker.syncOwnerForSlot(m, 0, "test", next); !errors.Is(err, ErrBpfMapFull) {
		t.Fatalf("expected capacity error, got %v", err)
	}
	var value bpfDomainRouting
	if err := m.Lookup(bpfRoutingEpochIp{Addr: [4]uint32{1}}, &value); err != nil || value != old.bitmap || len(tracker.pendingRepairs) != 0 {
		t.Fatalf("rollback returned %+v, %v", value, err)
	}
	next.entries = next.entries[:1]
	if err := tracker.syncOwnerForSlot(m, 0, "test", next); err != nil {
		t.Fatal(err)
	}
	if err := m.Lookup(bpfRoutingEpochIp{Addr: [4]uint32{2}}, &value); err != nil || value != next.bitmap {
		t.Fatalf("retry returned %+v, %v", value, err)
	}
}
