//go:build linux && dae_bpf_tests
// +build linux,dae_bpf_tests

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package tests

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

func TestM3MacAssocFlagGateAndDae0LazyTimestamp(t *testing.T) {
	obj := loadMarkAHLanUDPObjects(t)
	defer obj.Close()

	srcIP := [4]byte{192, 168, 50, 77}
	dstIP := [4]byte{1, 1, 1, 1}
	pkt := buildTestIPv4TCPSynAck(srcIP, dstIP, 45678, 443, 0)
	// Use a learnable unicast source MAC.
	srcMAC := [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	copy(pkt[6:12], srcMAC[:])

	macKey := bpftestMacAssocKey{Mac: srcMAC}

	// 1. With mac_assoc_enabled=0, LAN ingress must skip mac_assoc_learn completely.
	if err := obj.MacAssocEnabled.Set(uint32(0)); err != nil {
		t.Fatalf("set mac_assoc_enabled=0: %v", err)
	}
	if _, _, err := obj.TproxyLanIngressL2.Test(pkt); err != nil {
		t.Fatalf("run tproxy_lan_ingress_l2 with mac_assoc_enabled=0: %v", err)
	}
	var entry bpftestMacAssocEntry
	if err := obj.MacAssocMap.Lookup(&macKey, &entry); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("mac_assoc_map lookup when disabled = %v, want ErrKeyNotExist", err)
	}

	// 2. With mac_assoc_enabled=1, LAN ingress learns the MAC association.
	if err := obj.MacAssocEnabled.Set(uint32(1)); err != nil {
		t.Fatalf("set mac_assoc_enabled=1: %v", err)
	}
	if _, _, err := obj.TproxyLanIngressL2.Test(pkt); err != nil {
		t.Fatalf("run tproxy_lan_ingress_l2 with mac_assoc_enabled=1: %v", err)
	}
	if err := obj.MacAssocMap.Lookup(&macKey, &entry); err != nil {
		t.Fatalf("mac_assoc_map lookup when enabled failed: %v", err)
	}

	// 3. tproxy_dae0_ingress must lazily refresh redirect_entry.last_seen_ns:
	// throttled within 1s, refreshed when >1s stale.
	// Note: load_redirect_tuple reverses (sip=iph->daddr, dip=iph->saddr) to match reply traffic.
	var rKey bpftestRedirectTuple
	rKey.Sip.U6Addr8 = netip.AddrFrom4(dstIP).As16()
	rKey.Dip.U6Addr8 = netip.AddrFrom4(srcIP).As16()
	rKey.Sip.U6Addr8[10], rKey.Sip.U6Addr8[11] = 0xff, 0xff
	rKey.Dip.U6Addr8[10], rKey.Dip.U6Addr8[11] = 0xff, 0xff

	freshTs := monotonicNowNs()
	rVal := bpftestRedirectEntry{
		Ifindex:    1,
		Smac:       [6]byte{0x02, 0x01, 0x02, 0x03, 0x04, 0x05},
		Dmac:       [6]byte{0x02, 0x06, 0x07, 0x08, 0x09, 0x0a},
		FromWan:    0,
		LastSeenNs: freshTs,
	}
	if err := obj.RedirectTrack.Update(&rKey, &rVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed redirect_track fresh: %v", err)
	}
	if _, _, err := obj.TproxyDae0Ingress.Test(pkt); err != nil {
		t.Fatalf("run tproxy_dae0_ingress (fresh): %v", err)
	}
	var got bpftestRedirectEntry
	if err := obj.RedirectTrack.Lookup(&rKey, &got); err != nil {
		t.Fatalf("lookup redirect_track (fresh): %v", err)
	}
	if got.LastSeenNs != freshTs {
		t.Fatalf("fresh redirect_entry.last_seen_ns mutated within 1s: got=%d want=%d", got.LastSeenNs, freshTs)
	}

	staleTs := uint64(1)
	if freshTs > 2_000_000_000 {
		staleTs = freshTs - 2_000_000_000
	}
	rVal.LastSeenNs = staleTs
	if err := obj.RedirectTrack.Update(&rKey, &rVal, ebpf.UpdateAny); err != nil {
		t.Fatalf("seed redirect_track stale: %v", err)
	}
	if _, _, err := obj.TproxyDae0Ingress.Test(pkt); err != nil {
		t.Fatalf("run tproxy_dae0_ingress (stale): %v", err)
	}
	if err := obj.RedirectTrack.Lookup(&rKey, &got); err != nil {
		t.Fatalf("lookup redirect_track (stale): %v", err)
	}
	if got.LastSeenNs <= staleTs {
		t.Fatalf("stale redirect_entry.last_seen_ns was not refreshed: got=%d stale=%d", got.LastSeenNs, staleTs)
	}
}
