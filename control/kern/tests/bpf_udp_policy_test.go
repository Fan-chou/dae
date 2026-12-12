//go:build linux && dae_bpf_tests

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package tests

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"golang.org/x/sys/unix"
)

func lanUDPFixture() ([]byte, bpftestTuplesKey) {
	src, dst := [4]byte{192, 168, 50, 19}, [4]byte{1, 1, 1, 1}
	pkt := buildTestIPv4TCPSynAck(src, dst, 34567, 443, 0)
	pkt[23] = unix.IPPROTO_UDP
	clear(pkt[38:])
	binary.BigEndian.PutUint16(pkt[38:], uint16(len(pkt)-34))
	var key bpftestTuplesKey
	key.Sip.U6Addr8 = netip.AddrFrom4(src).As16()
	key.Dip.U6Addr8 = netip.AddrFrom4(dst).As16()
	key.Sport, key.Dport = testHtons16(34567), testHtons16(443)
	key.L4proto = unix.IPPROTO_UDP
	return pkt, key
}

func publishUDPFallback(t testing.TB, obj *bpftestObjects, slot uint32, epoch uint64, out consts.OutboundIndex) {
	t.Helper()
	rule := bpftestMatchSet{Type: uint8(consts.MatchType_Fallback), Outbound: uint8(out)}
	if err := obj.RoutingMap.Update(slot*maxMatchSetLen, rule, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := obj.RoutingMetaMap.Update(slot, uint32(1), ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := obj.RoutingEpochMap.Update(slot, epoch, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := obj.ActiveRoutingEpochMap.Update(uint32(0), slot, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

func TestLANUDPPolicyReload(t *testing.T) {
	obj := loadMarkAHLanUDPObjects(t)
	defer obj.Close()
	markAllOutboundsAlive(t, obj)
	pkt, key := lanUDPFixture()
	check := func(action uint32, out consts.OutboundIndex, slot uint8) {
		t.Helper()
		if got, _, err := obj.TproxyLanIngressL2.Test(pkt); err != nil || got != action {
			t.Fatalf("action=%d want %d err=%v", got, action, err)
		}
		var state bpftestConnState
		if err := obj.ConnStateMap.Lookup(&key, &state); err != nil {
			t.Fatal(err)
		}
		if state.Meta.Data.Outbound != uint8(out) || state.RoutingEpochSlot != slot+1 {
			t.Fatalf("outbound=%d slot=%d want %d/%d", state.Meta.Data.Outbound, state.RoutingEpochSlot, out, slot+1)
		}
	}
	publishUDPFallback(t, obj, 0, 1, consts.OutboundDirect)
	check(0, consts.OutboundDirect, 0)
	publishUDPFallback(t, obj, 1, 2, consts.OutboundBlock)
	check(2, consts.OutboundBlock, 1)
	publishUDPFallback(t, obj, 0, 3, consts.OutboundDirect)
	check(0, consts.OutboundDirect, 0)
	// No packet while slot 1 is active. The cached slot now matches again.
	publishUDPFallback(t, obj, 1, 4, consts.OutboundDirect)
	publishUDPFallback(t, obj, 0, 5, consts.OutboundBlock)
	check(2, consts.OutboundBlock, 0)
	publishUDPFallback(t, obj, 1, 6, consts.OutboundDirect)
	check(0, consts.OutboundDirect, 1)
	publishUDPFallback(t, obj, 0, 7, consts.OutboundUserDefinedMin)
	check(7, consts.OutboundUserDefinedMin, 0)
	publishUDPFallback(t, obj, 1, 8, consts.OutboundBlock)
	check(7, consts.OutboundUserDefinedMin, 0)
}

func BenchmarkLANUDPDirect(b *testing.B) {
	obj := loadMarkAHLanUDPObjects(b)
	defer obj.Close()
	pkt, _ := lanUDPFixture()
	publishUDPFallback(b, obj, 0, 1, consts.OutboundDirect)
	for name, flag := range map[string]uint32{"NoMAC": 0, "LearnMAC": 1} {
		b.Run(name, func(b *testing.B) {
			if err := obj.MacAssocEnabled.Set(flag); err != nil {
				b.Fatal(err)
			}
			if got, _, err := obj.TproxyLanIngressL2.Test(pkt); err != nil || got != 0 {
				b.Fatalf("warmup %d: %v", got, err)
			}
			b.ResetTimer()
			got, duration, err := obj.TproxyLanIngressL2.Benchmark(pkt, b.N, b.ResetTimer)
			if err != nil || got != 0 {
				b.Fatalf("run %d: %v", got, err)
			}
			b.ReportMetric(float64(duration.Nanoseconds()), "kernel-ns/op")
		})
	}
}
