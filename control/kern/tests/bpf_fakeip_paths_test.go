//go:build linux && dae_bpf_tests

// SPDX-License-Identifier: AGPL-3.0-only

package tests

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/daeuniverse/dae/common/consts"
	"golang.org/x/sys/unix"
)

func TestFakeIPHeaderAndHandoff(t *testing.T) {
	obj := loadMarkAHLanUDPObjects(t)
	defer obj.Close()
	add := func(ip [16]byte) {
		var prefix [20]byte
		binary.NativeEndian.PutUint32(prefix[:], 128)
		copy(prefix[4:], ip[:])
		if err := obj.FakeipLpmMap.Update(prefix, uint32(1), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	dst := netip.MustParseAddr("2001:db8::1").As16()
	add(dst)
	for _, ext := range []int{8, 96} {
		pkt := make([]byte, 54+ext+8)
		pkt[12], pkt[13], pkt[14], pkt[20], pkt[21] = 0x86, 0xdd, 0x60, 60, 64
		binary.BigEndian.PutUint16(pkt[18:], uint16(ext+8))
		pkt[37] = 2
		copy(pkt[38:], dst[:])
		pkt[54], pkt[55], pkt[54+ext] = 58, byte(ext/8-1), 128
		status, out, err := obj.TproxyLanIngressL2.Test(pkt)
		if err != nil || status != 7 || len(out) != len(pkt) || out[54+ext] != 129 || !bytes.Equal(out[54:54+ext], pkt[54:54+ext]) {
			t.Fatalf("extension %d, status %d, %x, %v", ext, status, out, err)
		}
	}
	_, key := lanUDPFixture()
	key.L4proto = unix.IPPROTO_TCP
	add(key.Dip.U6Addr8)
	pkt := buildTestIPv4TCPSynAck([4]byte{192, 168, 50, 19}, [4]byte{1, 1, 1, 1}, 34567, 443, 0)
	pkt[47] = 0x10
	var state bpftestConnState
	state.LastSeenNs = monotonicNowNs()
	state.Meta.Data.HasRouting = 1
	state.Meta.Data.Mark = 42
	if err := obj.ConnStateMap.Update(key, state, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	status, _, err := obj.TproxyLanIngressL2.Test(pkt)
	if err != nil || status != 7 {
		t.Fatalf("TCP status %d, %v", status, err)
	}
	var h bpftestRoutingHandoffEntry
	if err := obj.RoutingHandoffMap.Lookup(key, &h); err != nil || h.Result.Outbound != uint8(consts.OutboundControlPlaneRouting) || h.Result.Mark != 42 {
		t.Fatalf("handoff %+v %v", h, err)
	}
}

func TestWANBlockedEventThrottle(t *testing.T) {
	obj := loadMarkAHLanUDPObjects(t)
	defer obj.Close()
	udp, _ := lanUDPFixture()
	tcp := buildTestIPv4TCPSynAck([4]byte{192, 168, 50, 19}, [4]byte{1, 1, 1, 1}, 34567, 443, 0)
	tcp[47] = 2
	for i, pkt := range [][]byte{udp, tcp} {
		out := consts.OutboundUserDefinedMin + consts.OutboundIndex(i)
		publishUDPFallback(t, obj, 0, 1, out)
		var first uint64
		for j := 0; j < 2; j++ {
			binary.BigEndian.PutUint16(pkt[34:], uint16(34567+j))
			status, _, err := obj.TproxyWanEgressL2.Test(pkt)
			if err != nil || status != 2 {
				t.Fatalf("proto %d, status %d, %v", pkt[23], status, err)
			}
			var stamp uint64
			if err := obj.AliveBlockRateMap.Lookup(uint32(out), &stamp); err != nil || stamp == 0 || j > 0 && stamp != first {
				t.Fatalf("proto %d, timestamp %d -> %d, %v", pkt[23], first, stamp, err)
			}
			first = stamp
		}
	}
}
