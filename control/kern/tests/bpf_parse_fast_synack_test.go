//go:build linux && dae_bpf_tests
// +build linux,dae_bpf_tests

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package tests

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func buildTestIPv4TCPSynAck(srcIP, dstIP [4]byte, sport, dport uint16, payloadLen int) []byte {
	pkt := make([]byte, 14+20+20+payloadLen)
	pkt[0] = 0x02
	pkt[6] = 0x06
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+payloadLen))
	ip[8] = 64
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	tcp := pkt[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 0x50
	tcp[13] = 0x12 // SYN | ACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	return pkt
}

func buildTestIPv6TCPSynAck(srcIP, dstIP [16]byte, sport, dport uint16, payloadLen int) []byte {
	pkt := make([]byte, 14+40+20+payloadLen)
	pkt[0] = 0x02
	pkt[6] = 0x06
	binary.BigEndian.PutUint16(pkt[12:14], 0x86dd)

	ip6 := pkt[14:54]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(20+payloadLen))
	ip6[6] = unix.IPPROTO_TCP
	ip6[7] = 64
	copy(ip6[8:24], srcIP[:])
	copy(ip6[24:40], dstIP[:])

	tcp := pkt[54:74]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 0x50
	tcp[13] = 0x12 // SYN | ACK
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	return pkt
}

func testHtons16(v uint16) uint16 { return (v << 8) | (v >> 8) }

func monotonicNowNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

func TestParseTransportFastPreservesSynAckRouting(t *testing.T) {
	obj := loadMarkAHLanUDPObjects(t)
	defer obj.Close()

	checkPreserved := func(t *testing.T, key bpftestTuplesKey, pkt []byte) {
		t.Helper()
		var seed bpftestConnState
		seed.State = 1
		seed.LastSeenNs = monotonicNowNs()
		seed.Meta.Data.HasRouting = 1
		seed.Meta.Data.Outbound = 2
		seed.Meta.Data.Mark = 0x1234
		if err := obj.ConnStateMap.Update(&key, &seed, ebpf.UpdateAny); err != nil {
			t.Fatalf("seed conn_state_map: %v", err)
		}
		if _, _, err := obj.TproxyWanIngressL2.Test(pkt); err != nil {
			t.Fatalf("run tproxy_wan_ingress_l2: %v", err)
		}
		var got bpftestConnState
		if err := obj.ConnStateMap.Lookup(&key, &got); err != nil {
			t.Fatalf("lookup conn_state_map after reverse TCP: %v", err)
		}
		if got.Meta.Data.HasRouting != 1 || got.Meta.Data.Outbound != 2 || got.Meta.Data.Mark != 0x1234 {
			t.Fatalf("reverse TCP corrupted conn_state: has_routing=%d outbound=%d mark=%#x",
				got.Meta.Data.HasRouting, got.Meta.Data.Outbound, got.Meta.Data.Mark)
		}
	}

	clientV4 := [4]byte{10, 0, 0, 2}
	serverV4 := [4]byte{1, 1, 1, 1}
	var keyV4 bpftestTuplesKey
	keyV4.Sip.U6Addr8 = netip.AddrFrom4(clientV4).As16()
	keyV4.Dip.U6Addr8 = netip.AddrFrom4(serverV4).As16()
	// Match bpf_v4_mapped layout (::ffff:a.b.c.d) used by tproxy.c.
	keyV4.Sip.U6Addr8[10], keyV4.Sip.U6Addr8[11] = 0xff, 0xff
	keyV4.Dip.U6Addr8[10], keyV4.Dip.U6Addr8[11] = 0xff, 0xff
	keyV4.Sport = testHtons16(12345)
	keyV4.Dport = testHtons16(443)
	keyV4.L4proto = unix.IPPROTO_TCP

	t.Run("reverse SYN cannot admit or replace an outbound flow", func(t *testing.T) {
		pkt := buildTestIPv4TCPSynAck(serverV4, clientV4, 443, 12345, 0)
		pkt[47] = 0x02
		if _, _, err := obj.TproxyWanIngressL2.Test(pkt); err != nil {
			t.Fatal(err)
		}
		var state bpftestConnState
		if err := obj.ConnStateMap.Lookup(&keyV4, &state); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("unexpected reverse TCP admission: %v", err)
		}
		checkPreserved(t, keyV4, pkt)
	})
	t.Run("IPv4_54B_SYN_ACK", func(t *testing.T) {
		checkPreserved(t, keyV4, buildTestIPv4TCPSynAck(serverV4, clientV4, 443, 12345, 0))
	})
	t.Run("IPv4_140B_SYN_ACK", func(t *testing.T) {
		checkPreserved(t, keyV4, buildTestIPv4TCPSynAck(serverV4, clientV4, 443, 12345, 86))
	})

	clientV6 := netip.MustParseAddr("fd00::2").As16()
	serverV6 := netip.MustParseAddr("2606:4700:4700::1111").As16()
	var keyV6 bpftestTuplesKey
	keyV6.Sip.U6Addr8 = clientV6
	keyV6.Dip.U6Addr8 = serverV6
	keyV6.Sport = testHtons16(23456)
	keyV6.Dport = testHtons16(443)
	keyV6.L4proto = unix.IPPROTO_TCP

	t.Run("IPv6_74B_SYN_ACK", func(t *testing.T) {
		checkPreserved(t, keyV6, buildTestIPv6TCPSynAck(serverV6, clientV6, 443, 23456, 0))
	})
	t.Run("IPv6_160B_SYN_ACK", func(t *testing.T) {
		checkPreserved(t, keyV6, buildTestIPv6TCPSynAck(serverV6, clientV6, 443, 23456, 86))
	})
}
