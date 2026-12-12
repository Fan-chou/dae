//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/vishvananda/netns"
)

func TestUDPZeroChecksumOnWire(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		checksum func(netip.Addr, netip.Addr, []byte) uint16
	}{
		{"192.0.2.1", "192.0.2.2", udp4Checksum},
		{"2001:db8::1", "2001:db8::2", udp6Checksum},
	} {
		src, dst := netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst)
		packet := []byte{0, 53, 0x12, 0x34, 0, 10, 0, 0, 0, 0}
		// Choose the payload word that makes the one's complement sum zero.
		binary.BigEndian.PutUint16(packet[8:], tc.checksum(src, dst, packet))
		if got := tc.checksum(src, dst, packet); got != 0xffff {
			t.Errorf("%s: checksum=%x", src, got)
		}
	}
}

func TestRawUDPFallbackRequiresNamespace(t *testing.T) {
	oldNS, oldSet := daeNetns, setNetnsFunc
	t.Cleanup(func() { daeNetns, setNetnsFunc = oldNS, oldSet })
	daeNetns = newDaeNetnsWithCurrentHandles(t)
	want := errors.New("namespace switch failed")
	setNetnsFunc = func(netns.NsHandle) error { return want }
	for _, send := range []func([]byte, netip.AddrPort, netip.AddrPort, uint32) error{sendUDPv4RawInDaeNetns, sendUDPv6RawInDaeNetns} {
		if err := send(nil, netip.AddrPort{}, netip.AddrPort{}, 0); !errors.Is(err, want) {
			t.Fatalf("fallback did not stop on namespace error: %v", err)
		}
	}
}
