//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func skipIfNoRawICMPCap(t testing.TB, err error) {
	t.Helper()
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		t.Skipf("raw ICMP socket requires CAP_NET_RAW/CAP_NET_ADMIN: %v", err)
	}
}

func TestICMPSenderPktInfoSingleSocketReuse(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		rxFd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		if err != nil {
			skipIfNoRawICMPCap(t, err)
			t.Fatalf("open IPv4 raw rx socket: %v", err)
		}
		defer unix.Close(rxFd)
		_ = unix.SetsockoptTimeval(rxFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})

		sender := &icmpRawSender{}
		defer sender.close()

		client := netip.MustParseAddrPort("127.0.0.1:51234")
		payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08}
		dests := []netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.77:443"),
			netip.MustParseAddrPort("203.0.113.88:443"),
			netip.MustParseAddrPort("198.51.100.77:8443"),
		}

		var firstFd int
		buf := make([]byte, 512)
		for idx, dest := range dests {
			msg := buildIPv4ICMPAdminProhibited(client, dest, payload)
			if err := sender.sendMessage(msg, client, dest, 0); err != nil {
				skipIfNoRawICMPCap(t, err)
				t.Fatalf("sendMessage[%d] (%v): %v", idx, dest, err)
			}
			sender.mu.Lock()
			gotFd := sender.fd
			fallback := sender.fallbackBind
			sender.mu.Unlock()
			if fallback {
				t.Fatalf("sendMessage[%d] unexpectedly fell back to bind-per-dest on Linux IPv4", idx)
			}
			if idx == 0 {
				firstFd = gotFd
			} else if gotFd != firstFd {
				t.Fatalf("sendMessage[%d] reopened socket: fd=%d, want reused fd=%d", idx, gotFd, firstFd)
			}

			// Drain until we see our spoofed source address (loopback may carry
			// unrelated ICMP traffic from other processes).
			matched := false
			for range 16 {
				n, _, rerr := unix.Recvfrom(rxFd, buf, 0)
				if rerr != nil {
					t.Fatalf("Recvfrom[%d] waiting for %v: %v", idx, dest.Addr(), rerr)
				}
				if n < 28 {
					continue
				}
				ihl := int(buf[0]&0x0f) * 4
				if n < ihl+8 {
					continue
				}
				srcIP := netip.AddrFrom4([4]byte{buf[12], buf[13], buf[14], buf[15]})
				if srcIP != dest.Addr() {
					continue
				}
				if buf[ihl] != icmp4DestUnreach || buf[ihl+1] != icmp4CommAdministrativelyProhib {
					t.Fatalf("received ICMPv4 type/code = %d/%d, want %d/%d",
						buf[ihl], buf[ihl+1], icmp4DestUnreach, icmp4CommAdministrativelyProhib)
				}
				if sum := internetChecksum16(buf[ihl:n]); sum != 0 {
					t.Fatalf("received ICMPv4 checksum verification = %#x, want 0", sum)
				}
				matched = true
				break
			}
			if !matched {
				t.Fatalf("did not receive spoofed IPv4 ICMP packet from %v", dest.Addr())
			}
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		rxFd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
		if err != nil {
			skipIfNoRawICMPCap(t, err)
			t.Fatalf("open IPv6 raw rx socket: %v", err)
		}
		defer unix.Close(rxFd)
		_ = unix.SetsockoptTimeval(rxFd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})

		sender := &icmpRawSender{inet6: true}
		defer sender.close()

		client := netip.MustParseAddrPort("[::1]:51234")
		payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08}
		dests := []netip.AddrPort{
			netip.MustParseAddrPort("[2001:db8::77]:443"),
			netip.MustParseAddrPort("[2001:db8::88]:443"),
			netip.MustParseAddrPort("[2001:db8::77]:8443"),
		}

		var firstFd int
		buf := make([]byte, 512)
		for idx, dest := range dests {
			msg := buildIPv6ICMPAdminProhibited(client, dest, payload)
			if err := sender.sendMessage(msg, client, dest, 0); err != nil {
				skipIfNoRawICMPCap(t, err)
				t.Fatalf("sendMessage[%d] (%v): %v", idx, dest, err)
			}
			sender.mu.Lock()
			gotFd := sender.fd
			fallback := sender.fallbackBind
			sender.mu.Unlock()
			if fallback {
				t.Fatalf("sendMessage[%d] unexpectedly fell back to bind-per-dest on Linux IPv6", idx)
			}
			if idx == 0 {
				firstFd = gotFd
			} else if gotFd != firstFd {
				t.Fatalf("sendMessage[%d] reopened socket: fd=%d, want reused fd=%d", idx, gotFd, firstFd)
			}

			matched := false
			for range 16 {
				n, from, rerr := unix.Recvfrom(rxFd, buf, 0)
				if rerr != nil {
					t.Fatalf("Recvfrom[%d] waiting for %v: %v", idx, dest.Addr(), rerr)
				}
				sa6, ok := from.(*unix.SockaddrInet6)
				if !ok || n < 8 {
					continue
				}
				srcIP := netip.AddrFrom16(sa6.Addr)
				if srcIP != dest.Addr() {
					continue
				}
				if buf[0] != icmp6DestUnreach || buf[1] != icmp6CommAdministrativelyProhib {
					t.Fatalf("received ICMPv6 type/code = %d/%d, want %d/%d",
						buf[0], buf[1], icmp6DestUnreach, icmp6CommAdministrativelyProhib)
				}
				if sum := icmp6Checksum(srcIP, client.Addr(), buf[:n]); sum != 0 {
					t.Fatalf("received ICMPv6 checksum verification = %#x, want 0", sum)
				}
				matched = true
				break
			}
			if !matched {
				t.Fatalf("did not receive spoofed IPv6 ICMP packet from %v", dest.Addr())
			}
		}
	})

	t.Run("FallbackBindPath", func(t *testing.T) {
		sender := &icmpRawSender{fallbackBind: true}
		defer sender.close()

		client := netip.MustParseAddrPort("127.0.0.1:51234")
		dest1 := netip.MustParseAddrPort("198.51.100.91:443")
		dest2 := netip.MustParseAddrPort("203.0.113.92:443")
		payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08}

		if err := sender.sendMessage(buildIPv4ICMPAdminProhibited(client, dest1, payload), client, dest1, 0); err != nil {
			skipIfNoRawICMPCap(t, err)
			t.Fatalf("fallback send 1: %v", err)
		}
		if err := sender.sendMessage(buildIPv4ICMPAdminProhibited(client, dest2, payload), client, dest2, 0); err != nil {
			t.Fatalf("fallback send 2: %v", err)
		}
	})
}

func BenchmarkICMPSenderAlternatingDest(b *testing.B) {
	payload := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08}

	b.Run("IPv4_PktInfoReuse", func(b *testing.B) {
		sender := &icmpRawSender{}
		defer sender.close()
		client := netip.MustParseAddrPort("127.0.0.1:51234")
		dests := [2]netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.77:443"),
			netip.MustParseAddrPort("203.0.113.88:443"),
		}
		msgs := [2][]byte{
			buildIPv4ICMPAdminProhibited(client, dests[0], payload),
			buildIPv4ICMPAdminProhibited(client, dests[1], payload),
		}
		if err := sender.sendMessage(msgs[0], client, dests[0], 0); err != nil {
			skipIfNoRawICMPCap(b, err)
			b.Fatalf("warmup: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			k := i & 1
			if err := sender.sendMessage(msgs[k], client, dests[k], 0); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("IPv4_LegacyBindPerDest", func(b *testing.B) {
		sender := &icmpRawSender{fallbackBind: true}
		defer sender.close()
		client := netip.MustParseAddrPort("127.0.0.1:51234")
		dests := [2]netip.AddrPort{
			netip.MustParseAddrPort("198.51.100.77:443"),
			netip.MustParseAddrPort("203.0.113.88:443"),
		}
		msgs := [2][]byte{
			buildIPv4ICMPAdminProhibited(client, dests[0], payload),
			buildIPv4ICMPAdminProhibited(client, dests[1], payload),
		}
		if err := sender.sendMessage(msgs[0], client, dests[0], 0); err != nil {
			skipIfNoRawICMPCap(b, err)
			b.Fatalf("warmup: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			k := i & 1
			if err := sender.sendMessage(msgs[k], client, dests[k], 0); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("IPv6_PktInfoReuse", func(b *testing.B) {
		sender := &icmpRawSender{inet6: true}
		defer sender.close()
		client := netip.MustParseAddrPort("[::1]:51234")
		dests := [2]netip.AddrPort{
			netip.MustParseAddrPort("[2001:db8::77]:443"),
			netip.MustParseAddrPort("[2001:db8::88]:443"),
		}
		msgs := [2][]byte{
			buildIPv6ICMPAdminProhibited(client, dests[0], payload),
			buildIPv6ICMPAdminProhibited(client, dests[1], payload),
		}
		if err := sender.sendMessage(msgs[0], client, dests[0], 0); err != nil {
			skipIfNoRawICMPCap(b, err)
			b.Fatalf("warmup: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			k := i & 1
			if err := sender.sendMessage(msgs[k], client, dests[k], 0); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("IPv6_LegacyBindPerDest", func(b *testing.B) {
		sender := &icmpRawSender{inet6: true, fallbackBind: true}
		defer sender.close()
		client := netip.MustParseAddrPort("[::1]:51234")
		dests := [2]netip.AddrPort{
			netip.MustParseAddrPort("[2001:db8::77]:443"),
			netip.MustParseAddrPort("[2001:db8::88]:443"),
		}
		msgs := [2][]byte{
			buildIPv6ICMPAdminProhibited(client, dests[0], payload),
			buildIPv6ICMPAdminProhibited(client, dests[1], payload),
		}
		if err := sender.sendMessage(msgs[0], client, dests[0], 0); err != nil {
			skipIfNoRawICMPCap(b, err)
			b.Fatalf("warmup: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; b.Loop(); i++ {
			k := i & 1
			if err := sender.sendMessage(msgs[k], client, dests[k], 0); err != nil {
				b.Fatal(err)
			}
		}
	})
}
