//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

type icmpRawSender struct {
	mu           sync.Mutex
	fd           int
	open         bool
	inet6        bool
	fallbackBind bool
	bound        netip.Addr
	mark         uint32
	dst4         unix.SockaddrInet4
	dst6         unix.SockaddrInet6
	oobWords     [8]uint64
}

var (
	icmp4AdminSender = icmpRawSender{}
	icmp6AdminSender = icmpRawSender{inet6: true}
)

func sendICMPAdminProhibited(udpPayload []byte, client, dest netip.AddrPort, soMark uint32) error {
	if !client.IsValid() || !dest.IsValid() {
		return fmt.Errorf("invalid addr: client=%v dest=%v", client, dest)
	}
	clientAddr := client.Addr().Unmap()
	destAddr := dest.Addr().Unmap()
	if clientAddr.Is4() && destAddr.Is4() {
		c := netip.AddrPortFrom(clientAddr, client.Port())
		d := netip.AddrPortFrom(destAddr, dest.Port())
		return icmp4AdminSender.sendMessage(buildIPv4ICMPAdminProhibited(c, d, udpPayload), c, d, soMark)
	}
	if clientAddr.Is6() && destAddr.Is6() {
		c := netip.AddrPortFrom(clientAddr, client.Port())
		d := netip.AddrPortFrom(destAddr, dest.Port())
		return icmp6AdminSender.sendMessage(buildIPv6ICMPAdminProhibited(c, d, udpPayload), c, d, soMark)
	}
	return fmt.Errorf("icmp admin-prohibited requires same address family: client=%v dest=%v", client, dest)
}

func sendICMPPacketTooBig(udpPayload []byte, client, dest netip.AddrPort, nextHopMTU uint32, soMark uint32) error {
	if !client.IsValid() || !dest.IsValid() {
		return fmt.Errorf("invalid addr: client=%v dest=%v", client, dest)
	}
	clientAddr := client.Addr().Unmap()
	destAddr := dest.Addr().Unmap()
	if clientAddr.Is4() && destAddr.Is4() {
		c := netip.AddrPortFrom(clientAddr, client.Port())
		d := netip.AddrPortFrom(destAddr, dest.Port())
		return icmp4AdminSender.sendMessage(buildIPv4ICMPFragNeeded(c, d, udpPayload, uint16(nextHopMTU)), c, d, soMark)
	}
	if clientAddr.Is6() && destAddr.Is6() {
		c := netip.AddrPortFrom(clientAddr, client.Port())
		d := netip.AddrPortFrom(destAddr, dest.Port())
		return icmp6AdminSender.sendMessage(buildIPv6ICMPPacketTooBig(c, d, udpPayload, nextHopMTU), c, d, soMark)
	}
	return fmt.Errorf("icmp packet-too-big requires same address family: client=%v dest=%v", client, dest)
}

func (s *icmpRawSender) sendMessage(msg []byte, client, dest netip.AddrPort, soMark uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureLocked(soMark); err != nil {
		return err
	}
	var sa unix.Sockaddr
	if s.inet6 {
		s.dst6 = unix.SockaddrInet6{Addr: client.Addr().As16()}
		sa = &s.dst6
	} else {
		s.dst4 = unix.SockaddrInet4{Addr: client.Addr().As4()}
		sa = &s.dst4
	}
	if !s.fallbackBind {
		oob := buildICMPPktInfoCmsg(s.oobWords[:], s.inet6, dest.Addr())
		err := unix.Sendmsg(s.fd, msg, oob, sa, 0)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EADDRNOTAVAIL) {
			s.fallbackBind = true
			return s.sendBoundLocked(msg, client, dest, sa, soMark)
		}
		if !isTransientICMPSendErr(err) {
			s.resetLocked()
		}
		return fmt.Errorf("send ICMP to %v: %w", client, err)
	}
	return s.sendBoundLocked(msg, client, dest, sa, soMark)
}

func (s *icmpRawSender) sendBoundLocked(msg []byte, client, dest netip.AddrPort, sa unix.Sockaddr, soMark uint32) error {
	if err := s.bindLocked(dest.Addr()); err != nil {
		s.resetLocked()
		if err := s.ensureLocked(soMark); err != nil {
			return err
		}
		if err := s.bindLocked(dest.Addr()); err != nil {
			return err
		}
	}
	if err := unix.Sendto(s.fd, msg, 0, sa); err != nil {
		if !isTransientICMPSendErr(err) {
			s.resetLocked()
		}
		return fmt.Errorf("send ICMP to %v: %w", client, err)
	}
	return nil
}

func isTransientICMPSendErr(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) ||
		errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.EAGAIN) ||
		errors.Is(err, unix.ENOBUFS)
}

// buildICMPPktInfoCmsg encodes an IP_PKTINFO or IPV6_PKTINFO control message
// into caller-supplied 8-byte-aligned backing storage so Sendmsg can spoof
// per-packet source addresses on a single unbound IP_TRANSPARENT raw socket.
func buildICMPPktInfoCmsg(words []uint64, inet6 bool, src netip.Addr) []byte {
	dataOff := unix.CmsgLen(0)
	if inet6 {
		var info unix.Inet6Pktinfo
		info.Addr = src.As16()
		infoLen := int(unsafe.Sizeof(info))
		space := unix.CmsgSpace(infoLen)
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), space)
		clear(buf)
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
		hdr.Level = unix.IPPROTO_IPV6
		hdr.Type = unix.IPV6_PKTINFO
		hdr.SetLen(unix.CmsgLen(infoLen))
		*(*unix.Inet6Pktinfo)(unsafe.Pointer(&buf[dataOff])) = info
		return buf
	}
	var info unix.Inet4Pktinfo
	info.Spec_dst = src.As4()
	infoLen := int(unsafe.Sizeof(info))
	space := unix.CmsgSpace(infoLen)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), space)
	clear(buf)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = unix.IPPROTO_IP
	hdr.Type = unix.IP_PKTINFO
	hdr.SetLen(unix.CmsgLen(infoLen))
	*(*unix.Inet4Pktinfo)(unsafe.Pointer(&buf[dataOff])) = info
	return buf
}

func (s *icmpRawSender) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetLocked()
}

func (s *icmpRawSender) ensureLocked(soMark uint32) error {
	if s.open {
		if s.mark != soMark {
			if err := unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_MARK, int(soMark)); err != nil {
				s.resetLocked()
				return fmt.Errorf("set SO_MARK on ICMP socket: %w", err)
			}
			s.mark = soMark
		}
		return nil
	}
	domain := unix.AF_INET
	proto := unix.IPPROTO_ICMP
	if s.inet6 {
		domain = unix.AF_INET6
		proto = unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(domain, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return fmt.Errorf("create raw ICMP socket: %w", err)
	}
	if s.inet6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("enable IPV6_TRANSPARENT on ICMPv6 socket: %w", err)
		}
	} else if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TRANSPARENT, 1); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("enable IP_TRANSPARENT on ICMPv4 socket: %w", err)
	}
	if soMark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(soMark)); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("set SO_MARK on ICMP socket: %w", err)
		}
	}
	s.fd = fd
	s.open = true
	s.mark = soMark
	s.bound = netip.Addr{}
	return nil
}

func (s *icmpRawSender) bindLocked(addr netip.Addr) error {
	if s.bound.IsValid() && s.bound == addr {
		return nil
	}
	if s.inet6 {
		var bindAddr unix.SockaddrInet6
		ip := addr.As16()
		copy(bindAddr.Addr[:], ip[:])
		if err := unix.Bind(s.fd, &bindAddr); err != nil {
			return fmt.Errorf("bind ICMPv6 socket to %v: %w", addr, err)
		}
	} else {
		var bindAddr unix.SockaddrInet4
		ip := addr.As4()
		copy(bindAddr.Addr[:], ip[:])
		if err := unix.Bind(s.fd, &bindAddr); err != nil {
			return fmt.Errorf("bind ICMPv4 socket to %v: %w", addr, err)
		}
	}
	s.bound = addr
	return nil
}

func (s *icmpRawSender) resetLocked() {
	if s.open {
		_ = unix.Close(s.fd)
	}
	s.fd = 0
	s.open = false
	s.bound = netip.Addr{}
	s.mark = 0
}
