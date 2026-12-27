//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	"github.com/daeuniverse/outbound/protocol/direct"
	"golang.org/x/sys/unix"
)

var errECMPFlowLabelUnsupported = errors.New("ecmp: ipv6 flow label unsupported")

func setSocketMark(fd int, mark int) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark)
}

func setSocketReuseAddr(fd int) error {
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
}

func setSocketLingerZero(fd int) error {
	return unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
}

func probeTCPWithFlowLabel(ctx context.Context, key TargetKey, cand Candidate, mark uint32) (net.Conn, error) {
	dd := direct.NewDirectDialerLaddr(key.SrcIP.Unmap(), direct.Option{})
	hintCtx := direct.WithLocalDialHint(ctx, direct.LocalDialHint{
		LocalAddrPort: netip.AddrPortFrom(key.SrcIP.Unmap(), cand.Port),
		IPv6FlowLabel: cand.FlowLabel,
	})
	dst := net.JoinHostPort(key.DstIP.Unmap().String(), strconv.Itoa(int(key.DstPort)))
	conn, err := dd.DialContext(hintCtx, commonMagicNetwork(key.Proto, mark), dst)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
		return tc, nil
	}
	if nc, ok := conn.(net.Conn); ok {
		return nc, nil
	}
	_ = conn.Close()
	return nil, errECMPFlowLabelUnsupported
}

func isBindConflictErr(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
