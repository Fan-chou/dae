//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"errors"
	"net"
	"syscall"
)

var errECMPFlowLabelUnsupported = errors.New("ecmp: ipv6 flow label unsupported")

func setSocketMark(_ int, _ int) error {
	return nil
}

func setSocketReuseAddr(fd int) error {
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
}

func setSocketLingerZero(fd int) error {
	return syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
}

func probeTCPWithFlowLabel(_ context.Context, _ TargetKey, _ Candidate, _ uint32) (net.Conn, error) {
	return nil, errECMPFlowLabelUnsupported
}

func isBindConflictErr(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL)
}
