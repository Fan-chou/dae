//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"errors"
	"syscall"
)

// Never silently downgrade a transparent listener to an ordinary socket.
func TproxyControl(syscall.RawConn) error { return errors.ErrUnsupported }

func UDPTproxyControl(syscall.RawConn) error { return errors.ErrUnsupported }

func TransparentControl(syscall.RawConn) error { return errors.ErrUnsupported }
