//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package internal

import "errors"

func detectKernelVersion() (Version, error) {
	return Version{}, errors.New("kernel version detection is only supported on Linux")
}
