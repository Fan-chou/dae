//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package internal

import (
	"fmt"

	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

func detectKernelVersion() (Version, error) {
	return detectKernelVersionWith(features.LinuxVersionCode, kernelRelease)
}

// detectKernelVersionWith prefers cilium/ebpf's vDSO LINUX_VERSION_CODE probe
// (which handles 32-bit and 64-bit auxv) and falls back to uname(2) when
// /proc/self/mem or vDSO notes are unreadable (e.g. non-dumpable processes with
// file capabilities).
func detectKernelVersionWith(
	probeCode func() (uint32, error),
	readRelease func() (string, error),
) (Version, error) {
	code, vdsoErr := probeCode()
	if vdsoErr == nil {
		return NewVersionFromCode(code), nil
	}
	release, unameErr := readRelease()
	if unameErr != nil {
		return Version{}, fmt.Errorf("%w; %v", vdsoErr, unameErr)
	}
	v, parseErr := NewVersion(release)
	if parseErr != nil {
		return Version{}, fmt.Errorf("%w; %v", vdsoErr, parseErr)
	}
	return v, nil
}

func kernelRelease() (string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(uts.Release[:]), nil
}
