//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package internal

import (
	"errors"
	"testing"
)

func TestDetectKernelVersionWithFallback(t *testing.T) {
	got, err := detectKernelVersionWith(
		func() (uint32, error) { return (Version{7, 2, 11}).Kernel(), nil },
		func() (string, error) { return "", errors.New("should not call uname when vDSO succeeds") },
	)
	if err != nil {
		t.Fatalf("vDSO path failed: %v", err)
	}
	if got != (Version{7, 2, 11}) {
		t.Fatalf("vDSO version = %v, want v7.2.11", got)
	}

	// Simulate non-dumpable / setcap process where /proc/self/mem returns EACCES.
	got, err = detectKernelVersionWith(
		func() (uint32, error) { return 0, errors.New("opening mem: permission denied") },
		func() (string, error) { return "6.12.94-openwrt", nil },
	)
	if err != nil {
		t.Fatalf("uname fallback failed: %v", err)
	}
	if got != (Version{6, 12, 94}) {
		t.Fatalf("fallback version = %v, want v6.12.94", got)
	}

	if _, err := detectKernelVersionWith(
		func() (uint32, error) { return 0, errors.New("vdso failed") },
		func() (string, error) { return "", errors.New("uname failed") },
	); err == nil {
		t.Fatal("expected error when both vDSO and uname fail")
	}
}

func TestKernelVersionOnLiveLinux(t *testing.T) {
	v, err := KernelVersion()
	if err != nil {
		t.Fatalf("KernelVersion(): %v", err)
	}
	if v.Unspecified() {
		t.Fatalf("KernelVersion() returned unspecified version %v", v)
	}
}
