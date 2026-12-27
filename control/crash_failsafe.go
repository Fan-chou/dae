/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

const (
	crashFailsafeDirect uint32 = 0
	crashFailsafeBlock  uint32 = 1
)

func parseCrashFailsafePolicy(policy string) uint32 {
	if strings.EqualFold(strings.TrimSpace(policy), "block") {
		return crashFailsafeBlock
	}
	return crashFailsafeDirect
}

var crashFailsafeHooks sharedBPFHooks

type crashFailsafeCloser struct {
	once    sync.Once
	disarm  func() error
	link    io.Closer
	closeFn func() error
}

func (c *crashFailsafeCloser) Close() error {
	var err error
	c.once.Do(func() {
		if c.disarm != nil {
			_ = c.disarm()
		}
		if c.closeFn != nil {
			err = c.closeFn()
			return
		}
		if c.link != nil {
			err = c.link.Close()
		}
	})
	return err
}

func (c *controlPlaneCore) setCrashFailsafePolicy(policy string) {
	if c == nil {
		return
	}
	c.crashFailsafePolicy.Store(parseCrashFailsafePolicy(policy))
}

func (c *controlPlaneCore) bindCrashFailsafeHook(bpf *bpfObjects) {
	if c == nil || bpf == nil || bpf.CrashFailsafeMap == nil || bpf.TproxySchedProcessExit == nil {
		return
	}
	policy := c.crashFailsafePolicy.Load()
	err := crashFailsafeHooks.acquire(bpf, func() (io.Closer, error) {
		state := bpfCrashFailsafeState{
			ActiveTgid: uint32(os.Getpid()),
			Policy:     policy,
			Armed:      1,
			Triggered:  0,
		}
		if err := bpf.CrashFailsafeMap.Update(uint32(0), state, ebpf.UpdateAny); err != nil {
			return nil, fmt.Errorf("arm crash_failsafe_map: %w", err)
		}
		tp, err := link.Tracepoint("sched", "sched_process_exit", bpf.TproxySchedProcessExit, nil)
		if err != nil {
			_ = bpf.CrashFailsafeMap.Update(uint32(0), bpfCrashFailsafeState{}, ebpf.UpdateAny)
			return nil, fmt.Errorf("attach sched_process_exit tracepoint: %w", err)
		}
		return &crashFailsafeCloser{
			disarm: func() error {
				return bpf.CrashFailsafeMap.Update(uint32(0), bpfCrashFailsafeState{}, ebpf.UpdateAny)
			},
			link: tp,
		}, nil
	})
	if err != nil {
		if c.log != nil {
			c.log.WithError(err).Warn("Crash failsafe tracepoint unavailable; continuing without sched_process_exit guard")
		}
		return
	}
	if c.log != nil {
		mode := "direct"
		if policy == crashFailsafeBlock {
			mode = "block"
		}
		c.log.Infof("Armed sched_process_exit crash failsafe (policy=%s, tgid=%d)", mode, os.Getpid())
	}
	c.addManagedBpfHookCleanup(func() error { return crashFailsafeHooks.release(bpf) })
}
