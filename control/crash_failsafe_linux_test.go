//go:build linux && !dae_stub_ebpf

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func TestCrashFailsafeTriggersOnSIGKILL(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root privileges to attach sched_process_exit tracepoint")
	}

	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for name := range spec.Programs {
		if name != "tproxy_sched_process_exit" {
			delete(spec.Programs, name)
		}
	}
	for name, m := range spec.Maps {
		if name != "crash_failsafe_map" && name[0] != '.' {
			delete(spec.Maps, name)
			continue
		}
		m.Pinning = ebpf.PinNone
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(cmd.Process.Pid)

	state := bpfCrashFailsafeState{
		ActiveTgid: pid,
		Policy:     crashFailsafeDirect,
		Armed:      1,
		Triggered:  0,
	}
	if err := coll.Maps["crash_failsafe_map"].Update(uint32(0), state, ebpf.UpdateAny); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}

	tp, err := link.Tracepoint("sched", "sched_process_exit", coll.Programs["tproxy_sched_process_exit"], nil)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	defer tp.Close()

	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		_ = cmd.Wait()
		t.Fatal(err)
	}
	_ = cmd.Wait()

	var got bpfCrashFailsafeState
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := coll.Maps["crash_failsafe_map"].Lookup(uint32(0), &got); err != nil {
			t.Fatal(err)
		}
		if got.Triggered == 1 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Triggered != 1 {
		t.Fatalf("crash_failsafe_map.Triggered = %d after SIGKILL of pid %d, want 1", got.Triggered, pid)
	}
}
