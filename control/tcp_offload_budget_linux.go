//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	// tcpOffloadMaxPeerBacklog bounds per-direction uncharged retry-queue
	// backlog (bpf-next 2025-04 series issue #4). Hosts above 1536 MiB RAM use
	// 32 MiB (down from 64 MiB); low-RAM hosts use 4 MiB (down from 16 MiB).
	tcpOffloadMaxPeerBacklog         = 32 << 20
	tcpOffloadLowMemMaxPeerBacklog   = 4 << 20
	tcpOffloadLowMemHostRAMThreshold = 1536 << 20

	tcpOffloadLowMemGlobalBudget    = 24 << 20
	tcpOffloadNormalMinGlobalBudget = 64 << 20
	tcpOffloadNormalMaxGlobalBudget = 256 << 20

	tcpOffloadLowMemAvailFloor    = 150 << 20
	tcpOffloadLowMemAvailRecover  = 192 << 20
	tcpOffloadNormalMemAvailFloor = 256 << 20
	tcpOffloadMemRecoverHysteresis = 64 << 20

	tcpOffloadActiveBacklogPollInterval = 25 * time.Millisecond
	tcpOffloadFastPollBacklogThreshold  = 256 << 10
	tcpOffloadMemPressureBacklogFloor   = 64 << 10
	// Strictly larger than tcpOffloadEpollWaitCap (1s) so sleeping sessions
	// fold their backlog into go_global_backlog before the BPF burst slot rolls.
	tcpOffloadCtrlEpochInterval = 1100 * time.Millisecond
	tcpOffloadCtrlSyncMinDelta  = 256 << 10
	tcpOffloadCtrlSyncMinWait   = 50 * time.Millisecond
	tcpOffloadMemCheckInterval  = 500 * time.Millisecond

	// Mirror constants in control/kern/tproxy.c.
	tcpOffloadPauseNone      uint8 = 0
	tcpOffloadPauseGo        uint8 = 1
	tcpOffloadPauseBPFFlow   uint8 = 2
	tcpOffloadPauseBPFGlobal uint8 = 3
	tcpOffloadPauseBPFMem    uint8 = 4

	// Internal Go-initiated fuse attribution codes.
	tcpOffloadFuseReasonGoFlow   uint8 = 10
	tcpOffloadFuseReasonGoGlobal uint8 = 11
	tcpOffloadFuseReasonGoMem    uint8 = 12

	tcpOffloadCtrlFlagGlobalBudget uint64 = 1 << 0
	tcpOffloadCtrlFlagMemPressure  uint64 = 1 << 1
)

type tcpOffloadPolicy struct {
	PerFlowCap      uint64
	GlobalBudget    uint64
	MemAvailFloor   uint64
	MemAvailRecover uint64
}

func tcpOffloadPolicyForRAM(totalRAM uint64) tcpOffloadPolicy {
	if totalRAM > 0 && totalRAM <= tcpOffloadLowMemHostRAMThreshold {
		return tcpOffloadPolicy{
			PerFlowCap:      tcpOffloadLowMemMaxPeerBacklog,
			GlobalBudget:    tcpOffloadLowMemGlobalBudget,
			MemAvailFloor:   tcpOffloadLowMemAvailFloor,
			MemAvailRecover: tcpOffloadLowMemAvailRecover,
		}
	}
	globalBudget := uint64(tcpOffloadNormalMinGlobalBudget)
	if totalRAM > 0 {
		globalBudget = min(max(totalRAM/32, tcpOffloadNormalMinGlobalBudget), tcpOffloadNormalMaxGlobalBudget)
	}
	memFloor := uint64(tcpOffloadNormalMemAvailFloor)
	if totalRAM > 0 && totalRAM/10 < memFloor {
		memFloor = totalRAM / 10
	}
	return tcpOffloadPolicy{
		PerFlowCap:      tcpOffloadMaxPeerBacklog,
		GlobalBudget:    globalBudget,
		MemAvailFloor:   memFloor,
		MemAvailRecover: memFloor + tcpOffloadMemRecoverHysteresis,
	}
}

func tcpOffloadMaxPeerBacklogForRAM(totalRAM uint64) uint64 {
	return tcpOffloadPolicyForRAM(totalRAM).PerFlowCap
}

func parseMemAvailableBytes(data []byte) (uint64, bool) {
	prefix := []byte("MemAvailable:")
	for len(data) > 0 {
		line := data
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			line = data[:idx]
			data = data[idx+1:]
		} else {
			data = nil
		}
		if !bytes.HasPrefix(line, prefix) {
			continue
		}
		rest := line[len(prefix):]
		i := 0
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
			i++
		}
		if i >= len(rest) || rest[i] < '0' || rest[i] > '9' {
			return 0, false
		}
		var kb uint64
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			d := uint64(rest[i] - '0')
			if kb > (^uint64(0)-d)/10 {
				return 0, false
			}
			kb = kb*10 + d
			i++
		}
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
			i++
		}
		if i+2 <= len(rest) && rest[i] == 'k' && rest[i+1] == 'B' {
			if kb > (^uint64(0))/1024 {
				return 0, false
			}
			return kb * 1024, true
		}
		return 0, false
	}
	return 0, false
}

func readProcMemAvailable() (uint64, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	var buf [4096]byte
	n, err := f.Read(buf[:])
	if n <= 0 && err != nil {
		return 0, err
	}
	avail, ok := parseMemAvailableBytes(buf[:n])
	if !ok {
		return 0, os.ErrNotExist
	}
	return avail, nil
}

type tcpOffloadCoordinator struct {
	policy           tcpOffloadPolicy
	readMemAvailable func() (uint64, error)

	globalBacklog  atomic.Int64
	activeSessions atomic.Int64
	memPressure    atomic.Bool

	mu                sync.Mutex
	lastMemCheck      time.Time
	goEpoch           uint64
	lastEpochAdvance  time.Time
	lastCtrlSync      time.Time
	lastSyncedBacklog uint64
	lastSyncedFlags   uint64
	lastSyncedEpoch   uint64
	ctrlInitDone      bool
}

func newTCPOffloadCoordinator(policy tcpOffloadPolicy, readMemFn func() (uint64, error)) *tcpOffloadCoordinator {
	if readMemFn == nil {
		readMemFn = readProcMemAvailable
	}
	return &tcpOffloadCoordinator{
		policy:           policy,
		readMemAvailable: readMemFn,
	}
}

var (
	defaultTCPOffloadCoordinatorOnce sync.Once
	defaultTCPOffloadCoordinatorPtr  atomic.Pointer[tcpOffloadCoordinator]
)

func getDefaultTCPOffloadCoordinator() *tcpOffloadCoordinator {
	defaultTCPOffloadCoordinatorOnce.Do(func() {
		var totalRAM uint64
		var si unix.Sysinfo_t
		if err := unix.Sysinfo(&si); err == nil && si.Totalram > 0 {
			unit := uint64(si.Unit)
			if unit == 0 {
				unit = 1
			}
			totalRAM = uint64(si.Totalram) * unit
		}
		defaultTCPOffloadCoordinatorPtr.Store(newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(totalRAM), readProcMemAvailable))
	})
	return defaultTCPOffloadCoordinatorPtr.Load()
}

func tcpOffloadEffectiveMaxPeerBacklog() uint64 {
	return getDefaultTCPOffloadCoordinator().policy.PerFlowCap
}

func init() {
	tcpOffloadCoordinatorStatsFunc = func() map[string]any {
		c := defaultTCPOffloadCoordinatorPtr.Load()
		if c == nil {
			return nil
		}
		c.mu.Lock()
		epoch := c.goEpoch
		c.mu.Unlock()
		return map[string]any{
			"per_flow_cap":      c.policy.PerFlowCap,
			"global_budget":     c.policy.GlobalBudget,
			"mem_avail_floor":   c.policy.MemAvailFloor,
			"mem_avail_recover": c.policy.MemAvailRecover,
			"global_backlog":    max(int64(0), c.globalBacklog.Load()),
			"mem_pressure":      c.memPressure.Load(),
			"go_epoch":          epoch,
		}
	}
}

func (c *tcpOffloadCoordinator) refreshMemPressure(now time.Time) bool {
	if c.policy.MemAvailFloor == 0 || c.readMemAvailable == nil {
		return c.memPressure.Load()
	}
	c.mu.Lock()
	if !c.lastMemCheck.IsZero() && now.Sub(c.lastMemCheck) < tcpOffloadMemCheckInterval {
		c.mu.Unlock()
		return c.memPressure.Load()
	}
	c.lastMemCheck = now
	c.mu.Unlock()

	avail, err := c.readMemAvailable()
	if err != nil {
		return c.memPressure.Load()
	}
	if avail < c.policy.MemAvailFloor {
		c.memPressure.Store(true)
	} else if avail >= c.policy.MemAvailRecover {
		c.memPressure.Store(false)
	}
	return c.memPressure.Load()
}

func (c *tcpOffloadCoordinator) underPressure() bool {
	if c.memPressure.Load() {
		return true
	}
	bl := c.globalBacklog.Load()
	return c.policy.GlobalBudget > 0 && bl > 0 && uint64(bl) >= c.policy.GlobalBudget
}

func (c *tcpOffloadCoordinator) allowAdmission(ctrlMap *ebpf.Map) (bool, string) {
	if c.refreshMemPressure(time.Now()) {
		c.syncCtrl(ctrlMap, false)
		tcpOffloadAdmissionRejectMem.Add(1)
		return false, "low available memory"
	}
	if c.policy.GlobalBudget > 0 {
		bl := c.globalBacklog.Load()
		if bl > 0 && uint64(bl) >= c.policy.GlobalBudget {
			c.syncCtrl(ctrlMap, false)
			tcpOffloadAdmissionRejectBudget.Add(1)
			return false, "global backlog budget exceeded"
		}
	}
	return true, ""
}

func (c *tcpOffloadCoordinator) updateSessionBacklog(prev, cur uint64) uint64 {
	if prev == cur {
		bl := c.globalBacklog.Load()
		if bl <= 0 {
			return 0
		}
		return uint64(bl)
	}
	delta := int64(cur) - int64(prev)
	for {
		old := c.globalBacklog.Load()
		next := old + delta
		if next < 0 {
			next = 0
		}
		if c.globalBacklog.CompareAndSwap(old, next) {
			return uint64(next)
		}
	}
}

func (c *tcpOffloadCoordinator) sessionStart() {
	c.activeSessions.Add(1)
}

func (c *tcpOffloadCoordinator) sessionEnd(prevBacklog uint64, ctrlMap *ebpf.Map) {
	if prevBacklog > 0 {
		c.updateSessionBacklog(prevBacklog, 0)
	}
	if c.activeSessions.Add(-1) == 0 {
		c.mu.Lock()
		c.goEpoch++
		c.lastEpochAdvance = time.Now()
		c.mu.Unlock()
		c.syncCtrl(ctrlMap, false)
	}
}

func (c *tcpOffloadCoordinator) syncCtrl(ctrlMap *ebpf.Map, force bool) {
	if ctrlMap == nil {
		return
	}
	now := time.Now()
	blRaw := c.globalBacklog.Load()
	var bl uint64
	if blRaw > 0 {
		bl = uint64(blRaw)
	}
	var flags uint64
	if c.policy.GlobalBudget > 0 && bl >= c.policy.GlobalBudget {
		flags |= tcpOffloadCtrlFlagGlobalBudget
	}
	if c.memPressure.Load() {
		flags |= tcpOffloadCtrlFlagMemPressure
	}

	c.mu.Lock()
	if c.lastEpochAdvance.IsZero() {
		c.lastEpochAdvance = now
	} else if now.Sub(c.lastEpochAdvance) >= tcpOffloadCtrlEpochInterval {
		c.goEpoch++
		c.lastEpochAdvance = now
	}
	epoch := c.goEpoch
	epochChanged := epoch != c.lastSyncedEpoch

	var diff uint64
	if bl >= c.lastSyncedBacklog {
		diff = bl - c.lastSyncedBacklog
	} else {
		diff = c.lastSyncedBacklog - bl
	}

	shouldWrite := force ||
		!c.ctrlInitDone ||
		flags != c.lastSyncedFlags ||
		epochChanged ||
		diff >= tcpOffloadCtrlSyncMinDelta ||
		(bl > 0 && now.Sub(c.lastCtrlSync) >= tcpOffloadCtrlSyncMinWait)
	if !shouldWrite {
		c.mu.Unlock()
		return
	}
	val := bpfTcpOffloadCtrlVal{
		GlobalBudget:    c.policy.GlobalBudget,
		GoGlobalBacklog: bl,
		GoEpoch:         epoch,
		PauseFlags:      flags,
	}
	c.lastCtrlSync = now
	c.lastSyncedBacklog = bl
	c.lastSyncedFlags = flags
	c.lastSyncedEpoch = epoch
	c.ctrlInitDone = true
	c.mu.Unlock()

	key := uint32(0)
	_ = ctrlMap.Update(&key, &val, ebpf.UpdateAny)
}

func recordTCPOffloadFuseReason(reason uint8) {
	switch reason {
	case tcpOffloadPauseBPFFlow:
		tcpOffloadFuseBPFFlow.Add(1)
	case tcpOffloadPauseBPFGlobal:
		tcpOffloadFuseBPFGlobal.Add(1)
	case tcpOffloadPauseBPFMem:
		tcpOffloadFuseBPFMem.Add(1)
	case tcpOffloadFuseReasonGoGlobal:
		tcpOffloadFuseGoGlobal.Add(1)
	case tcpOffloadFuseReasonGoMem:
		tcpOffloadFuseGoMem.Add(1)
	default:
		tcpOffloadFuseGoFlow.Add(1)
	}
}
