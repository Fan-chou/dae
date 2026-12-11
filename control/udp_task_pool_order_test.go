/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The UDP task pool is the single ordered ingress path. These tests pin the
// properties that were lost when the dispatcher behavioural suite was pruned:
// per-flow FIFO across the channel-to-overflow transition, cross-flow
// independence, panic isolation inside a convoy, and closed-pool rejection.

// orderRecorder captures per-flow execution order under a mutex.
type orderRecorder struct {
	mu   sync.Mutex
	seen []int
}

func (r *orderRecorder) record(index int) {
	r.mu.Lock()
	r.seen = append(r.seen, index)
	r.mu.Unlock()
}

func (r *orderRecorder) snapshot() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.seen...)
}

// waitForCount blocks until the recorder has observed want entries.
func (r *orderRecorder) waitForCount(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.mu.Lock()
		got := len(r.seen)
		r.mu.Unlock()
		if got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded %d of %d tasks before timeout", got, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func udpTaskPoolTestKey() UdpFlowKey {
	return NewUdpFlowKey(
		netip.MustParseAddrPort("198.51.100.10:40000"),
		netip.MustParseAddrPort("203.0.113.1:27015"),
	)
}

func udpTaskPoolSecondTestKey() UdpFlowKey {
	return NewUdpFlowKey(
		netip.MustParseAddrPort("198.51.100.11:40001"),
		netip.MustParseAddrPort("203.0.113.2:27016"),
	)
}

// TestUdpTaskPoolPreservesPerFlowOrderAcrossOverflow submits more tasks than
// one queue's channel capacity so the queue degrades into overflow mode, then
// asserts submission order equals execution order for the flow.
func TestUdpTaskPoolPreservesPerFlowOrderAcrossOverflow(t *testing.T) {
	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	key := udpTaskPoolTestKey()
	recorder := &orderRecorder{}
	// Stay under the 160-slot cap so this test still checks FIFO across the
	// channel-to-overflow transition rather than drop-oldest.
	total := UdpTaskQueueLength + 16
	started := make(chan struct{})
	hold := make(chan struct{})

	require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
		close(started)
		<-hold
		recorder.record(0)
	})))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("convoy never started the blocking task")
	}
	for i := 1; i < total; i++ {
		index := i
		require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
			recorder.record(index)
		})), "EmitTask rejected task %d below any capacity limit", i)
	}
	close(hold)

	recorder.waitForCount(t, total)
	got := recorder.snapshot()
	require.Len(t, got, total)
	for i := range total {
		require.Equal(t, i, got[i], "task %d executed out of order", i)
	}
}

// TestUdpTaskPoolKeepsFlowsIndependent interleaves submissions across two
// flows and asserts each flow preserves its own FIFO.
func TestUdpTaskPoolKeepsFlowsIndependent(t *testing.T) {
	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	first := &orderRecorder{}
	second := &orderRecorder{}
	total := UdpTaskQueueLength + 16

	for i := range total {
		index := i
		require.True(t, pool.EmitTask(udpTaskPoolTestKey(), udpTaskFunc(func() {
			first.record(index)
		})))
		require.True(t, pool.EmitTask(udpTaskPoolSecondTestKey(), udpTaskFunc(func() {
			second.record(index)
		})))
	}

	first.waitForCount(t, total)
	second.waitForCount(t, total)
	for i := range total {
		require.Equal(t, i, first.snapshot()[i], "first flow task %d out of order", i)
		require.Equal(t, i, second.snapshot()[i], "second flow task %d out of order", i)
	}
}

// TestUdpTaskPoolPanicDoesNotKillConvoy verifies the per-task panic isolation:
// a panicking task is reported and skipped while the convoy keeps executing
// the remaining tasks of the flow in order.
func TestUdpTaskPoolPanicDoesNotKillConvoy(t *testing.T) {
	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	key := udpTaskPoolTestKey()
	recorder := &orderRecorder{}
	total := 16

	for i := range total {
		index := i
		require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
			if index == 5 {
				panic("boom: poisoned task")
			}
			recorder.record(index)
		})))
	}

	recorder.waitForCount(t, total-1)
	got := recorder.snapshot()
	want := make([]int, 0, total-1)
	for i := range total {
		if i != 5 {
			want = append(want, i)
		}
	}
	require.Equal(t, want, got)
}

// TestUdpTaskPoolIdleGCRaceDoesNotDropAcceptedTasks hammers EmitTask right at
// the convoy idle-GC expiry boundary and verifies every accepted task runs
// (none are silently discarded by drainAndRelease).
func TestUdpTaskPoolIdleGCRaceDoesNotDropAcceptedTasks(t *testing.T) {
	origAging := UdpTaskPoolAgingTime
	UdpTaskPoolAgingTime = 200 * time.Microsecond
	t.Cleanup(func() { UdpTaskPoolAgingTime = origAging })

	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	key := udpTaskPoolTestKey()
	var accepted, executed, discarded atomic.Int64

	const iterations = 400
	for range iterations {
		done := make(chan struct{})
		task := &countingUdpTask{
			onRun: func() {
				executed.Add(1)
				close(done)
			},
			onDiscard: func() {
				discarded.Add(1)
				close(done)
			},
		}
		if pool.EmitTask(key, task) {
			accepted.Add(1)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("accepted task neither ran nor discarded")
			}
		}
		// Sleep right around the 200us idle-GC timer to maximize overlap.
		time.Sleep(180 * time.Microsecond)
	}
	require.Equal(t, int64(0), discarded.Load(), "accepted tasks must not be silently discarded on idle GC")
	require.Equal(t, accepted.Load(), executed.Load())
}

type countingUdpTask struct {
	onRun     func()
	onDiscard func()
}

func (c *countingUdpTask) Run()     { c.onRun() }
func (c *countingUdpTask) Discard() { c.onDiscard() }

// TestUdpTaskPoolConcurrentSubmitAndClose hammers the pool from several
// producers while it closes. The contract is termination without deadlock or
// panic; after Close returns, new submissions must be rejected.
func TestUdpTaskPoolConcurrentSubmitAndClose(t *testing.T) {
	pool := NewUdpTaskPool()

	const producers = 8
	perProducer := UdpTaskQueueLength
	var executed atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for p := range producers {
		wg.Add(1)
		go func(producer int) {
			defer wg.Done()
			<-start
			for range perProducer {
				if !pool.EmitTask(udpTaskPoolTestKey(), udpTaskFunc(func() {
					executed.Add(1)
				})) {
					return
				}
			}
		}(p)
	}
	close(start)
	time.Sleep(5 * time.Millisecond)
	pool.Close()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("producers did not settle after Close")
	}

	require.False(t, pool.EmitTask(udpTaskPoolTestKey(), udpTaskFunc(func() {})),
		"EmitTask accepted work after Close")
}

// TestUdpTaskPoolDropOldestKeepsNewestInOrder blocks the convoy on the first
// task, overfills the 160-slot bound, and checks that the oldest queued
// packets are discarded while the newest stay in submission order.
func TestUdpTaskPoolDropOldestKeepsNewestInOrder(t *testing.T) {
	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	key := udpTaskPoolTestKey()
	recorder := &orderRecorder{}
	started := make(chan struct{})
	hold := make(chan struct{})
	queuedCap := UdpTaskQueueLength + UdpTaskOverflowMax
	extra := 10
	last := queuedCap + extra

	droppedBefore := udpIngressDropOldest.Load()
	require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
		close(started)
		<-hold
		recorder.record(0)
	})))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("convoy never started the blocking task")
	}
	for i := 1; i <= last; i++ {
		index := i
		require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
			recorder.record(index)
		})))
	}
	require.Equal(t, uint64(extra), udpIngressDropOldest.Load()-droppedBefore,
		"drop-oldest should discard exactly the overflow")
	close(hold)

	want := make([]int, 0, 1+queuedCap)
	want = append(want, 0)
	for i := extra + 1; i <= last; i++ {
		want = append(want, i)
	}
	recorder.waitForCount(t, len(want))
	require.Equal(t, want, recorder.snapshot())
}

// TestUdpTaskPoolIdleRetirementNoConcurrentOverlapOrReorder stresses idle
// queue retirement against incoming tasks for the same UDP flow key, asserting
// that two convoys never execute concurrently for the same flow and accepted
// tasks always execute in strict FIFO submission order.
func TestUdpTaskPoolIdleRetirementNoConcurrentOverlapOrReorder(t *testing.T) {
	prevAging := UdpTaskPoolAgingTime
	UdpTaskPoolAgingTime = 200 * time.Microsecond
	defer func() { UdpTaskPoolAgingTime = prevAging }()

	pool := NewUdpTaskPool()
	t.Cleanup(func() { pool.Close() })

	key := udpTaskPoolTestKey()
	var (
		inFlight  atomic.Int32
		overlap   atomic.Bool
		reordered atomic.Bool
		lastSeq   atomic.Int64
		completed atomic.Int64
	)
	const total = 1500
	for seq := int64(1); seq <= total; seq++ {
		s := seq
		require.True(t, pool.EmitTask(key, udpTaskFunc(func() {
			if inFlight.Add(1) > 1 {
				overlap.Store(true)
			}
			// Small spin to widen any overlap window if two convoys ever raced.
			runtime.Gosched()
			prev := lastSeq.Swap(s)
			if s <= prev {
				reordered.Store(true)
			}
			inFlight.Add(-1)
			completed.Add(1)
		})))
		if seq%3 == 0 {
			time.Sleep(250 * time.Microsecond)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for completed.Load() < total && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	require.Equal(t, int64(total), completed.Load(), "all emitted tasks must finish")
	require.False(t, overlap.Load(), "old and replacement convoys must never overlap on the same UDP flow")
	require.False(t, reordered.Load(), "tasks for the same UDP flow must never run out of order")
}
