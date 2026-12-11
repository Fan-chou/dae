/*
*  SPDX-License-Identifier: AGPL-3.0-only
*  Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	// UdpTaskQueueLength is the buffer size for each per-flow UDP task queue.
	// QUIC sniff needs at most 3-5 ordered Initial packets; 128 is deliberately
	// chosen as a safe ceiling that is still 25× larger than the typical sniff
	// window but reduces per-flow channel allocation by 32× vs the old 4096.
	UdpTaskQueueLength = 128
	// UdpTaskOverflowMax is extra FIFO slots after the channel fills.
	// Oldest packet is dropped when this is exceeded.
	UdpTaskOverflowMax     = 32
	udpTaskPerFlowMaxBytes = 256 << 10
)

var udpIngressDropOldest atomic.Uint64

var (
	// UdpTaskPoolAgingTime is the idle timeout before a queue is garbage collected.
	// Active flows continuously reset the timer with each packet.
	// 100ms is sufficient for burst traffic while enabling fast memory reclamation.
	UdpTaskPoolAgingTime = 100 * time.Millisecond
)

// UdpTask is the unit of per-flow UDP work. It used to be a plain func
// closure; it is an interface so hot paths can submit pooled owned
// structures (see udpIngressTask) instead of allocating an escaping closure
// per packet. udpTaskFunc keeps func literals usable for tests and benches.
type UdpTask interface {
	Run()
}

// udpTaskDiscarder is implemented by tasks that own resources released by
// Run's defers (pool buffers, admission tickets, the pooled task object).
// Queue teardown must discard those tasks without running them.
type udpTaskDiscarder interface {
	Discard()
}

// discardTask releases the resources a queued-but-never-run task holds.
// Plain func tasks carry nothing and are dropped for GC.
func discardTask(task UdpTask) {
	if d, ok := task.(udpTaskDiscarder); ok {
		d.Discard()
	}
}

// udpTaskFunc adapts a func literal to UdpTask.
type udpTaskFunc func()

func (f udpTaskFunc) Run() { f() }

// UdpTaskQueue makes sure packets with the same UDP flow key are sent in order.
// Field order optimized for memory alignment (Go best practice).
type UdpTaskQueue struct {
	// 8-byte aligned fields first
	p                *UdpTaskPool
	ch               chan UdpTask
	wake             chan struct{}
	done             chan struct{}
	overflow         []UdpTask
	enqueueMu        sync.Mutex
	flowBytes        atomic.Int64
	activeStage      atomic.Int32
	activeEndpoint   atomic.Pointer[UdpEndpoint]
	writeCallStarted atomic.Int64

	// 8-byte fields
	agingTime time.Duration

	// 4-byte fields with padding
	refs atomic.Int32

	// 1-byte fields
	overflowLen  atomic.Int32 // track overflow length for lock-free idle check
	overflowMode bool
	closed       bool        // guarded by enqueueMu
	chReturned   atomic.Bool // guards queueChPool.Put against defensive double cleanup

	key UdpFlowKey
}

func (q *UdpTaskQueue) notifyWake() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *UdpTaskQueue) enqueue(task UdpTask) bool {
	q.enqueueMu.Lock()
	defer q.enqueueMu.Unlock()

	if q.closed {
		return false
	}
	n := udpTaskQueuedBytes(task)
	for reason := q.overloadReasonLocked(n); reason != ""; reason = q.overloadReasonLocked(n) {
		recordUDPOverload(q, reason)
		if !q.dropOldestLocked() {
			udpTaskDiscard(task)
			return true
		}
	}
	if rt, ok := task.(udpResourceTask); ok {
		rt.bindQueue(q)
	}

	if q.overflowMode {
		q.overflow = append(q.overflow, task)
		q.overflowLen.Store(int32(len(q.overflow)))
		q.notifyWake()
		return true
	}

	select {
	case q.ch <- task:
		return true
	default:
		// Keep accepted work FIFO without blocking producers. UDP overload
		// drops the oldest task once the bounded overflow tier is full.
		q.overflowMode = true
		q.overflow = append(q.overflow, task)
		q.overflowLen.Store(1)
		q.notifyWake()
		return true
	}
}

func (q *UdpTaskQueue) overloadReasonLocked(extraBytes int) string {
	pending := len(q.ch) + len(q.overflow)
	if pending >= UdpTaskQueueLength+UdpTaskOverflowMax {
		return "packet_limit"
	}
	if extraBytes > 0 && q.flowBytes.Load()+int64(extraBytes) > udpTaskPerFlowMaxBytes {
		return "byte_limit"
	}
	return ""
}

func (q *UdpTaskQueue) dropOldestLocked() bool {
	// Oldest is the channel head (true FIFO). overflow[0] is only used when
	// the channel is empty. Dropping under enqueueMu; convoy's channel
	// receive is exclusive with this non-blocking take.
	select {
	case old := <-q.ch:
		udpIngressDropOldest.Add(1)
		udpTaskDiscard(old)
		return true
	default:
	}
	if len(q.overflow) == 0 {
		return false
	}
	old := q.overflow[0]
	q.overflow[0] = nil
	q.overflow = q.overflow[1:]
	q.overflowLen.Store(int32(len(q.overflow)))
	if len(q.overflow) == 0 {
		q.overflowMode = false
	}
	udpIngressDropOldest.Add(1)
	udpTaskDiscard(old)
	return true
}

type udpResourceTask interface {
	queuedBytes() int
	bindQueue(*UdpTaskQueue)
	discard()
}

func udpTaskQueuedBytes(task UdpTask) int {
	if rt, ok := task.(udpResourceTask); ok {
		return rt.queuedBytes()
	}
	return 0
}

func udpTaskDiscard(task UdpTask) {
	if task == nil {
		return
	}
	if rt, ok := task.(udpResourceTask); ok {
		rt.discard()
		return
	}
}

func (q *UdpTaskQueue) popOverflowTask() (UdpTask, bool) {
	q.enqueueMu.Lock()
	defer q.enqueueMu.Unlock()
	return q.popOverflowTaskLocked()
}

func (q *UdpTaskQueue) popOverflowTaskLocked() (UdpTask, bool) {
	if len(q.overflow) == 0 {
		q.overflowMode = false
		return nil, false
	}
	task := q.overflow[0]
	q.overflow[0] = nil
	q.overflow = q.overflow[1:]
	if len(q.overflow) == 0 {
		q.overflowMode = false
		q.overflowLen.Store(0)
		// Keep a small preallocated slice to reduce allocations for bursty traffic
		if cap(q.overflow) > UdpTaskQueueLength*2 {
			q.overflow = make([]UdpTask, 0, UdpTaskQueueLength/4)
		} else {
			q.overflow = q.overflow[:0]
		}
	} else {
		q.overflowLen.Store(int32(len(q.overflow)))
		if len(q.overflow) > 0 && len(q.overflow) < cap(q.overflow)/4 && cap(q.overflow) > UdpTaskQueueLength {
			// Slice Drift Memory Leak prevention: shrink active capacity.
			shrunk := make([]UdpTask, len(q.overflow))
			copy(shrunk, q.overflow)
			q.overflow = shrunk
		}
	}
	return task, true
}

func (q *UdpTaskQueue) popReadyTask() (UdpTask, bool) {
	// Select a tier under the same lock as enqueue. Otherwise a producer can
	// refill the channel after the empty probe and append newer overflow work
	// before we acquire its lock, allowing that newer work to run first.
	q.enqueueMu.Lock()
	defer q.enqueueMu.Unlock()
	select {
	case task := <-q.ch:
		return task, true
	default:
	}
	return q.popOverflowTaskLocked()
}

// drainAndRelease empties any tasks still queued before the channel returns
// to the pool, discarding them with their per-packet cleanup. Without this,
// a convoy teardown (panic recover or pool Close) would both leak the tasks'
// buffers and admission tickets — hanging closeAndWait — and hand a channel
// holding stale packets to an unrelated flow. releaseQueueCh's CAS still
// guards against double-put.
func (q *UdpTaskQueue) drainAndRelease() {
	for {
		select {
		case task := <-q.ch:
			discardTask(task)
			continue
		default:
		}
		break
	}
	for {
		task, ok := q.popOverflowTask()
		if !ok {
			break
		}
		discardTask(task)
	}
	q.p.releaseQueueCh(q)
}

// safeTimerReset resets the timer following Go best practice.
// Per Go documentation: "To reuse a Timer, call Reset and drain the channel
// if it fired." This ensures no stale timer event interferes with the next cycle.
func (q *UdpTaskQueue) safeTimerReset(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(q.agingTime)
}

func (q *UdpTaskQueue) convoy() {
	defer func() {
		if r := recover(); r != nil {
			reportPacketPathPanic("convoy", "lifecycle", &udpTaskPoolPanicCount, r)
			q.refs.Store(-1000000)
			q.p.queues.CompareAndDelete(q.key, q)
		}
		// The convoy is the sole queue cleanup owner. Close waits for done,
		// so the channel cannot be reused while this goroutine still reads it.
		q.drainAndRelease()
		close(q.done)
		q.p.convoys.Done()
	}()
	timer := time.NewTimer(q.agingTime)
	defer timer.Stop()

	for {
		if q.refs.Load() < 0 {
			return
		}
		// Batch drain: process every immediately-ready task in a tight loop
		// without touching the timer between iterations. This replaces the
		// legacy per-task safeTimerReset (Stop + drain + Reset) that
		// dominated the hot path under high packet rates. The idle timer is
		// only armed once the queue goes quiet.
		drainedAny := false
		for {
			if q.refs.Load() < 0 {
				return
			}
			if task, ok := q.popReadyTask(); ok {
				runConvoyTask(task)
				drainedAny = true
				continue
			}
			break
		}
		if drainedAny {
			q.safeTimerReset(timer)
			continue
		}

		select {
		case task := <-q.ch:
			runConvoyTask(task)
			// Drain follow-up tasks that arrived while we were running the
			// first one, then re-arm the timer once.
			for {
				if q.refs.Load() < 0 {
					return
				}
				if task, ok := q.popReadyTask(); ok {
					runConvoyTask(task)
					continue
				}
				break
			}
			q.safeTimerReset(timer)
		case <-q.wake:
			// Check if pool is shutting down
			if q.refs.Load() < 0 {
				return
			}
		case <-timer.C:
			// Idle GC: only remove queue when no in-flight EmitTask and no pending tasks.
			// Use atomic checks first to avoid lock contention.
			if q.refs.Load() > 0 || len(q.ch) > 0 || q.overflowLen.Load() > 0 {
				q.safeTimerReset(timer)
				continue
			}

			// Acquire enqueueMu BEFORE marking refs < 0 so a replacement convoy
			// cannot start while this queue still holds already-accepted tasks.
			// While enqueueMu is held and both tiers are empty, a successful
			// refs CAS(0 -> -1000000) proves there are zero queued tasks, zero
			// in-flight producers, and no future producer can acquire this queue.
			q.enqueueMu.Lock()
			if q.closed {
				q.enqueueMu.Unlock()
				return
			}
			if len(q.ch) > 0 || len(q.overflow) > 0 {
				q.enqueueMu.Unlock()
				q.safeTimerReset(timer)
				continue
			}
			if !q.refs.CompareAndSwap(0, -1000000) {
				q.enqueueMu.Unlock()
				q.safeTimerReset(timer)
				continue
			}
			q.closed = true
			q.enqueueMu.Unlock()

			// Delete from pool if still mapped; if a concurrent acquireQueue or
			// Close already replaced/deleted it, this queue is empty and retired.
			q.p.tryDeleteQueue(q.key, q)
			return
		}
	}
}

type UdpTaskPool struct {
	queueChPool sync.Pool
	queues      sync.Map // map[UdpFlowKey]*UdpTaskQueue
	createMu    sync.Mutex
	convoys     sync.WaitGroup
	closed      atomic.Bool
	dropped     atomic.Uint64
}

func NewUdpTaskPool() *UdpTaskPool {
	return &UdpTaskPool{
		queueChPool: sync.Pool{New: func() any {
			return make(chan UdpTask, UdpTaskQueueLength)
		}},
	}
}

// EmitTask makes sure accepted packets with the same UDP flow key run in order.
// It returns false when the pool is closed or that flow's bounded queue is full;
// the caller retains ownership and must discard the rejected task.
func (p *UdpTaskPool) EmitTask(key UdpFlowKey, task UdpTask) bool {
	q := p.acquireQueue(key)
	if q == nil {
		return false
	}
	accepted := q.enqueue(task)
	q.refs.Add(-1)
	if !accepted {
		count := p.dropped.Add(1)
		if shouldReportEveryPow2(count) {
			logrus.WithFields(logrus.Fields{
				"dropped_tasks": count,
				"queue_limit":   UdpTaskQueueLength + UdpTaskOverflowMax,
			}).Warn("dropping UDP task from saturated per-flow queue")
		}
	}
	return accepted
}

// DroppedTasks reports overload drops since the pool was created.
func (p *UdpTaskPool) DroppedTasks() uint64 { return p.dropped.Load() }

func (p *UdpTaskPool) acquireQueue(key UdpFlowKey) *UdpTaskQueue {
	// Reject new queue creation after Close
	if p.closed.Load() {
		return nil
	}
	// Fast path: check if queue exists without any lock contention
	if v, ok := p.queues.Load(key); ok {
		q := v.(*UdpTaskQueue)
		for {
			refs := q.refs.Load()
			if refs < 0 {
				goto createNew
			}
			if q.refs.CompareAndSwap(refs, refs+1) {
				return q
			}
		}
	}

createNew:

	// Serialize only queue creation with Close. Existing flows keep the
	// lock-free sync.Map/refcount fast path.
	p.createMu.Lock()
	if p.closed.Load() {
		p.createMu.Unlock()
		return nil
	}
	ch := p.queueChPool.Get().(chan UdpTask)
	newQ := &UdpTaskQueue{
		key:       key,
		p:         p,
		ch:        ch,
		wake:      make(chan struct{}, 1),
		done:      make(chan struct{}),
		agingTime: UdpTaskPoolAgingTime,
	}

	actual, loaded := p.queues.LoadOrStore(key, newQ)
	if loaded {
		// Another goroutine created the queue first, put our channel back.
		p.queueChPool.Put(ch)
		q := actual.(*UdpTaskQueue)
		for {
			refs := q.refs.Load()
			if refs < 0 {
				p.queues.CompareAndDelete(key, q)
				p.createMu.Unlock()
				goto createNew
			}
			if q.refs.CompareAndSwap(refs, refs+1) {
				p.createMu.Unlock()
				return q
			}
		}
	}
	q := actual.(*UdpTaskQueue)
	q.refs.Add(1)
	p.convoys.Add(1)
	go q.convoy()
	p.createMu.Unlock()
	return q
}

// Close stops all convoy goroutines and releases resources.
// After Close, the pool must not be reused (shutdown-only path).
func (p *UdpTaskPool) Close() {
	p.createMu.Lock()
	if p.closed.Swap(true) {
		p.createMu.Unlock()
		return
	}
	var done []<-chan struct{}
	p.queues.Range(func(key, value any) bool {
		if q, ok := p.queues.LoadAndDelete(key); ok {
			queue := q.(*UdpTaskQueue)
			queue.close()
			done = append(done, queue.done)
		}
		return true
	})
	p.createMu.Unlock()
	for _, ch := range done {
		<-ch
	}
	// An idle convoy may have removed itself from queues immediately before
	// Close took the snapshot. Wait for those already-retiring convoys too.
	p.convoys.Wait()
}

// releaseQueueCh returns the queue channel to the pool exactly once. Close
// and the exiting convoy goroutine race over the same channel; the CAS makes
// double-put impossible (a double-put would let sync.Pool hand the same
// channel to two different queues, silently cross-mixing flows).
func (p *UdpTaskPool) releaseQueueCh(q *UdpTaskQueue) {
	if q.chReturned.CompareAndSwap(false, true) {
		p.queueChPool.Put(q.ch)
	}
}

// close rejects future enqueues and wakes the convoy. Cleanup remains owned by
// the convoy so Close can wait for done before the channel is reused.
func (q *UdpTaskQueue) close() {
	q.enqueueMu.Lock()
	if q.closed {
		q.enqueueMu.Unlock()
		return
	}
	q.closed = true
	q.refs.Store(-1000000)
	q.enqueueMu.Unlock()
	q.notifyWake()
}

// tryDeleteQueue attempts to delete the queue if it's still the same instance.
// Returns true if deletion was successful, false otherwise.
// Uses CompareAndDelete for atomic CAS semantics (Go 1.20+ best practice).
func (p *UdpTaskPool) tryDeleteQueue(key UdpFlowKey, expected *UdpTaskQueue) bool {
	return p.queues.CompareAndDelete(key, expected)
}

var (
	DefaultUdpTaskPool = NewUdpTaskPool()
)

// udpTaskPoolPanicCount backs the rate-limited panic reporting for the convoy
// task pool.
var udpTaskPoolPanicCount atomic.Uint64

// runConvoyTask executes one queued task with panic isolation: a panic in one
// packet's handling unwinds the task's own resource-releasing defers but must
// not take down the convoy goroutine or the whole process.
func runConvoyTask(task UdpTask) {
	defer func() {
		if recovered := recover(); recovered != nil {
			reportPacketPathPanic("convoy", "run", &udpTaskPoolPanicCount, recovered)
		}
	}()
	task.Run()
}

// shouldReportEveryPow2 returns true on the 1st, 2nd, 4th, ... occurrence so
// recurring panics log at exponentially decreasing rates.
func shouldReportEveryPow2(count uint64) bool {
	return count&(count-1) == 0
}

// reportPacketPathPanic reports a recovered panic from a per-packet or
// per-connection execution path. The deferred recover handler still runs on
// the panicking goroutine's stack, so debug.Stack() captures the panic site
// frames; without it the log line only carries the panic value and the site
// stays unknown.
func reportPacketPathPanic(path, taskKind string, panicCount *atomic.Uint64, recovered any) {
	count := panicCount.Add(1)
	if !shouldReportEveryPow2(count) {
		return
	}
	logrus.WithFields(logrus.Fields{
		"path":        path,
		"task_kind":   taskKind,
		"panic":       recovered,
		"panic_count": count,
		"stack":       string(debug.Stack()),
	}).Error("recovered panic in packet path task")
}
