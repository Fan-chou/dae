/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/outbound/netproxy"
)

const (
	// udpWriteBatchMaxItems bounds the explicitly enabled experimental batch.
	// Real-kernel validation found no end-to-end throughput gain, so batching
	// stays off unless an operator has workload-specific evidence.
	udpWriteBatchMaxItems = 32
	// udpWriteBatchWindow is the opt-in batch's hard tail-latency budget.
	udpWriteBatchWindow = time.Millisecond
	// udpWriteBatchItemSize sizes the batch backing buffer (32 x MTU).
	udpWriteBatchItemSize = consts.EthernetMtu
)

// errUDPWriteBatchOversized is returned by Append when a single datagram is
// larger than the whole batch backing buffer; the caller falls back to a
// direct synchronous write for that datagram.
var errUDPWriteBatchOversized = stderrors.New("udp write batch: datagram too large")

const udpWriteBatchOptInEnv = "DAE_ENABLE_UDP_WRITE_BATCH"

func udpWriteBatchOptedIn() bool { return os.Getenv(udpWriteBatchOptInEnv) == "1" }

// udpWriteBatchAggregator accumulates datagrams for one UdpEndpoint and
// flushes them through the transport's batched writer (sendmmsg on direct
// UDP, per the netproxy.PacketBatchWriter extension). Flush triggers: batch
// full (udpWriteBatchMaxItems) or udpWriteBatchWindow timer, whichever comes
// first. Write errors are routed through the endpoint's existing retirement
// policy asynchronously, after releasing the endpoint-local mutex.
//
// Per-flow ordering is preserved: the per-flow convoy task pool funnels each
// flow's WriteTo calls through a single producer, Append preserves order, and
// flush drains in order.
type udpWriteBatchAggregator struct {
	ue *UdpEndpoint

	mu       sync.Mutex
	items    []netproxy.BatchItem
	buf      []byte
	used     int
	timer    *time.Timer
	queuedAt time.Time

	closed bool // guarded by mu

	// unflushedFirst is true while the first datagram of this endpoint is
	// queued but not yet flushed. Health-invalidation must treat that as
	// an in-flight first write, not an unused session.
	unflushedFirst bool
}

func newUDPWriteBatchAggregator(ue *UdpEndpoint) *udpWriteBatchAggregator {
	return &udpWriteBatchAggregator{ue: ue}
}

// Append copies data into the batch backing buffer and returns immediately.
// The batch is flushed when it reaches udpWriteBatchMaxItems or after
// udpWriteBatchWindow. Returns errUDPWriteBatchOversized for datagrams that
// do not fit the backing buffer (caller falls back to a direct write); other
// errors mean the aggregator is closed.
func (a *udpWriteBatchAggregator) Append(data []byte, addr string) error {
	for {
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			return net.ErrClosed
		}
		// Flush-on-overflow only when there is something to flush: after the
		// flush empties the batch, a datagram that still cannot fit alone
		// must fall through to the oversized rejection below instead of
		// re-entering this branch forever (items>0 implies buf is allocated).
		if len(a.items) >= udpWriteBatchMaxItems || (len(a.items) > 0 && a.used+len(data) > len(a.buf)) {
			a.mu.Unlock()
			a.flush()
			continue
		}
		if a.buf == nil {
			a.buf = make([]byte, udpWriteBatchMaxItems*udpWriteBatchItemSize)
		}
		if a.used+len(data) > len(a.buf) {
			a.mu.Unlock()
			return errUDPWriteBatchOversized
		}
		copy(a.buf[a.used:], data)
		a.items = append(a.items, netproxy.BatchItem{
			Data: a.buf[a.used : a.used+len(data)],
			Addr: addr,
		})
		a.used += len(data)
		if len(a.items) == 1 {
			a.queuedAt = udpBatchQueueWait.start()
			a.timer = time.AfterFunc(udpWriteBatchWindow, a.flush)
		}
		if a.ue != nil && !a.ue.hasSent.Load() && !a.ue.hasReply.Load() {
			a.unflushedFirst = true
		}
		a.mu.Unlock()
		return nil
	}
}

func (a *udpWriteBatchAggregator) hasUnflushedFirst() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	pending := a.unflushedFirst && !a.closed
	a.mu.Unlock()
	return pending
}

// flush drains the current batch through the batched writer. It is safe to
// call from the timer callback, from Append when the batch is full, and from
// Close. The aggregator mutex is held across the actual transport write:
// BatchItem.Data must remain valid until WriteBatch returns (netproxy
// contract), and the shared backing buffer may not be reused by a concurrent
// Append while a batch is in flight. Write-error classification is
// deliberately deferred until after the unlock — handleWriteError can retire
// the endpoint, whose Close re-enters this aggregator via writeBatch.Close,
// and Go's mutex is not reentrant.
//
// Holding mu across the syscall is a deliberate final design, not an
// oversight. The contention domain is one endpoint only: dae's per-flow FIFO
// ingress (UdpTaskPool) funnels each endpoint's writes through its own convoy
// sender, so there is a single producer goroutine in the steady state, and
// the underlying socket serializes datagrams in-kernel anyway. Slot-swap or
// copy-out variants would relocate that same serialization into an atomic
// handshake (or pay an extra memcpy per packet) while adding tail latency for
// cross-batch reordering — strictly worse here. Revisit only if a future
// consumer feeds one aggregator from many goroutines.
func (a *udpWriteBatchAggregator) flush() {
	a.flushInternal(false)
}

func (a *udpWriteBatchAggregator) flushInternal(closing bool) {
	a.mu.Lock()
	// Reuse the items backing array instead of dropping it for GC: the next
	// Append runs under this same mutex only after the transport write below
	// completes, so nothing can observe half-reset entries. This avoids
	// reallocating a 32-item slice on every flush window per batched endpoint.
	var items []netproxy.BatchItem
	if len(a.items) > 0 {
		items = a.items
		a.items = a.items[:0]
	}
	a.used = 0
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	if len(items) == 0 {
		a.unflushedFirst = false
		if closing {
			a.items = nil
			a.buf = nil
		}
		a.mu.Unlock()
		return
	}
	a.unflushedFirst = false
	udpBatchQueueWait.finish(a.queuedAt)
	a.queuedAt = time.Time{}
	flushStarted := udpBatchFlushWait.start()
	defer udpBatchFlushWait.finish(flushStarted)
	a.ue.armWriteDeadline(time.Now())
	bw, ok := a.ue.conn.(netproxy.PacketBatchWriter)
	if !ok {
		// The aggregator is only installed on batched transports; this is a
		// defensive fallback that preserves ordering via synchronous writes.
		// It also runs under the mutex for the same buffer-lifetime reason.
		var fallbackErr error
		sentAny := false
		for _, it := range items {
			a.ue.prepareDroughtWrite(it.Addr)
			n, err := a.ue.conn.WriteTo(it.Data, it.Addr)
			if err != nil {
				fallbackErr = err
				break
			}
			if a.ue.replyDrought != nil {
				if n >= len(it.Data) {
					a.ue.observeDroughtWrite(it.Addr, len(it.Data), time.Now())
				} else {
					a.ue.replyDrought.invalidate(time.Now())
				}
			}
			sentAny = true
		}
		if fallbackErr != nil && a.ue.replyDrought != nil {
			a.ue.replyDrought.invalidate(time.Now())
		}
		if closing {
			a.items = nil
			a.buf = nil
		}
		a.mu.Unlock()
		if fallbackErr != nil {
			a.ue.applyBatchedFlushResult(fallbackErr, sentAny, closing)
			return
		}
		a.ue.applyBatchedFlushResult(nil, true, closing)
		return
	}
	if a.ue.replyDrought != nil {
		for _, it := range items {
			a.ue.prepareDroughtWrite(it.Addr)
		}
	}
	n, err := bw.WriteBatch(items)
	if a.ue.replyDrought != nil {
		a.ue.observeDroughtBatch(items, n, err, time.Now())
	}
	if closing {
		a.items = nil
		a.buf = nil
	}
	a.mu.Unlock()

	if err != nil {
		a.ue.applyBatchedFlushResult(err, n > 0, closing)
		return
	}
	if n < len(items) {
		a.ue.applyBatchedFlushResult(fmt.Errorf("%w: batched write sent %d/%d datagrams", io.ErrShortWrite, n, len(items)), n > 0, closing)
		return
	}
	a.ue.applyBatchedFlushResult(nil, true, closing)
}

func (ue *UdpEndpoint) applyBatchedFlushResult(err error, sentAny bool, closing bool) {
	if err != nil {
		var classified error
		if closing {
			// Called synchronously from closePreservingFlowIdentity inside
			// ue.closeOnce.Do; calling handleWriteError -> retire() would
			// re-enter ue.closeOnce.Do on the same goroutine and deadlock.
			classified = err
		} else {
			classified = ue.handleWriteError(err)
		}
		if sentAny {
			ue.hasSent.Store(true)
			ue.lastSendNano.Store(time.Now().UnixNano())
		}
		if !closing {
			ue.reportLocalWriteFailure(classified)
		}
		return
	}
	ue.writeSoftErrorCount.Store(0)
	ue.hasSent.Store(true)
	ue.lastSendNano.Store(time.Now().UnixNano())
	if !closing {
		ue.reportLocalWriteSuccess()
	}
}

// Close prevents future appends, waits for any active write, and flushes the
// remaining batch before the endpoint closes its transport.
func (a *udpWriteBatchAggregator) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	a.unflushedFirst = false
	timer := a.timer
	a.timer = nil
	a.mu.Unlock()
	if timer != nil {
		// AfterFunc timers have a nil C. Stop(false) means the callback has
		// started; flush and Close synchronize through a.mu instead.
		timer.Stop()
	}
	a.flushInternal(true)
}
