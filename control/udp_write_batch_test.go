/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	componentdialer "github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

// batchRecorder implements PacketConn + PacketBatchWriter and records every
// batch (with deep-copied payloads so reuse of the aggregator buffer is safe).
func TestUDPWriteBatchRequiresExplicitOptIn(t *testing.T) {
	t.Setenv(udpWriteBatchOptInEnv, "")
	if udpWriteBatchOptedIn() {
		t.Fatal("batching enabled without explicit opt-in")
	}
	t.Setenv(udpWriteBatchOptInEnv, "1")
	if !udpWriteBatchOptedIn() {
		t.Fatal("batching disabled with explicit opt-in")
	}
	t.Setenv(udpWriteBatchOptInEnv, "true")
	if udpWriteBatchOptedIn() {
		t.Fatal("ambiguous opt-in value enabled batching")
	}
}

type batchRecorder struct {
	mu      sync.Mutex
	batches [][]netproxy.BatchItem
	err     error
	shortN  int // if >0, WriteBatch returns this count instead of len(items)
}

func (r *batchRecorder) WriteBatch(items []netproxy.BatchItem) (int, error) {
	clone := make([]netproxy.BatchItem, len(items))
	for i, it := range items {
		d := make([]byte, len(it.Data))
		copy(d, it.Data)
		clone[i] = netproxy.BatchItem{Data: d, Addr: it.Addr}
	}
	r.mu.Lock()
	r.batches = append(r.batches, clone)
	err := r.err
	shortN := r.shortN
	r.mu.Unlock()
	if err != nil {
		if shortN > 0 {
			return shortN, err
		}
		return 0, err
	}
	if shortN > 0 {
		return shortN, nil
	}
	return len(items), nil
}

func (r *batchRecorder) batchCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.batches)
}

func (r *batchRecorder) batch(i int) []netproxy.BatchItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.batches[i]
}

func (r *batchRecorder) Read([]byte) (int, error)    { return 0, io.EOF }
func (r *batchRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (r *batchRecorder) ReadFrom([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, io.EOF
}
func (r *batchRecorder) WriteTo(p []byte, addr string) (int, error) { return len(p), nil }
func (r *batchRecorder) Close() error                               { return nil }
func (r *batchRecorder) SetDeadline(time.Time) error                { return nil }
func (r *batchRecorder) SetReadDeadline(time.Time) error            { return nil }
func (r *batchRecorder) SetWriteDeadline(time.Time) error           { return nil }

func newBatchTestEndpoint(rec *batchRecorder) *UdpEndpoint {
	return &UdpEndpoint{conn: rec}
}

func dataUDPNetworkType() componentdialer.NetworkType {
	return componentdialer.NetworkType{
		L4Proto:         consts.L4ProtoStr_UDP,
		IpVersion:       consts.IpVersionStr_4,
		UdpHealthDomain: componentdialer.UdpHealthDomainData,
	}
}

func newDialerAwareUDPEndpoint(conn netproxy.PacketConn, batched bool) (*UdpEndpoint, *componentdialer.Dialer, *componentdialer.NetworkType) {
	d := newTestEndpointDialer()
	typ := dataUDPNetworkType()
	ue := &UdpEndpoint{
		conn:                conn,
		Dialer:              d,
		endpointNetworkType: typ,
		lifecycleProfile:    newDataSessionLifecycleProfile(d),
	}
	if batched {
		ue.writeBatch = newUDPWriteBatchAggregator(ue)
	}
	return ue, d, &typ
}

func primeUDPTrafficFails(d *componentdialer.Dialer, typ *componentdialer.NetworkType, n int) {
	for i := 0; i < n; i++ {
		d.ReportUnavailable(typ, errors.New("udp write fail"))
	}
}

// blockingBatchRecorder holds WriteBatch until release() so tests can observe
// enqueue-without-flush. The 1ms batch window would otherwise race.
type blockingBatchRecorder struct {
	batchRecorder
	started chan struct{}
	block   chan struct{}
}

func newBlockingBatchRecorder() *blockingBatchRecorder {
	return &blockingBatchRecorder{
		started: make(chan struct{}),
		block:   make(chan struct{}),
	}
}

func (r *blockingBatchRecorder) WriteBatch(items []netproxy.BatchItem) (int, error) {
	select {
	case <-r.started:
	default:
		close(r.started)
	}
	<-r.block
	return r.batchRecorder.WriteBatch(items)
}

func (r *blockingBatchRecorder) release() {
	select {
	case <-r.block:
	default:
		close(r.block)
	}
}

// TestAggregatorFlushOnFull: the 33rd Append flushes the first 32; the 33rd
// item is flushed by the window timer.
func TestAggregatorFlushOnFull(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	for i := 0; i < 33; i++ {
		if err := agg.Append([]byte{byte(i)}, "10.0.0.1:53"); err != nil {
			t.Fatalf("Append #%d: %v", i, err)
		}
	}
	// The full-batch flush happens synchronously inside the 33rd Append.
	if n := rec.batchCount(); n < 1 {
		t.Fatalf("expected a flush on full batch, got %d batches", n)
	}
	first := rec.batch(0)
	if len(first) != 32 {
		t.Fatalf("expected 32 items in first batch, got %d", len(first))
	}
	for i, it := range first {
		if len(it.Data) != 1 || it.Data[0] != byte(i) {
			t.Fatalf("item %d: unexpected payload %v", i, it.Data)
		}
		if it.Addr != "10.0.0.1:53" {
			t.Fatalf("item %d: unexpected addr %q", i, it.Addr)
		}
	}
	// The trailing item is flushed by the window timer.
	deadline := time.Now().Add(2 * time.Second)
	for rec.batchCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.batchCount() != 2 {
		t.Fatalf("expected timer flush for trailing item, got %d batches", rec.batchCount())
	}
	second := rec.batch(1)
	if len(second) != 1 || second[0].Data[0] != 32 {
		t.Fatalf("unexpected trailing batch: %d items, first=%v", len(second), second[0].Data)
	}
}

// TestAggregatorFlushOnTimer: a single datagram is flushed after the window.
func TestAggregatorFlushOnTimer(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	if err := agg.Append([]byte("solo"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if rec.batchCount() != 0 {
		t.Fatal("single Append must not flush synchronously")
	}
	deadline := time.Now().Add(2 * time.Second)
	for rec.batchCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.batchCount() != 1 {
		t.Fatal("expected timer flush")
	}
	b := rec.batch(0)
	if len(b) != 1 || string(b[0].Data) != "solo" {
		t.Fatalf("unexpected batch content: %v", b)
	}
}

// TestAggregatorBufferReuse: the backing buffer survives flushes and payloads
// are copied correctly across two full batches.
func TestAggregatorBufferReuse(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	for round := 0; round < 2; round++ {
		for i := 0; i < 33; i++ {
			if err := agg.Append(payload, "10.0.0.1:53"); err != nil {
				t.Fatalf("round %d Append #%d: %v", round, i, err)
			}
		}
	}
	if rec.batchCount() < 2 {
		t.Fatalf("expected 2 full flushes, got %d", rec.batchCount())
	}
	for round := 0; round < 2; round++ {
		b := rec.batch(round)
		if len(b) != 32 {
			t.Fatalf("round %d: expected 32 items, got %d", round, len(b))
		}
		for i, it := range b {
			if len(it.Data) != len(payload) || it.Data[0] != payload[0] || it.Data[len(payload)-1] != payload[len(payload)-1] {
				t.Fatalf("round %d item %d: payload corrupted", round, i)
			}
		}
	}
}

// TestAggregatorOversized: a datagram larger than the backing buffer falls
// back with errUDPWriteBatchOversized and does not corrupt the batch state.
func TestAggregatorOversized(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	big := make([]byte, udpWriteBatchMaxItems*udpWriteBatchItemSize+1)
	if err := agg.Append(big, "10.0.0.1:53"); !errors.Is(err, errUDPWriteBatchOversized) {
		t.Fatalf("expected errUDPWriteBatchOversized, got %v", err)
	}
	// Aggregator still usable afterwards.
	if err := agg.Append([]byte("ok"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append after oversized: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for rec.batchCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.batchCount() != 1 || len(rec.batch(0)) != 1 {
		t.Fatal("expected single-item batch after oversized fallback")
	}
}

// TestAggregatorOversizedAfterUse: a datagram larger than the whole backing
// buffer arriving after the buffer already holds pending items must fall back
// with errUDPWriteBatchOversized instead of livelocking flush-retry (the old
// overflow branch kept re-triggering on the emptied batch forever).
func TestAggregatorOversizedAfterUse(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	if err := agg.Append([]byte("pending"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append pending: %v", err)
	}
	type appendResult struct {
		err error
	}
	res := make(chan appendResult, 1)
	big := make([]byte, udpWriteBatchMaxItems*udpWriteBatchItemSize+1)
	go func() {
		res <- appendResult{agg.Append(big, "10.0.0.1:53")}
	}()
	select {
	case r := <-res:
		if !errors.Is(r.err, errUDPWriteBatchOversized) {
			t.Fatalf("expected errUDPWriteBatchOversized, got %v", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Append livelocked: oversized datagram after prior use never returned")
	}
	// The earlier pending item must survive the overflow flush and land intact.
	deadline := time.Now().Add(2 * time.Second)
	for rec.batchCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.batchCount() != 1 || len(rec.batch(0)) != 1 || string(rec.batch(0)[0].Data) != "pending" {
		t.Fatal("pending item lost across the oversized fallback")
	}
}

// TestAggregatorClosed: appends after Close fail with net.ErrClosed; pending
// items are flushed on Close.
func TestAggregatorClosed(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	if err := agg.Append([]byte("last"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	agg.Close()
	if rec.batchCount() != 1 {
		t.Fatalf("Close must flush pending items, got %d batches", rec.batchCount())
	}
	if err := agg.Append([]byte("x"), "10.0.0.1:53"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close, got %v", err)
	}
}

// TestAggregatorErrorClassified: a failed WriteBatch is routed through
// handleWriteError (classified as a tolerated drop, endpoint not retired).
func TestAggregatorErrorClassified(t *testing.T) {
	rec := &batchRecorder{err: errors.New("boom")}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)

	for i := 0; i < 33; i++ {
		if err := agg.Append([]byte{byte(i)}, "10.0.0.1:53"); err != nil {
			t.Fatalf("Append #%d: %v", i, err)
		}
	}
	if rec.batchCount() < 1 {
		t.Fatal("expected flush attempt on full batch")
	}
	if ue.dead.Load() {
		t.Fatal("tolerated flush error must not retire the endpoint")
	}
}

// TestWriteToBatchDoesNotStampSendUntilFlush: Append is not a send. WriteTo
// on a batched endpoint must leave lastSendNano/hasSent alone until flush
// actually succeeds; a failed flush must not pretend the datagram left.
func TestWriteToBatchDoesNotStampSendUntilFlush(t *testing.T) {
	rec := &batchRecorder{err: errors.New("boom")}
	ue := newBatchTestEndpoint(rec)
	ue.writeBatch = newUDPWriteBatchAggregator(ue)

	before := ue.lastSendNano.Load()
	n, err := ue.WriteTo([]byte("queued"), "10.0.0.1:53")
	if err != nil {
		t.Fatalf("WriteTo enqueue: %v", err)
	}
	if n != len("queued") {
		t.Fatalf("expected %d queued bytes, got %d", len("queued"), n)
	}
	if ue.hasSent.Load() {
		t.Fatal("hasSent must stay false until a successful flush")
	}
	if got := ue.lastSendNano.Load(); got != before {
		t.Fatalf("lastSendNano advanced on enqueue: %d -> %d", before, got)
	}

	ue.writeBatch.flush()
	if ue.hasSent.Load() {
		t.Fatal("failed flush must not set hasSent")
	}
	if got := ue.lastSendNano.Load(); got != before {
		t.Fatalf("failed flush advanced lastSendNano: %d -> %d", before, got)
	}
}

// TestWriteToBatchStampsSendAfterSuccessfulFlush: a full-batch WriteTo that
// actually leaves the socket must refresh lastSendNano/hasSent via flush().
func TestWriteToBatchStampsSendAfterSuccessfulFlush(t *testing.T) {
	rec := &batchRecorder{}
	ue := newBatchTestEndpoint(rec)
	ue.writeBatch = newUDPWriteBatchAggregator(ue)

	payload := []byte("pkt")
	n, err := ue.WriteTo(payload, "10.0.0.1:53")
	if err != nil {
		t.Fatalf("WriteTo enqueue: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("expected %d queued bytes, got %d", len(payload), n)
	}
	if ue.hasSent.Load() || rec.batchCount() != 0 {
		t.Fatal("enqueue must not flush or stamp hasSent")
	}
	ue.writeBatch.flush()
	if rec.batchCount() < 1 {
		t.Fatal("expected a flush")
	}
	if !ue.hasSent.Load() {
		t.Fatal("successful flush must set hasSent")
	}
	if ue.lastSendNano.Load() == 0 {
		t.Fatal("successful flush must refresh lastSendNano")
	}
}

// fallbackOnlyConn is a PacketConn that does not implement PacketBatchWriter,
// forcing flush() onto the synchronous WriteTo loop.
type fallbackOnlyConn struct {
	mockPacketConn
	writes int
}

func (c *fallbackOnlyConn) WriteTo(p []byte, addr string) (int, error) {
	c.writes++
	if c.writeToFn != nil {
		return c.writeToFn(p, addr)
	}
	return len(p), nil
}

func TestFallbackFlushStampsSendOnSuccess(t *testing.T) {
	conn := &fallbackOnlyConn{}
	ue := &UdpEndpoint{conn: conn}
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("solo"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if ue.hasSent.Load() {
		t.Fatal("enqueue must not stamp hasSent")
	}
	agg.flush()
	if conn.writes != 1 {
		t.Fatalf("expected 1 fallback WriteTo, got %d", conn.writes)
	}
	if !ue.hasSent.Load() {
		t.Fatal("successful fallback flush must set hasSent")
	}
	if ue.lastSendNano.Load() == 0 {
		t.Fatal("successful fallback flush must refresh lastSendNano")
	}
}

func TestFallbackFlushDoesNotStampSendOnError(t *testing.T) {
	sentinel := errors.New("boom")
	conn := &fallbackOnlyConn{
		mockPacketConn: mockPacketConn{
			writeToFn: func(p []byte, addr string) (int, error) {
				return 0, sentinel
			},
		},
	}
	ue := &UdpEndpoint{conn: conn}
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("solo"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	before := ue.lastSendNano.Load()
	agg.flush()
	if ue.hasSent.Load() {
		t.Fatal("failed fallback flush must not set hasSent")
	}
	if got := ue.lastSendNano.Load(); got != before {
		t.Fatalf("failed fallback flush advanced lastSendNano: %d -> %d", before, got)
	}
}

// TestFallbackFlushStampsSendOnPartialError: when some fallback datagrams
// left the socket before the first failure, the send timestamp must stay
// honest (sentAny path) even though the flush is classified as an error.
func TestFallbackFlushStampsSendOnPartialError(t *testing.T) {
	sentinel := errors.New("boom")
	var calls int
	conn := &fallbackOnlyConn{
		mockPacketConn: mockPacketConn{
			writeToFn: func(p []byte, addr string) (int, error) {
				calls++
				if calls == 2 {
					return 0, sentinel
				}
				return len(p), nil
			},
		},
	}
	ue := &UdpEndpoint{conn: conn}
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("a"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append a: %v", err)
	}
	if err := agg.Append([]byte("b"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append b: %v", err)
	}
	agg.flush()
	if conn.writes != 2 {
		t.Fatalf("expected 2 fallback WriteTo calls (1 ok + 1 failed), got %d", conn.writes)
	}
	if !ue.hasSent.Load() {
		t.Fatal("partial-error fallback flush must set hasSent: one datagram left")
	}
	if ue.lastSendNano.Load() == 0 {
		t.Fatal("partial-error fallback flush must refresh lastSendNano")
	}
	if ue.dead.Load() {
		t.Fatal("first partial-error fallback flush is tolerated and must not retire")
	}
}

func TestShortWriteBatchStampsSendWhenSomeDatagramsLeft(t *testing.T) {
	rec := &batchRecorder{shortN: 1}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("a"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append a: %v", err)
	}
	if err := agg.Append([]byte("b"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append b: %v", err)
	}
	agg.flush()
	if !ue.hasSent.Load() {
		t.Fatal("short WriteBatch with n>0 must set hasSent")
	}
	if ue.lastSendNano.Load() == 0 {
		t.Fatal("short WriteBatch with n>0 must refresh lastSendNano")
	}
	if ue.dead.Load() {
		t.Fatal("first short WriteBatch is classified as a tolerated write error")
	}
}

func TestShortWriteBatchZeroDoesNotStampSend(t *testing.T) {
	rec := &batchRecorder{err: errors.New("boom")}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("solo"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	before := ue.lastSendNano.Load()
	agg.flush()
	if ue.hasSent.Load() {
		t.Fatal("failed WriteBatch with n==0 must not set hasSent")
	}
	if got := ue.lastSendNano.Load(); got != before {
		t.Fatalf("failed WriteBatch advanced lastSendNano: %d -> %d", before, got)
	}
}

// TestShortWriteBatchWithErrorStampsSendWhenSomeDatagramsLeft: a batched
// write that reports an error but still sent n>0 datagrams (the sendmmsg
// partial-failure contract) must stamp hasSent/lastSendNano — some datagrams
// really left — and count the error toward the soft-error threshold.
func TestShortWriteBatchWithErrorStampsSendWhenSomeDatagramsLeft(t *testing.T) {
	rec := &batchRecorder{err: errors.New("boom"), shortN: 1}
	ue := newBatchTestEndpoint(rec)
	agg := newUDPWriteBatchAggregator(ue)
	if err := agg.Append([]byte("a"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append a: %v", err)
	}
	if err := agg.Append([]byte("b"), "10.0.0.1:53"); err != nil {
		t.Fatalf("Append b: %v", err)
	}
	agg.flush()
	if !ue.hasSent.Load() {
		t.Fatal("error WriteBatch with n>0 must set hasSent")
	}
	if ue.lastSendNano.Load() == 0 {
		t.Fatal("error WriteBatch with n>0 must refresh lastSendNano")
	}
	if ue.dead.Load() {
		t.Fatal("first partial-error WriteBatch is tolerated and must not retire")
	}
}

// gatingBatchRecorder is a PacketBatchWriter that deliberately does NOT copy
// item payloads on WriteBatch entry. Real transports read (or encrypt) the
// payload bytes while the batch call is still in flight, and the
// netproxy.BatchItem contract requires Data to remain valid until WriteBatch
// returns. The recorder signals that it entered the call, waits for the test
// to open the gate, and only then reads the bytes — reproducing the
// mid-send buffer window the batchRecorder deep copy hides.
type gatingBatchRecorder struct {
	batchRecorder
	entered   chan struct{}
	release   chan struct{}
	done      chan struct{}
	enterOnce sync.Once
	doneOnce  sync.Once
	mu        sync.Mutex
	sent      [][]byte
}

func (r *gatingBatchRecorder) WriteBatch(items []netproxy.BatchItem) (int, error) {
	r.enterOnce.Do(func() { close(r.entered) })
	<-r.release // stays open after the first release
	for _, it := range items {
		cp := make([]byte, len(it.Data))
		copy(cp, it.Data)
		r.mu.Lock()
		r.sent = append(r.sent, cp)
		r.mu.Unlock()
	}
	r.doneOnce.Do(func() { close(r.done) })
	return len(items), nil
}

func (r *gatingBatchRecorder) sentCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

func (r *gatingBatchRecorder) sentItem(i int) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sent[i]
}

// TestAggregatorFlushNotCorruptedByConcurrentAppend holds WriteBatch open
// (simulating a slow or proxied transport) while another flow on the same
// endpoint appends a datagram. The in-flight batch must deliver the original
// bytes: the backing buffer may not be reused until WriteBatch has returned.
func TestAggregatorFlushNotCorruptedByConcurrentAppend(t *testing.T) {
	rec := &gatingBatchRecorder{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		done:    make(chan struct{}),
	}
	ue := &UdpEndpoint{conn: rec}
	agg := newUDPWriteBatchAggregator(ue)

	first := bytes.Repeat([]byte{0xAA}, 64)
	second := bytes.Repeat([]byte{0xBB}, 64)

	if err := agg.Append(first, "10.0.0.1:53"); err != nil {
		t.Fatalf("Append first: %v", err)
	}
	go agg.flush()

	select {
	case <-rec.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("WriteBatch did not start")
	}

	// Concurrent Append from another flow sharing the endpoint. Before the
	// fix this reused the backing buffer under the in-flight batch; after
	// the fix it blocks on the aggregator mutex until the send completes.
	appendDone := make(chan error, 1)
	go func() { appendDone <- agg.Append(second, "10.0.0.2:53") }()

	// Give the appender room to (wrongly) touch the buffer mid-send.
	time.Sleep(50 * time.Millisecond)
	close(rec.release)

	select {
	case <-rec.done:
	case <-time.After(2 * time.Second):
		t.Fatal("WriteBatch did not finish")
	}
	if err := <-appendDone; err != nil {
		t.Fatalf("concurrent Append failed: %v", err)
	}

	if got := rec.sentCount(); got != 1 {
		t.Fatalf("expected 1 datagram in the in-flight batch, got %d", got)
	}
	if got := rec.sentItem(0); !bytes.Equal(got, first) {
		t.Fatalf("in-flight datagram corrupted by concurrent Append: got % x…, want all 0xAA", got[:min(8, len(got))])
	}

	// The queued datagram must still be delivered by a subsequent flush.
	agg.flush()
	if got := rec.sentCount(); got != 2 {
		t.Fatalf("expected 2 datagrams after final flush, got %d", got)
	}
	if got := rec.sentItem(1); !bytes.Equal(got, second) {
		t.Fatalf("second datagram corrupted: got % x…, want all 0xBB", got[:min(8, len(got))])
	}
}

// Enqueue (WriteTo → Append) must not clear the data-UDP write-fail streak.
// The datagram is still in the user-space batch; only a completed flush is a
// local send.
func TestBatchedWriteToEnqueueDoesNotResetTrafficFailCount(t *testing.T) {
	rec := newBlockingBatchRecorder()
	ue, d, typ := newDialerAwareUDPEndpoint(rec, true)
	t.Cleanup(rec.release)

	primeUDPTrafficFails(d, typ, 49)
	if !d.MustGetAlive(typ) {
		t.Fatal("49 write failures must keep the node Alive")
	}

	if _, err := ue.WriteTo([]byte("queued"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo enqueue: %v", err)
	}
	go ue.writeBatch.flush()
	select {
	case <-rec.started:
	case <-time.After(2 * time.Second):
		t.Fatal("flush did not enter WriteBatch")
	}

	d.ReportUnavailable(typ, errors.New("udp write fail"))
	if d.MustGetAlive(typ) {
		t.Fatal("enqueue must not reset the write-fail streak; 50th failure should mark Dead")
	}
}

// A completed batched flush is a local send: it breaks the fail streak but
// must not recover Degraded / Alive from a later single failure.
func TestBatchedFlushSuccessResetsTrafficFailCount(t *testing.T) {
	rec := &batchRecorder{}
	ue, d, typ := newDialerAwareUDPEndpoint(rec, true)

	primeUDPTrafficFails(d, typ, 49)
	if _, err := ue.WriteTo([]byte("queued"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	ue.writeBatch.flush()
	if rec.batchCount() != 1 {
		t.Fatalf("expected 1 flushed batch, got %d", rec.batchCount())
	}

	d.ReportUnavailable(typ, errors.New("udp write fail"))
	if !d.MustGetAlive(typ) {
		t.Fatal("successful flush must reset the write-fail streak")
	}
}

// ECONNREFUSED is a hard write failure: it is not soft-tolerated, so a flush
// error must count toward the 50-fail Dead threshold.
func TestBatchedFlushHardFailureCountsTowardDead(t *testing.T) {
	rec := &batchRecorder{err: syscall.ECONNREFUSED}
	ue, d, typ := newDialerAwareUDPEndpoint(rec, true)

	primeUDPTrafficFails(d, typ, 49)
	if _, err := ue.WriteTo([]byte("queued"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo enqueue: %v", err)
	}
	ue.writeBatch.flush()
	if d.MustGetAlive(typ) {
		t.Fatal("hard flush failure must count as the 50th write failure")
	}
}

// n>0 with err is a partial send: stamp hasSent, but do not treat it as a
// local-write success that clears the fail streak.
func TestBatchedPartialFlushDoesNotResetTrafficFailCount(t *testing.T) {
	rec := &batchRecorder{err: syscall.ECONNREFUSED, shortN: 1}
	ue, d, typ := newDialerAwareUDPEndpoint(rec, true)

	primeUDPTrafficFails(d, typ, 49)
	if _, err := ue.WriteTo([]byte("a"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if _, err := ue.WriteTo([]byte("b"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	ue.writeBatch.flush()
	if d.MustGetAlive(typ) {
		t.Fatal("partial flush with hard error must not count as write success")
	}
}

// Transient flush errors are tolerated (not reported to the dialer) and also
// must not reset the fail streak.
func TestBatchedFlushSoftErrorDoesNotResetTrafficFailCount(t *testing.T) {
	rec := &batchRecorder{err: errors.New("boom")}
	ue, d, typ := newDialerAwareUDPEndpoint(rec, true)

	primeUDPTrafficFails(d, typ, 49)
	if _, err := ue.WriteTo([]byte("queued"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo enqueue: %v", err)
	}
	ue.writeBatch.flush()
	d.ReportUnavailable(typ, errors.New("udp write fail"))
	if d.MustGetAlive(typ) {
		t.Fatal("tolerated flush error must not reset the write-fail streak")
	}
}

// Synchronous WriteTo (no aggregator) still breaks the fail streak on a
// completed conn.WriteTo.
func TestSyncWriteToSuccessResetsTrafficFailCount(t *testing.T) {
	ue, d, typ := newDialerAwareUDPEndpoint(&mockPacketConn{}, false)

	primeUDPTrafficFails(d, typ, 49)
	if _, err := ue.WriteTo([]byte("hello"), "10.0.0.1:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	d.ReportUnavailable(typ, errors.New("udp write fail"))
	if !d.MustGetAlive(typ) {
		t.Fatal("synchronous WriteTo success must reset the write-fail streak")
	}
}

// Models a batch blocked in lazy direct DNS. Close must signal cancellation
// before attempting to acquire the flusher's mutex or close the socket.
type cancelableBatchConn struct {
	batchRecorder
	entered    chan struct{}
	canceled   chan struct{}
	cancelOnce sync.Once
}

func (c *cancelableBatchConn) CancelPendingPacketWrites() {
	c.cancelOnce.Do(func() { close(c.canceled) })
}
func (c *cancelableBatchConn) WriteBatch(items []netproxy.BatchItem) (int, error) {
	close(c.entered)
	<-c.canceled
	return 0, net.ErrClosed
}
func TestUDPBatchCloseCancelsBlockedWriteBeforeDrain(t *testing.T) {
	conn := &cancelableBatchConn{entered: make(chan struct{}), canceled: make(chan struct{})}
	t.Cleanup(conn.CancelPendingPacketWrites)
	ue := &UdpEndpoint{conn: conn, NatTimeout: time.Minute}
	ue.writeBatch = newUDPWriteBatchAggregator(ue)
	if err := ue.writeBatch.Append([]byte("x"), "pending.example:27015"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-conn.entered:
	case <-time.After(time.Second):
		t.Fatal("batch did not start")
	}
	done := make(chan error, 1)
	go func() { done <- ue.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for DNS before cancelling it")
	}
}

type failOnFlushBatchConn struct {
	batchRecorder
	err error
}

func (c *failOnFlushBatchConn) WriteBatch(_ []netproxy.BatchItem) (int, error) {
	return 0, c.err
}

func TestUDPBatchCloseBufferedFlushErrorDoesNotDeadlockAndReleasesBuffers(t *testing.T) {
	conn := &failOnFlushBatchConn{err: net.ErrClosed}
	ue := &UdpEndpoint{conn: conn, NatTimeout: time.Minute}
	ue.writeBatch = newUDPWriteBatchAggregator(ue)
	if err := ue.writeBatch.Append([]byte("buffered-before-close"), "1.1.1.1:443"); err != nil {
		t.Fatalf("Append: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- ue.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close deadlocked on buffered WriteBatch error (reentrant closeOnce)")
	}
	ue.writeBatch.mu.Lock()
	bufNil := ue.writeBatch.buf == nil
	itemsNil := ue.writeBatch.items == nil
	ue.writeBatch.mu.Unlock()
	if !bufNil || !itemsNil {
		t.Fatalf("Close leaked batch backing storage: bufNil=%v itemsNil=%v", bufNil, itemsNil)
	}
}
