/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/daeuniverse/dae/component/sniffing/internal/quicutils"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/pool/bytes"
)

// readResult carries the outcome of a single async stream read. It is reused
// across reads through s.readResultCh to avoid per-call channel allocation.
type readResult struct {
	n   int64
	err error
}

// Sniffer instances are not recycled through a sync.Pool: they embed sync.Once
// and sync.RWMutex and callers (such as ConnSniffer and concurrent Read/Close
// paths) may retain a *Sniffer across Close. The large payload buffers (s.buf
// and quicPlaintexts) are still pooled individually.

type Sniffer struct {
	// Stream
	stream    bool
	r         io.Reader
	conn      net.Conn
	dataReady chan struct{}
	// dataReadyOnce guarantees a single close of dataReady across all
	// producers (async reader, AppendData, Sniff, Close).
	dataReadyOnce sync.Once
	dataError     error

	// Common
	sniffed      string
	buf          *bytes.Buffer
	readMu       sync.RWMutex
	streamReadMu sync.Mutex
	ctxOnce      sync.Once
	closeMu      sync.Once
	ctx          context.Context
	cancel       func()
	deadline     time.Time

	// Packet
	data           [][]byte
	needMore       bool
	quicNextRead   int
	quicReasm      quicutils.CryptoReassembly
	quicPlaintexts []pool.PB

	// Async read reuse (stream path). readResultCh is allocated lazily on the
	// first async read and reused across reads on the normal completion path
	// (recreated on timeout). readerLingering is set only on the timeout path
	// where the reader goroutine may outlive Close; such sniffers are dropped
	// instead of recycled to avoid use-after-pool-put of the bytes.Buffer.
	readResultCh    chan readResult
	readerLingering bool
}

// reset initializes per-connection state and attaches a fresh pooled buffer.
func (s *Sniffer) reset(stream bool, r io.Reader, conn net.Conn, data []byte, timeout time.Duration) {
	s.stream = stream
	s.r = r
	s.conn = conn
	s.dataReady = make(chan struct{})
	s.dataReadyOnce = sync.Once{}
	s.dataError = nil
	s.sniffed = ""
	s.buf = pool.GetBuffer()
	s.ctxOnce = sync.Once{}
	s.closeMu = sync.Once{}
	s.ctx = nil
	s.cancel = nil
	s.deadline = time.Now().Add(timeout)
	s.data = nil
	s.needMore = false
	s.quicReasm.Reset()
	s.quicNextRead = 0
	// quicPlaintexts is deliberately NOT released here: reset() runs on pool
	// checkout, and every pooled sniffer reaches it only via Close (or
	// CompactPacketState), which already Put each plaintext and cleared the
	// slice under readMu. Releasing here as well would double-Put buffers, so
	// reset() must never be used on a sniffer that was not closed first;
	// the nil assignment is purely defensive.
	s.quicPlaintexts = nil
	// readResultCh is allocated lazily on the first async read so the common
	// deadline-sync path (production TCP) pays no channel allocation here.
	s.readResultCh = nil
	s.readerLingering = false
	if stream {
		s.buf.Grow(AssumedTlsClientHelloMaxLength)
		s.buf.Reset()
	} else {
		// Packet sniffer: always seed s.data with one entry (the buffer
		// bytes), matching the original NewPacketSniffer. AppendData appends
		// further entries; downstream replay/buffering relies on this initial
		// sentinel even when the sniffer is created with no data yet.
		if data != nil {
			_, _ = s.buf.Write(data)
		}
		s.data = [][]byte{s.buf.Bytes()}
	}
}

func NewStreamSniffer(r io.Reader, timeout time.Duration) *Sniffer {
	conn, _ := r.(net.Conn)
	s := &Sniffer{}
	s.reset(true, r, conn, nil, timeout)
	return s
}

func NewPacketSniffer(data []byte, timeout time.Duration) *Sniffer {
	s := &Sniffer{}
	s.reset(false, nil, nil, data, timeout)
	return s
}

func (s *Sniffer) ensureAsyncContext() context.Context {
	s.ctxOnce.Do(func() {
		s.ctx, s.cancel = context.WithDeadline(context.Background(), s.deadline)
	})
	return s.ctx
}

type sniff func() (d string, err error)

func sniffGroup(sniffs ...sniff) (d string, err error) {
	for _, sniffer := range sniffs {
		d, err = sniffer()
		if err == nil {
			return NormalizeDomain(d), nil
		}
		if err != ErrNotApplicable {
			return "", err
		}
	}
	return "", ErrNotApplicable
}

var errReadDeadlineUnsupported = errors.New("read deadline unsupported")

func (s *Sniffer) readStreamOnce() error {
	s.dataError = nil

	if s.conn != nil {
		if err := s.readStreamOnceWithReadDeadline(); err == nil {
			return nil
		} else if !errors.Is(err, errReadDeadlineUnsupported) {
			return err
		}
	}
	return s.readStreamOnceAsync()
}

func (s *Sniffer) readStreamOnceWithReadDeadline() error {
	if err := s.conn.SetReadDeadline(s.deadline); err != nil {
		return fmt.Errorf("%w: %w", errReadDeadlineUnsupported, err)
	}
	defer func() {
		// Best effort restore: sniff deadline must not leak into relay phase.
		_ = s.conn.SetReadDeadline(time.Time{})
	}()

	_, err := s.buf.ReadFromOnce(s.conn)
	if err == nil {
		s.closeDataReady()
		return nil
	}
	s.closeDataReady()

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		// Sniff timeout on a synchronous deadline read leaves the underlying
		// connection healthy (the deferred SetReadDeadline(time.Time{}) clears
		// the deadline and no background reader is running). Do not latch
		// dataError so server-speaks-first protocols (SSH/SMTP/MySQL/etc.) can
		// still be relayed normally after sniffing times out.
		return fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
	}
	s.dataError = err
	return err
}

func (s *Sniffer) readStreamOnceAsync() error {
	ctx := s.ensureAsyncContext()
	// Allocate the result channel lazily on the first async read; reuse it on
	// the normal completion path (the select below drains exactly one value)
	// and replace it on timeout where the reader may still push a stale value.
	if s.readResultCh == nil {
		s.readResultCh = make(chan readResult, 1)
	}
	ch := s.readResultCh

	buf := s.buf
	r := s.r

	// Single reader goroutine. Capture buf and r before spawning so Close
	// setting s.buf = nil cannot race with the lingering goroutine's field read.
	go func() {
		n, err := buf.ReadFromOnce(r)
		ch <- readResult{n, err}
	}()

	select {
	case <-ctx.Done():
		s.dataError = ctx.Err()
		// The reader is still blocked on r and will outlive this call; mark it
		// so Close drops the struct instead of recycling it (the reader holds
		// a reference to the pooled bytes.Buffer).
		s.readerLingering = true
		// Replace the channel: the reader may still complete and push, or may
		// never push when r ignores deadlines. A fresh channel is used for the
		// next read so a stale/stuck push cannot corrupt it.
		s.readResultCh = make(chan readResult, 1)
		if s.conn != nil {
			_ = s.conn.SetReadDeadline(time.Unix(1, 0))
		}
		s.closeDataReady()
		if s.conn != nil {
			_ = s.conn.SetReadDeadline(time.Time{})
		}
		return fmt.Errorf("%w: %w", ErrNotApplicable, context.DeadlineExceeded)
	case rr := <-ch:
		if rr.err != nil {
			s.dataError = rr.err
		}
		s.closeDataReady()
		if s.dataError != nil {
			return s.dataError
		}
	}
	return nil
}

func (s *Sniffer) SniffTcp() (d string, err error) {
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()
	s.readMu.Lock()
	defer s.readMu.Unlock()
	var oerr error
	defer func() {
		if err != nil && oerr != nil {
			err = fmt.Errorf("%w: %w", oerr, err)
		}
	}()
	for {
		if s.stream {
			bufLen := s.buf.Len()
			if err := s.readStreamOnce(); err != nil {
				return "", err
			}
			if bufLen > 0 && s.buf.Len() == bufLen {
				// A read round that added no bytes is a clean peer FIN
				// (ReadFromOnce reports EOF as (0, nil)). The pending ErrNeedMore
				// can never be satisfied, and re-sniffing the unchanged buffer
				// would spin on Read until the deadline; end as not found and let
				// routing fall back to the IP verdict.
				return "", ErrNotFound
			}
		} else {
			s.closeDataReady()
		}

		if s.buf.Len() == 0 {
			return "", ErrNotApplicable
		}

		d, err = sniffGroup(
			// Most sniffable traffic is TLS, thus we sniff it first.
			s.SniffTls,
			s.SniffHttp,
		)
		if errors.Is(err, ErrNeedMore) {
			oerr = err
			// The previous dataReady was already closed by readStreamOnce
			// when the round's data arrived. A fresh channel is needed for
			// the next round, and its Once must be reset too: without it,
			// the consumed Once would never close the fresh channel and
			// TakeRelayPrefix would log an abnormal-sniff-state warning on
			// every connection that needed more than one read round.
			s.dataReady = make(chan struct{})
			s.dataReadyOnce = sync.Once{}
			continue
		}
		return d, err
	}
}

func (s *Sniffer) SniffUdp() (d string, err error) {
	if s == nil {
		return "", ErrNotApplicable
	}
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.buf == nil {
		// Closed by the packet-sniffer janitor while this UDP flow still
		// held the session. Treat as not applicable so handlePkt can fall
		// through to IP routing instead of nil-deref on buf.Len.
		return "", ErrNotApplicable
	}

	// Always ready.
	select {
	case <-s.dataReady:
	default:
		s.closeDataReady()
	}

	if s.buf.Len() == 0 {
		return "", ErrNotApplicable
	}

	if s.quicReasm.IsEmpty() {
		nextBlock := s.buf.Bytes()[s.quicNextRead:]
		if !IsLikelyQuicInitialPacket(nextBlock) {
			return "", ErrNotApplicable
		}
	}

	return sniffGroup(
		s.SniffQuic,
	)
}

func (s *Sniffer) AppendData(data []byte) {
	if s == nil {
		return
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.buf == nil {
		return
	}
	s.needMore = false
	ori := s.buf.Len()
	_, _ = s.buf.Write(data)
	s.data = append(s.data, s.buf.Bytes()[ori:])
}

func (s *Sniffer) Data() [][]byte {
	if s == nil {
		return nil
	}
	return s.data
}

func (s *Sniffer) NeedMore() bool {
	return s != nil && s.needMore
}

// GiveUpIncomplete clears NeedMore so a stalled QUIC ClientHello (packet
// budget exceeded) can fall through to IP routing instead of holding datagrams.
func (s *Sniffer) GiveUpIncomplete() {
	if s == nil {
		return
	}
	s.needMore = false
}

// CompactPacketState releases buffered UDP sniffing payloads while keeping the
// logical sniff result intact. This is used once a packet sniffer session no
// longer needs historical datagrams for QUIC reassembly, so the session can
// stay alive as lightweight flow state instead of retaining large handshake
// buffers until TTL expiry.
func (s *Sniffer) CompactPacketState() {
	if s.stream {
		return
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.buf == nil {
		// Already closed by concurrent Close(); nothing to compact.
		return
	}

	for _, p := range s.quicPlaintexts {
		p.Put()
	}
	s.quicPlaintexts = nil
	s.quicReasm.Reset()
	s.quicNextRead = 0
	s.needMore = false

	oldBuf := s.buf
	newBuf := pool.GetBuffer()
	newBuf.Reset()
	s.buf = newBuf
	s.data = [][]byte{newBuf.Bytes()}

	if oldBuf != nil {
		pool.PutBuffer(oldBuf)
	}
}

func (s *Sniffer) Read(p []byte) (n int, err error) {
	<-s.dataReady

	s.streamReadMu.Lock()
	defer s.streamReadMu.Unlock()

	s.readMu.Lock()
	if s.buf == nil {
		s.readMu.Unlock()
		// Closed while this reader was waiting on dataReady. The wait
		// happens outside readMu, so a concurrent Close() can win the
		// race: it holds the lock, returns the pooled buffer to the pool
		// and nils s.buf before we get here. Reading a nil buffer would
		// panic in (*bytes.Buffer).Len (nil pointer dereference).
		return 0, net.ErrClosed
	}

	if s.readerLingering {
		// An async read goroutine timed out and may still be blocked inside
		// s.buf.ReadFromOnce(s.r). Never touch s.buf or s.r concurrently.
		dataErr := s.dataError
		if dataErr == nil {
			dataErr = context.DeadlineExceeded
		}
		s.readMu.Unlock()
		return 0, dataErr
	}

	if s.buf.Len() > 0 {
		// Drain buffered bytes completely before surfacing any latched dataError.
		n, err = s.buf.Read(p)
		s.readMu.Unlock()
		return n, err
	}

	if s.dataError != nil {
		dataErr := s.dataError
		s.readMu.Unlock()
		return 0, dataErr
	}
	if !s.stream {
		s.readMu.Unlock()
		return 0, io.EOF
	}
	r := s.r
	s.readMu.Unlock()
	// Keep streamReadMu held across r.Read so concurrent Read callers remain
	// serialized on an arbitrary io.Reader, while readMu is released so a
	// concurrent Close() can reclaim buffered state without waiting on I/O.
	return r.Read(p)
}

// closeDataReady closes s.dataReady exactly once across all producers
// (async reader, AppendData, Sniff, Close). It is safe to call concurrently.
func (s *Sniffer) closeDataReady() {
	s.dataReadyOnce.Do(func() { close(s.dataReady) })
}

func (s *Sniffer) Close() (err error) {
	s.closeMu.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		// Wake any reader blocked on dataReady (e.g. a packet sniffer whose
		// connection closed before any data arrived) so relayCopyLoop can
		// observe ErrClosed and exit instead of leaking the goroutine.
		s.closeDataReady()
		// Hold readMu to synchronize with CompactPacketState which also
		// touches s.buf and s.quicPlaintexts under the same lock.
		s.readMu.Lock()
		if s.buf != nil {
			if s.readerLingering {
				// The lingering async reader still holds this bytes.Buffer and
				// may write into it after Close returns (it never takes
				// readMu). Recycle neither the buffer nor the struct; dropping
				// only the struct would let the stale write corrupt the next
				// connection that checks the buffer out of the pool. GC
				// claims both once the reader exits.
				s.buf = nil
			} else {
				pool.PutBuffer(s.buf)
				s.buf = nil
			}
		}
		for _, p := range s.quicPlaintexts {
			p.Put()
		}
		s.quicPlaintexts = nil
		s.quicReasm.Reset()
		s.readMu.Unlock()
	})
	return nil
}
