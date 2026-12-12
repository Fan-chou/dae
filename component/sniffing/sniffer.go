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

// Limit inspection only. Relay drains the prefix and then reads the original stream.
const maxTCPInspectionBytes = 32 << 10

// Sniffer instances are not recycled through a sync.Pool: they embed sync.Once
// and sync.Mutex and callers (such as ConnSniffer and concurrent Read/Close
// paths) may retain a *Sniffer across Close. The large payload buffers (s.buf
// and quicPlaintexts) are still pooled individually.

type Sniffer struct {
	// Stream
	stream    bool
	r         io.Reader
	conn      net.Conn
	dataReady chan struct{}
	// dataReadyOnce guarantees a single close of dataReady across all
	// producers (SniffTcp, SniffUdp, Close).
	dataReadyOnce sync.Once
	dataError     error

	// Common
	sniffed      string
	buf          *bytes.Buffer
	readMu       sync.Mutex
	streamReadMu sync.Mutex
	closeMu      sync.Once
	deadline     time.Time

	// Packet
	data           [][]byte
	needMore       bool
	quicNextRead   int
	quicReasm      quicutils.CryptoReassembly
	quicPlaintexts []pool.PB

	// Created only for readers without deadline support. After a timeout
	// only the outstanding goroutine owns the buffer until its read ends.
	asyncTimeout    <-chan time.Time
	readResultCh    chan error
	readerLingering bool
}

func NewStreamSniffer(r io.Reader, timeout time.Duration) *Sniffer {
	conn, _ := r.(net.Conn)
	buf := pool.GetBuffer()
	buf.Grow(AssumedTlsClientHelloMaxLength)
	return &Sniffer{
		stream: true, r: r, conn: conn, buf: buf,
		dataReady: make(chan struct{}), deadline: time.Now().Add(timeout),
	}
}

func NewPacketSniffer(data []byte, timeout time.Duration) *Sniffer {
	buf := pool.GetBuffer()
	_, _ = buf.Write(data)
	// Packet replay expects an initial entry even for an empty datagram.
	return &Sniffer{
		buf: buf, data: [][]byte{buf.Bytes()},
		dataReady: make(chan struct{}), deadline: time.Now().Add(timeout),
	}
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

// ReadFromOnce can fill the entire pooled buffer, including a larger
// allocation from a previous connection. Limit the reader before that read.
func (s *Sniffer) inspectionReader() io.Reader {
	if s.buf.Cap() <= maxTCPInspectionBytes && s.buf.Cap()-s.buf.Len() >= bytes.MinRead {
		return s.r
	}
	return io.LimitReader(s.r, int64(maxTCPInspectionBytes-s.buf.Len()))
}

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

	_, err := s.buf.ReadFromOnce(s.inspectionReader())
	if err == nil {
		return nil
	}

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
	if s.readResultCh == nil {
		s.readResultCh = make(chan error, 1)
		s.asyncTimeout = time.After(time.Until(s.deadline))
	}
	ch, buf, r := s.readResultCh, s.buf, s.inspectionReader()
	go func() {
		_, err := buf.ReadFromOnce(r)
		ch <- err
	}()

	select {
	case err := <-ch:
		s.dataError = err
		return err
	case <-s.dataReady:
		// Before SniffTcp returns, only Close can signal readiness.
		s.dataError = net.ErrClosed
	case <-s.asyncTimeout:
		s.dataError = context.DeadlineExceeded
	}
	s.readerLingering = true
	return fmt.Errorf("%w: %w", ErrNotApplicable, s.dataError)
}

func (s *Sniffer) SniffTcp() (d string, err error) {
	s.readMu.Lock()
	var oerr error
	// One readiness signal per stream. Readers must wait through all fragments.
	defer func() {
		if err == nil {
			s.sniffed = d
		} else if oerr != nil {
			err = fmt.Errorf("%w: %w", oerr, err)
		}
		s.closeDataReady()
		s.readMu.Unlock()
	}()
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	if s.buf == nil {
		return "", net.ErrClosed
	}
	if s.readerLingering {
		return "", s.dataError
	}
	for {
		if s.stream {
			bufLen := s.buf.Len()
			if bufLen >= maxTCPInspectionBytes {
				return "", ErrNotApplicable
			}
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
		}

		if s.buf.Len() == 0 {
			return "", ErrNotApplicable
		}

		d, err = sniffGroup(
			// Most sniffable traffic is TLS, thus we sniff it first.
			s.SniffTls,
			s.SniffHttp,
		)
		if s.stream && errors.Is(err, ErrNeedMore) {
			oerr = err
			continue
		}
		return d, err
	}
}

func (s *Sniffer) SniffUdp() (d string, err error) {
	if s == nil {
		return "", ErrNotApplicable
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.sniffed != "" {
		return s.sniffed, nil
	}
	defer func() {
		if err == nil {
			s.sniffed = d
		}
	}()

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
// (SniffTcp, SniffUdp, Close). It is safe to call concurrently.
func (s *Sniffer) closeDataReady() {
	s.dataReadyOnce.Do(func() { close(s.dataReady) })
}

func (s *Sniffer) Close() (err error) {
	s.closeMu.Do(func() {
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
