/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package sniffing

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

const relayBufSize = 32 << 10 // 32 KB, matches control.relayCopyBufferSize

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, relayBufSize)
		return &b
	},
}

type ConnSniffer struct {
	// log defaults to the standard logger; callers owning a configured
	// control-plane logger should inject it via NewConnSniffer.
	log *logrus.Logger
	net.Conn
	*Sniffer
}

func NewConnSniffer(conn net.Conn, timeout time.Duration, log ...*logrus.Logger) *ConnSniffer {
	s := &ConnSniffer{
		Conn:    conn,
		Sniffer: NewStreamSniffer(conn, timeout),
	}
	if len(log) > 0 && log[0] != nil {
		s.log = log[0]
	} else {
		s.log = logrus.StandardLogger()
	}
	return s
}

// UnderlyingConn returns the wrapped net.Conn before sniffing.
// Use this instead of accessing the embedded field directly so that
// call-sites remain correct if ConnSniffer's internals are refactored.
func (s *ConnSniffer) UnderlyingConn() net.Conn { return s.Conn }

// RelayCleanUnderlying returns the underlying net.Conn for direct continuation
// (including splice) once sniffing has completed, the sniff buffer is empty,
// and no sniff error is latched. When a terminal sniff error (including io.EOF)
// is latched and the buffer is already empty, it returns (nil, err, true) so
// callers preserve exact Sniffer.Read semantics. Otherwise ok is false and the
// caller must continue reading through ConnSniffer.Read.
func (s *ConnSniffer) RelayCleanUnderlying() (net.Conn, error, bool) {
	if s == nil || s.Conn == nil {
		return nil, nil, false
	}
	if s.Sniffer == nil {
		return s.Conn, nil, true
	}
	select {
	case <-s.dataReady:
	default:
		return nil, nil, false
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.buf == nil {
		return nil, net.ErrClosed, true
	}
	if s.readerLingering {
		dataErr := s.dataError
		if dataErr == nil {
			dataErr = context.DeadlineExceeded
		}
		return nil, dataErr, true
	}
	if s.buf.Len() > 0 {
		return nil, nil, false
	}
	if s.dataError != nil {
		return nil, s.dataError, true
	}
	if !s.stream {
		return nil, io.EOF, true
	}
	return s.Conn, nil, true
}

func (s *ConnSniffer) Read(p []byte) (n int, err error) {
	return s.Sniffer.Read(p)
}

// CopyRelayRemainder streams the rest of the connection to dst by reading the
// underlying conn directly, skipping the Sniffer.
//
// It deliberately does NOT match control's relayContinuationSource signature,
// so control's gather-write path keeps falling back to relayCopyLoop, which
// reads through Sniffer.Read. Do not "align" it: reading s.Conn directly loses
// Sniffer state (buffered bytes and dataError) that Read still owns, and doing
// so breaks proxied TCP. Only bufioConn and prefixedConn, whose prefixes are
// fully drained before the continuation runs, may implement that interface.
func (s *ConnSniffer) CopyRelayRemainder(dst io.Writer, buf []byte) (int64, error) {
	return copyDirect(dst, s.Conn, buf, nil)
}

func (s *ConnSniffer) TakeRelaySegments() [][]byte {
	prefix := s.TakeRelayPrefix()
	if len(prefix) == 0 {
		return nil
	}
	return [][]byte{prefix}
}

// TakeRelayPrefix returns buffered sniff bytes and marks them consumed so the
// relay path can flush them directly to the destination socket.
//
// The returned slice is only safe for immediate synchronous use by the relay
// goroutine before the next read or write on this ConnSniffer.
func (s *ConnSniffer) TakeRelayPrefix() []byte {
	if s.Sniffer == nil {
		return nil
	}
	// Relay runs strictly after sniffing completed synchronously in
	// handleConn, so dataReady is normally already closed here and the
	// receive below returns immediately. If it is NOT closed (abnormal
	// sniff state), waiting would block the relay direction forever and
	// leak the whole relayCore (observed: 522 leaked relayCores after a
	// reconnect storm, ~2k goroutines). Skip the wait, log the abnormal
	// state once for root-cause diagnostics, and let relay proceed with
	// whatever is already buffered.
	select {
	case <-s.dataReady:
	default:
		s.log.Warn("TakeRelayPrefix: dataReady not closed (abnormal sniff state); skipping wait to avoid relay deadlock")
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.buf == nil || s.readerLingering || s.buf.Len() == 0 {
		return nil
	}
	return s.buf.Next(s.buf.Len())
}

func (s *ConnSniffer) Close() (err error) {
	var errs []string
	// Close the underlying conn first so any blocked Read unblocks immediately.
	if err = s.Conn.Close(); err != nil {
		errs = append(errs, err.Error())
	}
	if err = s.Sniffer.Close(); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// WriteTo implements io.WriterTo.
//
// Called by io.Copy when ConnSniffer is the source (client → server direction).
// Flushes the sniff buffer (TLS ClientHello etc.) then forwards the remainder
// of the stream via a plain io.Copy.
//
// Data flow: ConnSniffer (client) → remote proxy/server
func (s *ConnSniffer) WriteTo(w io.Writer) (n int64, err error) {
	// Flush buffered sniff data (e.g. TLS ClientHello already read).
	if s.Sniffer != nil {
		s.streamReadMu.Lock()
		defer s.streamReadMu.Unlock()
		s.readMu.Lock()
		if s.buf == nil {
			s.readMu.Unlock()
			return 0, net.ErrClosed
		}
		if s.readerLingering {
			dataErr := s.dataError
			s.readMu.Unlock()
			return 0, dataErr
		}
		// Close can return the pooled buffer while the destination is blocked.
		// Keep a private prefix and advance only by the accepted byte count.
		prefix := bytes.Clone(s.buf.Bytes())
		dataErr := s.dataError
		s.readMu.Unlock()
		if len(prefix) != 0 {
			written, writeErr := w.Write(prefix)
			s.readMu.Lock()
			if s.buf != nil {
				s.buf.Next(written)
			}
			s.readMu.Unlock()
			n = int64(written)
			if writeErr != nil {
				return n, writeErr
			}
			if written != len(prefix) {
				return n, io.ErrShortWrite
			}
		}
		if dataErr != nil {
			return n, dataErr
		}
	}

	// Fast path: if w is a plain TCP connection, use io.Copy to enable splice.
	// This bypasses io.CopyBuffer and uses the kernel's splice(2) for zero-copy forwarding.
	if tcpConn, ok := s.getUnderlyingTCPConn(w); ok {
		copied, err := io.Copy(tcpConn, s.Conn)
		return n + copied, err
	}

	// Fallback: use buffered copy for non-TCP or wrapped connections.
	bufPtr := relayBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer relayBufPool.Put(bufPtr)
	copied, err := io.CopyBuffer(w, s.Conn, buf)
	return n + copied, err
}

// getUnderlyingTCPConn returns the underlying *net.TCPConn if available.
// This enables splice(2) zero-copy forwarding after sniffing is complete.
func (s *ConnSniffer) getUnderlyingTCPConn(w io.Writer) (*net.TCPConn, bool) {
	// Fast path: check if w is already a *net.TCPConn
	if tcpConn, ok := w.(*net.TCPConn); ok {
		return tcpConn, true
	}
	// Indirect path: check if w implements UnderlyingConnProvider
	type underlyingConnProvider interface {
		UnwrapTCPConn() (*net.TCPConn, bool)
	}
	if ucp, ok := w.(underlyingConnProvider); ok {
		return ucp.UnwrapTCPConn()
	}
	return nil, false
}

// ReadFrom implements io.ReaderFrom.
//
// Called by io.Copy when ConnSniffer is the destination (server → client
// direction).  Bypasses the read buffer and writes directly to the underlying
// connection.
//
// We intentionally avoid io.Copy(s.Conn, r) here: net.TCPConn implements
// io.ReaderFrom, and its ReadFrom calls genericReadFrom which internally does
// io.Copy with a nil buf → make([]byte, 32768) heap allocation per connection.
// copyDirect uses an explicit caller-provided buffer and skips both WriterTo and ReaderFrom
// interface delegation, preventing that hidden allocation.
//
// Data flow: remote proxy/server → ConnSniffer (client)
func (s *ConnSniffer) ReadFrom(r io.Reader) (int64, error) {
	bufPtr := relayBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer relayBufPool.Put(bufPtr)
	return copyDirect(s.Conn, r, buf, nil)
}

// copyDirect copies from src to dst using the provided buf without delegating
// to io.WriterTo or io.ReaderFrom interfaces. This prevents stdlib wrappers
// (e.g. net.TCPConn.ReadFrom) from silently heap-allocating their own buffers.
// record, when non-nil, observes every successfully written chunk.
func copyDirect(dst io.Writer, src io.Reader, buf []byte, record func(int64)) (written int64, err error) {
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			written += int64(nw)
			if nw > 0 && record != nil {
				record(int64(nw))
			}
			if ew != nil {
				return written, ew
			}
			if nw < nr {
				return written, io.ErrShortWrite
			}
		}
		if er != nil {
			if er != io.EOF {
				err = er
			}
			return
		}
	}
}

// UnwrapTCPConn returns the underlying *net.TCPConn if available.
// This allows the relay code to use splice(2) after sniffing is complete.
func (s *ConnSniffer) UnwrapTCPConn() (*net.TCPConn, bool) {
	if s == nil || s.Conn == nil {
		return nil, false
	}
	// Directly check if the underlying connection is a TCP conn
	if tcpConn, ok := s.Conn.(*net.TCPConn); ok {
		return tcpConn, true
	}
	// Check for nested wrappers
	type underlyingConnProvider interface {
		UnwrapTCPConn() (*net.TCPConn, bool)
	}
	if ucp, ok := s.Conn.(underlyingConnProvider); ok {
		return ucp.UnwrapTCPConn()
	}
	return nil, false
}
