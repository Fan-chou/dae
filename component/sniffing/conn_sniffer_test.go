package sniffing

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

// splitReader feeds a TLS ClientHello in two fragments: the first read round
// returns only half of the payload (forcing ErrNeedMore), the second returns
// the remainder.
type splitReader struct {
	data []byte
	gave int
}

func (r *splitReader) Read(p []byte) (int, error) {
	if r.gave >= len(r.data) {
		return 0, io.EOF
	}
	end := len(r.data) / 2
	if r.gave > 0 {
		end = len(r.data)
	}
	n := copy(p, r.data[r.gave:end])
	r.gave += n
	return n, nil
}

func TestSnifferDataReadyAfterNeedMore(t *testing.T) {
	s := NewStreamSniffer(&splitReader{data: tlsStreamWindowsOdinGame}, 2*time.Second)
	defer func() { _ = s.Close() }()

	// SniffTcp loops internally across both fragments and succeeds. Relay can now read the prefix.
	domain, err := s.SniffTcp()
	if err != nil {
		t.Fatalf("multi-round sniff: unexpected error: %v", err)
	}
	if !strings.Contains(domain, "odin.game.daum.net") {
		t.Fatalf("sniffed domain %q, want odin.game.daum.net", domain)
	}

	select {
	case <-s.dataReady:
	default:
		t.Fatal("dataReady not closed after multi-round sniffing: TakeRelayPrefix would warn and skip")
	}
}

// TestTakeRelayPrefixSingleRound verifies the normal single-read path still
// closes dataReady before TakeRelayPrefix runs, and that the relay prefix
// carries the full buffered payload.
func TestTakeRelayPrefixSingleRound(t *testing.T) {
	hook := test.NewGlobal()
	defer hook.Reset()

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	sniffer := NewConnSniffer(server, 2*time.Second)
	hello := tlsCurlIpsb
	go func() {
		_, _ = client.Write(hello)
	}()
	domain, err := sniffer.SniffTcp()
	if err != nil {
		t.Fatalf("sniff error: %v", err)
	}
	if !strings.Contains(domain, "ip.sb") {
		t.Fatalf("sniffed domain %q, want ip.sb", domain)
	}
	if got := sniffer.TakeRelayPrefix(); len(got) != len(hello) {
		t.Fatalf("TakeRelayPrefix returned %d bytes, want %d (full ClientHello)", len(got), len(hello))
	}
	for _, entry := range hook.AllEntries() {
		if entry.Level == logrus.WarnLevel && strings.Contains(entry.Message, "TakeRelayPrefix") {
			t.Fatalf("unexpected TakeRelayPrefix warning: %s", entry.Message)
		}
	}
}

// TestConnSnifferTimeoutAllowsSubsequentRelayAndClearsDeadline verifies that a
// sniff timeout on a synchronous SetReadDeadline connection (e.g. SSH/SMTP
// server-speaks-first) does not latch dataError and clears the read deadline
// so subsequent relay reads succeed.
func TestConnSnifferTimeoutAllowsSubsequentRelayAndClearsDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	sniffer := NewConnSniffer(server, 30*time.Millisecond)
	defer func() { _ = sniffer.Close() }()

	_, err := sniffer.SniffTcp()
	if !errors.Is(err, ErrNotApplicable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SniffTcp err = %v, want ErrNotApplicable + context.DeadlineExceeded", err)
	}

	raw, relayErr, ok := sniffer.RelayCleanUnderlying()
	if !ok || relayErr != nil || raw != server {
		t.Fatalf("RelayCleanUnderlying = (%v, %v, %v), want (%v, nil, true)", raw, relayErr, ok, server)
	}

	// Wait past the original sniff deadline before sending client data to prove
	// the underlying conn's ReadDeadline was cleared.
	want := []byte("SSH-2.0-OpenSSH_9.0\r\n")
	go func() {
		time.Sleep(60 * time.Millisecond)
		_, _ = client.Write(want)
	}()

	buf := make([]byte, 64)
	n, err := sniffer.Read(buf)
	if err != nil {
		t.Fatalf("Read after sniff timeout failed: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("Read = %q, want %q", buf[:n], want)
	}
}

type partialThenErrConn struct {
	net.Conn
	payload []byte
	err     error
	calls   int
}

func (c *partialThenErrConn) Read(p []byte) (int, error) {
	c.calls++
	if c.calls == 1 {
		return copy(p, c.payload), nil
	}
	return 0, c.err
}
func (c *partialThenErrConn) SetReadDeadline(time.Time) error { return nil }

// TestSnifferReadDrainsBufferBeforeSurfacingLatchedError ensures buffered sniff
// bytes are drained across multiple short Read calls before any latched error
// is returned.
func TestSnifferReadDrainsBufferBeforeSurfacingLatchedError(t *testing.T) {
	wantErr := errors.New("connection reset by peer")
	payload := []byte("GET /index HTTP/1.1\r\nHost: exa")
	conn := &partialThenErrConn{payload: payload, err: wantErr}

	s := NewStreamSniffer(conn, time.Second)
	defer func() { _ = s.Close() }()

	if _, err := s.SniffTcp(); !errors.Is(err, wantErr) {
		t.Fatalf("SniffTcp err = %v, want %v", err, wantErr)
	}

	var got []byte
	chunk := make([]byte, 7)
	var finalErr error
	for {
		n, err := s.Read(chunk)
		if n > 0 {
			got = append(got, chunk[:n]...)
		}
		if err != nil {
			finalErr = err
			break
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("drained payload = %q, want %q", got, payload)
	}
	if !errors.Is(finalErr, wantErr) {
		t.Fatalf("final err = %v, want %v", finalErr, wantErr)
	}
}

type unsupportedDeadlineBlockingConn struct {
	release chan struct{}
}

func (c *unsupportedDeadlineBlockingConn) Read(p []byte) (int, error) {
	<-c.release
	return copy(p, []byte("late-bytes")), nil
}
func (c *unsupportedDeadlineBlockingConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *unsupportedDeadlineBlockingConn) Close() error                { return nil }
func (c *unsupportedDeadlineBlockingConn) LocalAddr() net.Addr         { return nil }
func (c *unsupportedDeadlineBlockingConn) RemoteAddr() net.Addr        { return nil }
func (c *unsupportedDeadlineBlockingConn) SetDeadline(time.Time) error {
	return errors.New("unsupported")
}
func (c *unsupportedDeadlineBlockingConn) SetReadDeadline(time.Time) error {
	return errors.New("unsupported")
}
func (c *unsupportedDeadlineBlockingConn) SetWriteDeadline(time.Time) error {
	return errors.New("unsupported")
}

// TestConnSnifferAsyncLingeringReaderDoesNotRaceRelay checks that when
// SetReadDeadline is unsupported and readStreamOnceAsync leaves a lingering
// background reader, relay helpers never touch s.buf or s.Conn concurrently.
func TestConnSnifferAsyncLingeringReaderDoesNotRaceRelay(t *testing.T) {
	release := make(chan struct{})
	conn := &unsupportedDeadlineBlockingConn{release: release}
	cs := NewConnSniffer(conn, 25*time.Millisecond)
	defer func() {
		close(release)
		_ = cs.Close()
	}()

	_, err := cs.SniffTcp()
	if !errors.Is(err, ErrNotApplicable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SniffTcp err = %v, want ErrNotApplicable + context.DeadlineExceeded", err)
	}

	if got := cs.TakeRelayPrefix(); got != nil {
		t.Fatalf("TakeRelayPrefix = %q, want nil while reader is lingering", got)
	}
	raw, relayErr, ok := cs.RelayCleanUnderlying()
	if !ok || raw != nil || !errors.Is(relayErr, context.DeadlineExceeded) {
		t.Fatalf("RelayCleanUnderlying = (%v, %v, %v), want (nil, DeadlineExceeded, true)", raw, relayErr, ok)
	}
	var b [16]byte
	if n, rErr := cs.Read(b[:]); n != 0 || !errors.Is(rErr, context.DeadlineExceeded) {
		t.Fatalf("Read = (%d, %v), want (0, DeadlineExceeded)", n, rErr)
	}
	var dst bytes.Buffer
	if n, wErr := cs.WriteTo(&dst); n != 0 || !errors.Is(wErr, context.DeadlineExceeded) {
		t.Fatalf("WriteTo = (%d, %v), want (0, DeadlineExceeded)", n, wErr)
	}
}

func TestTCPInspectionBoundAndReplay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []byte
		ok    bool
	}{
		{"exact", inspectionHTTP(maxTCPInspectionBytes + 2), true},
		{"over", inspectionHTTP(maxTCPInspectionBytes + 3), false},
		{"tls", append([]byte{22, 3, 3, 0xff, 0xff}, make([]byte, 65535)...), false},
	} {
		for _, async := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{true: "Async", false: "Deadline"}[async], func(t *testing.T) {
				c := &inspectionConn{chunk: 3011}
				c.input.Reset(tc.input)
				var r io.Reader = c
				if async {
					r = &c.input
				}
				s := NewStreamSniffer(r, time.Second)
				defer s.Close()
				s.buf.Grow(128 << 10) // oversized pooled buffers must not bypass the cap
				host, err := s.SniffTcp()
				if tc.ok && (err != nil || host != "example.com") || !tc.ok && !errors.Is(err, ErrNotApplicable) {
					t.Fatalf("host=%q err=%v", host, err)
				}
				if s.buf.Len() != maxTCPInspectionBytes {
					t.Fatalf("inspected %d", s.buf.Len())
				}
				got, err := io.ReadAll(s)
				if err != nil || !bytes.Equal(tc.input, got) {
					t.Fatalf("replayed %d/%d err=%v", len(got), len(tc.input), err)
				}
			})
		}
	}
}

type blockedPrefixWriter struct{ entered, release chan struct{} }

func (w blockedPrefixWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), io.ErrClosedPipe
}

func TestConnSnifferCloseWhileWritingPrefix(t *testing.T) {
	c := &inspectionConn{}
	c.input.Reset(inspectionHTTP(256))
	s := NewConnSniffer(c, time.Second)
	if _, err := s.SniffTcp(); err != nil {
		t.Fatal(err)
	}
	w := blockedPrefixWriter{make(chan struct{}), make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, err := s.WriteTo(w); done <- err }()
	<-w.entered
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("Close blocked on destination write")
	}
	close(w.release)
	if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

type blockingSniffReader struct{ entered, release chan struct{} }

func (r blockingSniffReader) Read([]byte) (int, error) {
	close(r.entered)
	<-r.release
	return 0, io.EOF
}

func TestTCPInspectionCloseDuringAsyncRead(t *testing.T) {
	r := blockingSniffReader{make(chan struct{}), make(chan struct{})}
	defer close(r.release)
	s := NewStreamSniffer(r, time.Minute)
	done := make(chan error, 1)
	go func() { _, err := s.SniffTcp(); done <- err }()
	<-r.entered
	go s.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("sniff error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the outstanding sniff")
	}
}
