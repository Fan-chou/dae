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

// TestSnifferDataReadyReopenAfterNeedMore guards the dataReady/Once pairing
// across multi-round stream sniffing. SniffTcp's loop reads fragment by
// fragment: readStreamOnce closes the current dataReady as soon as a round's
// data arrives, then ErrNeedMore (incomplete TLS record) installs a fresh
// dataReady channel. The fresh channel's Once must be reset too, otherwise
// closeDataReady never closes it and TakeRelayPrefix logs an
// abnormal-sniff-state warning on every multi-round connection.
func TestSnifferDataReadyReopenAfterNeedMore(t *testing.T) {
	s := &Sniffer{}
	s.reset(true, &splitReader{data: tlsStreamWindowsOdinGame}, nil, nil, 2*time.Second)
	defer func() { _ = s.Close() }()

	// SniffTcp loops internally across both fragments and succeeds. After
	// the loop the current dataReady (the one rebuilt on ErrNeedMore) must
	// be closed; without the Once reset it stays open forever.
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
