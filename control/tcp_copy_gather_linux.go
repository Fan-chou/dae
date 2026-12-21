//go:build linux

package control

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/daeuniverse/outbound/netproxy"
	"golang.org/x/sys/unix"
)

var (
	relayWritevFunc = unix.Writev
)

const relayGatherInlineSegmentCap = 8

var relayGatherWriteEnabled = true

func relayTakeSourceSegments(src netproxy.Conn, scratch *[relayGatherInlineSegmentCap][]byte) [][]byte {
	if segmentSource, ok := src.(relaySegmentSource); ok {
		segments := relayNonEmptySegments(segmentSource.TakeRelaySegments())
		if len(segments) > 0 {
			return segments
		}
	}
	if prefixSource, ok := src.(relayPrefixSource); ok {
		prefix := prefixSource.TakeRelayPrefix()
		if len(prefix) > 0 {
			scratch[0] = prefix
			return scratch[:1]
		}
	}
	return nil
}

func relayBuildWriteSegments(prefixSegs [][]byte, body []byte, scratch *[relayGatherInlineSegmentCap + 1][]byte) [][]byte {
	if len(prefixSegs) == 0 {
		if len(body) == 0 {
			return nil
		}
		scratch[0] = body
		return scratch[:1]
	}

	extra := 0
	if len(body) > 0 {
		extra = 1
	}
	total := len(prefixSegs) + extra

	if total <= len(scratch) {
		copy(scratch[:], prefixSegs)
		if extra == 1 {
			scratch[len(prefixSegs)] = body
		}
		return scratch[:total]
	}

	if extra == 0 {
		return prefixSegs
	}

	writeSegs := make([][]byte, 0, total)
	writeSegs = append(writeSegs, prefixSegs...)
	writeSegs = append(writeSegs, body)
	return writeSegs
}

func tryRelayGatherWrite(ctx context.Context, dst netproxy.Conn, src netproxy.Conn, record func(int64), onActive func(int64)) (written int64, err error, ok bool) {
	record = normalizeTrafficRecord(record)
	onActive = normalizeTrafficRecord(onActive)
	if !relayGatherWriteEnabled {
		return 0, nil, false
	}
	if err := ctx.Err(); err != nil {
		return 0, err, true
	}
	var sourceSegScratch [relayGatherInlineSegmentCap][]byte
	segments := relayTakeSourceSegments(src, &sourceSegScratch)
	if len(segments) == 0 {
		return 0, nil, false
	}
	bufPtr := relayCopyBufferPool.Get().(*[]byte)
	buf := *bufPtr
	bufReturned := false
	returnBuf := func() {
		if !bufReturned {
			bufReturned = true
			relayCopyBufferPool.Put(bufPtr)
		}
	}
	defer returnBuf()

	var (
		body    []byte
		readErr error
	)

	if srcTCP, ok := relayGatherWriteTCPConn(src); ok && relayGatherReadKeepsPrefix(src, len(buf)) {
		pending, err := tcpConnHasPendingReadData(srcTCP)
		if err != nil {
			return 0, err, true
		}
		if pending {
			nr, er := src.Read(buf)
			if nr > 0 {
				body = buf[:nr]
			}
			readErr = er
		}
	}

	var writeSegScratch [relayGatherInlineSegmentCap + 1][]byte
	writeSegs := relayBuildWriteSegments(segments, body, &writeSegScratch)

	nw, err := relayGatherWriteTo(dst, writeSegs)
	written += int64(nw)
	if nw > 0 {
		onActive(int64(nw))
	}
	if nw > 0 {
		record(int64(nw))
	}
	if err != nil {
		return written, err, true
	}

	if readErr != nil {
		if readErr == io.EOF {
			return written, nil, true
		}
		return written, readErr, true
	}

	if cleanSrc, cleanErr, peeled := peelCleanRelaySource(src); peeled {
		if cleanErr != nil {
			if cleanErr == io.EOF {
				return written, nil, true
			}
			return written, cleanErr, true
		}
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr, true
		}
		if dstTCP, dstOk := unwrapRelayTCPConn(dst); dstOk {
			if srcTCP, srcOk := unwrapRelayTCPConn(cleanSrc); srcOk {
				returnBuf()
				n, err := relayFastCopy(ctx, dstTCP, srcTCP, record, onActive)
				return written + n, err, true
			}
		}
		n, err := relayCopyLoop(ctx, dst, cleanSrc, buf, record, onActive)
		return written + n, err, true
	}

	if continuationSource, ok := src.(relayContinuationSource); ok {
		// Check context cancellation. relayCore.run ensures ctx is never nil.
		if cerr := ctx.Err(); cerr != nil {
			return written, cerr, true
		}
		n, err := continuationSource.CopyRelayRemainder(ctx, dst, buf, record, onActive)
		return written + n, err, true
	}

	n, err := relayCopyLoop(ctx, dst, src, buf, record, onActive)
	return written + n, err, true
}

func peelCleanRelaySource(src netproxy.Conn) (netproxy.Conn, error, bool) {
	cur := src
	peeled := false
	for range relayConnChainMaxDepth {
		cleanProvider, ok := cur.(relayCleanUnderlyingSource)
		if !ok {
			break
		}
		next, err, clean := cleanProvider.RelayCleanUnderlying()
		if !clean {
			if !peeled {
				return nil, nil, false
			}
			break
		}
		peeled = true
		if err != nil {
			return nil, err, true
		}
		nextProxy, ok := next.(netproxy.Conn)
		if !ok {
			return nil, nil, false
		}
		cur = nextProxy
	}
	if !peeled {
		return nil, nil, false
	}
	return cur, nil, true
}

func relayGatherReadKeepsPrefix(src netproxy.Conn, bufferSize int) bool {
	if c, ok := src.(*bufioConn); ok && c.reader != nil {
		// TakeRelayPrefix aliases the drained reader buffer. bufio.Read only
		// bypasses that buffer if the destination is at least as large; a
		// smaller read would refill it and overwrite the pending prefix.
		return bufferSize >= c.reader.Size()
	}
	return true
}

func relayGatherWriteTCPConn(conn netproxy.Conn) (*net.TCPConn, bool) {
	return unwrapRelayTCPConn(conn)
}

func relayGatherWriteTo(dst netproxy.Conn, segs [][]byte) (written int, err error) {
	return relayGatherWriteToWithOptions(dst, segs, relayWrappedGatherEnabled)
}

func relayGatherWriteToWithOptions(dst netproxy.Conn, segs [][]byte, coalesce bool) (written int, err error) {
	if dstTCP, ok := relayGatherWriteTCPConn(dst); ok {
		if len(segs) == 1 && len(segs[0]) > 0 {
			// TCPConn.Write already handles partial writes and poller waits.
			return dstTCP.Write(segs[0])
		}
		rawConn, err := dstTCP.SyscallConn()
		if err != nil {
			return 0, err
		}
		return relayWritevAll(rawConn, segs)
	}

	segments := relayNonEmptySegments(segs)
	if len(segments) == 0 {
		return 0, nil
	}
	if coalesce {
		return relayCoalesceWrappedWrite(dst, segments)
	}

	buffers := net.Buffers(segments)
	n, err := buffers.WriteTo(dst)
	return int(n), err
}

func relayWritevAll(rawConn syscall.RawConn, segs [][]byte) (written int, err error) {
	segments := relayNonEmptySegments(segs)
	if len(segments) == 0 {
		return 0, nil
	}

	var writeErr error
	err = rawConn.Write(func(fd uintptr) bool {
		for len(segments) > 0 {
			n, err := relayWritevFunc(int(fd), segments)
			if n > 0 {
				written += n
				segments = relayAdvanceSegments(segments, n)
			}
			if err != nil {
				if errors.Is(err, syscall.EINTR) {
					continue
				}
				if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
					return false
				}
				writeErr = err
				return true
			}
			if n == 0 {
				writeErr = io.ErrShortWrite
				return true
			}
		}
		return true
	})
	if err != nil {
		return written, err
	}
	if writeErr != nil {
		return written, writeErr
	}
	return written, nil
}

func relayNonEmptySegments(segs [][]byte) [][]byte {
	filtered := segs[:0]
	for _, seg := range segs {
		if len(seg) == 0 {
			continue
		}
		filtered = append(filtered, seg)
	}
	return filtered
}

func relayAdvanceSegments(segs [][]byte, n int) [][]byte {
	for len(segs) > 0 && n > 0 {
		if n >= len(segs[0]) {
			n -= len(segs[0])
			segs = segs[1:]
			continue
		}
		segs[0] = segs[0][n:]
		return segs
	}
	return segs
}
func tcpConnHasPendingReadData(conn *net.TCPConn) (bool, error) {
	pending, err := tcpConnPendingBytes(conn)
	if err != nil {
		return false, err
	}
	return pending > 0, nil
}
