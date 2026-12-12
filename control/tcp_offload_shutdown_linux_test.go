//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only
package control

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/require"
)

func TestTCPOffloadIneligibleKeepsPrefix(t *testing.T) {
	left, _ := offloadTCPPair(t)
	src := &prefixedConn{Conn: left, prefix: []byte("hello")}
	right, peer := net.Pipe()
	defer right.Close()
	defer peer.Close()
	require.NoError(t, right.SetWriteDeadline(time.Now().Add(200*time.Millisecond)))
	ok, reason, err := (&tcpRelayOffloadRuntime{}).run(context.Background(), src, right, nil, nil, nil)
	require.NoError(t, err)
	require.False(t, ok)
	require.Contains(t, reason, "right connection")
	require.Equal(t, []byte("hello"), src.TakeRelayPrefix())
}

type partialDrainWriter int

func (n partialDrainWriter) Write([]byte) (int, error) { return int(n), io.ErrClosedPipe }

func TestTCPOffloadDrainFailureIsTerminal(t *testing.T) {
	for _, accepted := range []int{0, 2} {
		src, client := offloadTCPPair(t)
		_, err := client.Write([]byte("request"))
		require.NoError(t, err)
		require.Eventually(t, func() bool { n, _ := tcpConnPendingBytes(src); return n == 7 }, time.Second, time.Millisecond)
		var recorded int64
		err = drainOffloadDirection(src, partialDrainWriter(accepted), func(n int64) { recorded += n })
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.False(t, errors.Is(err, errTCPRelayOffloadUnavailable))
		require.Equal(t, int64(accepted), recorded)
	}
}

func TestTCPOffloadAbortRecordsFinalBytes(t *testing.T) {
	coll := loadOffloadVerifyCollection(t)
	defer coll.Close()
	fast := coll.Maps["fast_sock"]
	lnk, err := link.AttachRawLink(link.RawLinkOptions{Target: fast.FD(), Program: coll.Programs["tcp_offload_redirect"], Attach: ebpf.AttachSkSKBStreamVerdict})
	require.NoError(t, err)
	defer lnk.Close()
	left, client := offloadTCPPair(t)
	right, server := offloadTCPPair(t)
	m := NewSessionManager(context.Background())
	defer m.Close()
	rt := newEgressRuntime(nil, nil)
	defer rt.releaseOwner()
	f, err := m.adoptTCP(left, right, TcpFlowBinding{}, rt, nil, client.LocalAddr().(*net.TCPAddr).AddrPort(), server.LocalAddr().(*net.TCPAddr).AddrPort())
	require.NoError(t, err)
	task := establishedTCPTask{flow: f, left: left, right: right, offload: &tcpRelayOffloadRuntime{maps: [3]*ebpf.Map{fast, coll.Maps["tcp_offload_pause"], coll.Maps["tcp_offload_sent"]}}}
	done := make(chan error, 1)
	go func() { _, _, err := task.tryOffload(); done <- err }()
	require.Eventually(t, f.offloaded.Load, time.Second, time.Millisecond)
	_, err = client.Write([]byte("request"))
	require.NoError(t, err)
	data := make([]byte, 7)
	_, err = io.ReadFull(server, data)
	require.NoError(t, err)
	require.Equal(t, "request", string(data))
	start := time.Now()
	require.NoError(t, f.abort())
	require.Less(t, time.Since(start), 500*time.Millisecond)
	require.NoError(t, <-done)
	require.False(t, f.offloaded.Load())
	closed := m.accounting.SnapshotClosed(1, AdminConnectionFilter{}).Flows
	require.Len(t, closed, 1)
	require.True(t, closed[0].Offloaded)
	require.Equal(t, uint64(len(data)), closed[0].Upload)
}

func TestTCPOffloadRollingTimeouts(t *testing.T) {
	for _, half := range []bool{false, true} {
		left, client := offloadTCPPair(t)
		right, server := offloadTCPPair(t)
		lfd, err := tcpConnFD(left)
		require.NoError(t, err)
		rfd, err := tcpConnFD(right)
		require.NoError(t, err)
		s := &tcpRelayOffloadSession{left: left, right: right, leftFD: lfd, rightFD: rfd}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		idle, halfLimit := 150*time.Millisecond, time.Duration(0)
		if half {
			idle, halfLimit = 0, idle
			require.NoError(t, client.CloseWrite())
		}
		done := make(chan error, 1)
		go func() { _, _, err := s.runWithTimeouts(ctx, idle, halfLimit); done <- err }()
		for range 5 {
			time.Sleep(45 * time.Millisecond)
			_, err := server.Write([]byte("x"))
			require.NoError(t, err)
			_, err = io.ReadFull(client, make([]byte, 1))
			require.NoError(t, err)
		}
		err = <-done
		ctxErr := ctx.Err()
		cancel()
		require.NoError(t, err)
		require.NoError(t, ctxErr, "timeout failed to reclaim idle flow")
	}
}
