//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func TestTCPOffloadPolicyForRAM(t *testing.T) {
	cases := []struct {
		ramMiB       uint64
		wantFlowMiB  uint64
		wantGlobMiB  uint64
		wantFloorMiB uint64
		wantRecMiB   uint64
	}{
		{512, 4, 24, 150, 192},
		{977, 4, 24, 150, 192},
		{1536, 4, 24, 150, 192},
		{2048, 32, 64, 204, 268},
		{8192, 32, 256, 256, 320},
		{32768, 32, 256, 256, 320},
	}
	for _, tc := range cases {
		p := tcpOffloadPolicyForRAM(tc.ramMiB << 20)
		if p.PerFlowCap != tc.wantFlowMiB<<20 {
			t.Fatalf("ram=%dMiB PerFlowCap=%d want %d", tc.ramMiB, p.PerFlowCap, tc.wantFlowMiB<<20)
		}
		if p.GlobalBudget != tc.wantGlobMiB<<20 {
			t.Fatalf("ram=%dMiB GlobalBudget=%d want %d", tc.ramMiB, p.GlobalBudget, tc.wantGlobMiB<<20)
		}
		wantFloor := (tc.ramMiB << 20) / 10
		if tc.ramMiB <= 1536 {
			wantFloor = 150 << 20
		} else if wantFloor > 256<<20 {
			wantFloor = 256 << 20
		}
		if p.MemAvailFloor != wantFloor {
			t.Fatalf("ram=%dMiB MemAvailFloor=%d want %d", tc.ramMiB, p.MemAvailFloor, wantFloor)
		}
		if tc.ramMiB <= 1536 && p.MemAvailRecover != 192<<20 {
			t.Fatalf("ram=%dMiB MemAvailRecover=%d want %d", tc.ramMiB, p.MemAvailRecover, 192<<20)
		}
		if tc.ramMiB > 1536 && p.MemAvailRecover != wantFloor+tcpOffloadMemRecoverHysteresis {
			t.Fatalf("ram=%dMiB MemAvailRecover=%d want %d", tc.ramMiB, p.MemAvailRecover, wantFloor+tcpOffloadMemRecoverHysteresis)
		}
	}
}

func TestParseMemAvailableBytes(t *testing.T) {
	arch := "MemTotal:       10163456 kB\nMemFree:         1099264 kB\nMemAvailable:    5868544 kB\nBuffers:          123456 kB\n"
	if got, ok := parseMemAvailableBytes([]byte(arch)); !ok || got != 5868544*1024 {
		t.Fatalf("arch meminfo: got=%d ok=%v", got, ok)
	}
	openwrt := "MemTotal:        1000448 kB\nMemAvailable:\t  547225 kB\n"
	if got, ok := parseMemAvailableBytes([]byte(openwrt)); !ok || got != 547225*1024 {
		t.Fatalf("openwrt meminfo: got=%d ok=%v", got, ok)
	}
	if _, ok := parseMemAvailableBytes([]byte("MemTotal: 1024 kB\nMemFree: 512 kB\n")); ok {
		t.Fatal("missing MemAvailable must return ok=false")
	}
	for _, bad := range []string{"MemAvailable: abc kB\n", "MemAvailable: 123 MB\n", "MemAvailable:\n"} {
		if _, ok := parseMemAvailableBytes([]byte(bad)); ok {
			t.Fatalf("malformed %q must return ok=false", bad)
		}
	}
}

func TestTCPOffloadCoordinatorMemPressureHysteresis(t *testing.T) {
	var avail atomic.Uint64
	avail.Store(256 << 20)
	coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(977<<20), func() (uint64, error) {
		return avail.Load(), nil
	})
	base := time.Now()
	if coord.refreshMemPressure(base) {
		t.Fatal("256 MiB must not trigger pressure")
	}
	avail.Store(149 << 20)
	if coord.refreshMemPressure(base.Add(100 * time.Millisecond)) {
		t.Fatal("rate limit must defer refresh within 500ms")
	}
	if !coord.refreshMemPressure(base.Add(tcpOffloadMemCheckInterval)) {
		t.Fatal("149 MiB must trigger pressure")
	}
	avail.Store(170 << 20)
	if !coord.refreshMemPressure(base.Add(2 * tcpOffloadMemCheckInterval)) {
		t.Fatal("170 MiB must hold pressure under hysteresis (recover at 192 MiB)")
	}
	avail.Store(192 << 20)
	if coord.refreshMemPressure(base.Add(3 * tcpOffloadMemCheckInterval)) {
		t.Fatal("192 MiB must clear pressure")
	}
}

func TestTCPOffloadCoordinatorGlobalBudgetAdmission(t *testing.T) {
	coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(977<<20), func() (uint64, error) {
		return 512 << 20, nil
	})
	if ok, reason := coord.allowAdmission(nil); !ok {
		t.Fatalf("empty budget rejected: %s", reason)
	}
	coord.updateSessionBacklog(0, 23<<20)
	if ok, reason := coord.allowAdmission(nil); !ok {
		t.Fatalf("23 MiB below 24 MiB rejected: %s", reason)
	}
	coord.updateSessionBacklog(23<<20, 24<<20)
	if ok, reason := coord.allowAdmission(nil); ok || reason != "global backlog budget exceeded" {
		t.Fatalf("24 MiB at budget: ok=%v reason=%q", ok, reason)
	}
	coord.updateSessionBacklog(24<<20, 10<<20)
	if ok, reason := coord.allowAdmission(nil); !ok {
		t.Fatalf("recovery after drain rejected: %s", reason)
	}
}

func attachOffloadVerdictForTest(t *testing.T) (*ebpf.Collection, tcpOffloadMaps) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF load/attach")
	}
	coll := loadOffloadVerifyCollection(t)
	t.Cleanup(func() { coll.Close() })
	fast := coll.Maps["fast_sock"]
	vl, err := link.AttachRawLink(link.RawLinkOptions{
		Target:  fast.FD(),
		Program: coll.Programs["tcp_offload_redirect"],
		Attach:  ebpf.AttachSkSKBStreamVerdict,
	})
	if err != nil {
		t.Fatalf("attach verdict: %v", err)
	}
	t.Cleanup(func() { _ = vl.Close() })
	return coll, offloadMapsFromCollection(coll)
}

func measurePairBacklog(left, right *net.TCPConn, leftRxBase, rightRxBase uint64, txBase [2]uint64) (uint64, error) {
	conns := [2]*net.TCPConn{left, right}
	bases := [2]uint64{leftRxBase, rightRxBase}
	var total uint64
	for i, src := range conns {
		pending, err := tcpConnPendingBytes(src)
		if err != nil {
			return 0, err
		}
		srcInfo, err := tcpConnInfo(src)
		if err != nil {
			return 0, err
		}
		rx := srcInfo.Bytes_received
		if srcInfo.State == 8 || srcInfo.State == 9 || srcInfo.State == 11 || srcInfo.State == 6 || srcInfo.State == 7 {
			if rx > 0 {
				rx--
			}
		}
		dst := conns[1-i]
		info, err := tcpConnInfo(dst)
		if err != nil {
			return 0, err
		}
		queued, err := tcpConnOutQueue(dst)
		if err != nil {
			return 0, err
		}
		if pending < 0 || queued < 0 || rx < bases[i] {
			continue
		}
		received := rx - bases[i]
		if received <= uint64(pending) {
			continue
		}
		consumed := received - uint64(pending)
		accepted := info.Bytes_acked + uint64(queued)
		var sent uint64
		if accepted > txBase[1-i] {
			sent = accepted - txBase[1-i]
		}
		if consumed > sent {
			total += consumed - sent
		}
	}
	return total, nil
}

func countMapEntries(t *testing.T, m *ebpf.Map) int {
	t.Helper()
	var key bpfTuplesKey
	val := make([]byte, m.ValueSize())
	n := 0
	it := m.Iterate()
	for it.Next(&key, &val) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate map: %v", err)
	}
	return n
}

func readOffloadStats(t *testing.T, m *ebpf.Map) bpfTcpOffloadStatsVal {
	t.Helper()
	var st bpfTcpOffloadStatsVal
	key := uint32(0)
	if err := m.Lookup(&key, &st); err != nil {
		t.Fatalf("lookup stats: %v", err)
	}
	return st
}

func makePayloadPattern(size int, seed byte) []byte {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte(i*31+int(seed)*17) ^ seed
	}
	return buf
}

func stalledTCPPair(t *testing.T) (client, left, right, server *net.TCPConn) {
	t.Helper()
	client, left = offloadTCPPair(t)
	right, server = offloadTCPPair(t)
	for _, c := range []*net.TCPConn{client, left, right, server} {
		if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := right.SetWriteBuffer(32768); err != nil {
		t.Fatal(err)
	}
	if err := server.SetReadBuffer(32768); err != nil {
		t.Fatal(err)
	}
	return client, left, right, server
}

func TestTCPOffloadBPFPerFlowHardCap(t *testing.T) {
	_, maps := attachOffloadVerdictForTest(t)
	coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(977<<20), func() (uint64, error) {
		return 512 << 20, nil
	})
	client, left, right, server := stalledTCPPair(t)
	s, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, left, right, func(int64) {}, func(int64) {})
	if err != nil {
		t.Fatal(err)
	}
	leftKey, rightKey := s.leftKey, s.rightKey
	leftRxBase, rightRxBase, txBase := s.leftRxBase, s.rightRxBase, s.txBase

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		_, _, err := s.Run(ctx)
		runDone <- err
	}()

	const totalBytes = 32 << 20
	wantHash := sha256.New()
	writeDone := make(chan error, 1)
	go func() {
		chunk := makePayloadPattern(64<<10, 0x42)
		for sent := 0; sent < totalBytes; sent += len(chunk) {
			chunk[0] = byte(sent >> 16)
			wantHash.Write(chunk)
			if _, err := client.Write(chunk); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- client.CloseWrite()
	}()

	var peak uint64
	var sawBPFPause uint8
	deadline := time.Now().Add(450 * time.Millisecond)
	for time.Now().Before(deadline) {
		bl, err := measurePairBacklog(left, right, leftRxBase, rightRxBase, txBase)
		if err == nil && bl > peak {
			peak = bl
		}
		var st bpfTcpOffloadStateVal
		if err := maps.state.Lookup(&leftKey, &st); err == nil && st.Paused != 0 {
			sawBPFPause = st.Paused
		}
		if sawBPFPause == 0 {
			if err := maps.state.Lookup(&rightKey, &st); err == nil && st.Paused != 0 {
				sawBPFPause = st.Paused
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	stats := readOffloadStats(t, maps.stats)
	if sawBPFPause != tcpOffloadPauseBPFFlow {
		t.Fatalf("expected BPF per-flow pause (%d), got %d (peak=%d stats=%+v)", tcpOffloadPauseBPFFlow, sawBPFPause, peak, stats)
	}
	if stats.FlowFuses < 1 {
		t.Fatalf("expected FlowFuses >= 1, got %+v", stats)
	}
	if peak > 6<<20 {
		t.Fatalf("per-flow backlog exceeded bound: peak=%d (want <= %d)", peak, 6<<20)
	}
	t.Logf("per-flow cap OK: peak=%.2f MiB flow_fuses=%d pause_reason=%d", float64(peak)/(1<<20), stats.FlowFuses, sawBPFPause)

	// Resume reader and verify 100% integrity across userspace fallback handoff.
	if err := server.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	gotHash := sha256.New()
	if n, err := io.CopyN(gotHash, server, totalBytes); err != nil {
		t.Fatalf("read drained stream %d: %v", n, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("writer error: %v", err)
	}
	if !bytes.Equal(gotHash.Sum(nil), wantHash.Sum(nil)) {
		t.Fatal("SHA256 mismatch across BPF fuse + fallback handoff")
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("session Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("session failed to exit gracefully")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("session Close: %v", err)
	}
	for name, m := range map[string]*ebpf.Map{
		"fast_sock":         maps.fastSock,
		"tcp_offload_pause": maps.pause,
		"tcp_offload_state": maps.state,
	} {
		if n := countMapEntries(t, m); n != 0 {
			t.Fatalf("map %s leaked %d entries after Close", name, n)
		}
	}
}

func TestTCPOffloadGlobalBudgetMultiFlowCap(t *testing.T) {
	_, maps := attachOffloadVerdictForTest(t)
	policy := tcpOffloadPolicyForRAM(977 << 20)
	coord := newTCPOffloadCoordinator(policy, func() (uint64, error) {
		return 512 << 20, nil
	})
	const numFlows = 20
	const perFlowBytes = 16 << 20
	type flowInfo struct {
		client, left, right, server *net.TCPConn
		s                           *tcpRelayOffloadSession
		lrx, rrx                    uint64
		txBase                      [2]uint64
		wantHash                    []byte
		writeDone                   chan error
		runDone                     chan error
	}
	flows := make([]*flowInfo, numFlows)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for i := range numFlows {
		client, left, right, server := stalledTCPPair(t)
		s, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, left, right, func(int64) {}, func(int64) {})
		if err != nil {
			t.Fatalf("flow %d session: %v", i, err)
		}
		f := &flowInfo{
			client:    client,
			left:      left,
			right:     right,
			server:    server,
			s:         s,
			lrx:       s.leftRxBase,
			rrx:       s.rightRxBase,
			txBase:    s.txBase,
			writeDone: make(chan error, 1),
			runDone:   make(chan error, 1),
		}
		flows[i] = f
		go func() {
			_, _, err := s.Run(ctx)
			f.runDone <- err
		}()
	}

	var startWG sync.WaitGroup
	startWG.Add(1)
	for i, f := range flows {
		seed := byte(i + 1)
		go func(f *flowInfo, seed byte) {
			startWG.Wait()
			h := sha256.New()
			chunk := makePayloadPattern(64<<10, seed)
			for sent := 0; sent < perFlowBytes; sent += len(chunk) {
				chunk[0] = byte(sent >> 16)
				h.Write(chunk)
				if _, err := f.client.Write(chunk); err != nil {
					f.writeDone <- err
					return
				}
			}
			f.wantHash = h.Sum(nil)
			f.writeDone <- f.client.CloseWrite()
		}(f, seed)
	}
	startWG.Done()

	var peakTotal uint64
	rejected := false
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		var sum uint64
		for _, f := range flows {
			if bl, err := measurePairBacklog(f.left, f.right, f.lrx, f.rrx, f.txBase); err == nil {
				sum += bl
			}
		}
		if sum > peakTotal {
			peakTotal = sum
		}
		if !rejected && coord.globalBacklog.Load() >= int64(policy.GlobalBudget) {
			extraLeft, _ := offloadTCPPair(t)
			extraRight, _ := offloadTCPPair(t)
			pc := &prefixedConn{Conn: extraLeft, prefix: []byte("keep-prefix")}
			ok, reason, err := (&tcpRelayOffloadRuntime{maps: maps, coord: coord}).run(context.Background(), pc, extraRight, nil, nil, nil)
			if err != nil || ok || reason != "global backlog budget exceeded" {
				t.Fatalf("21st admission: ok=%v reason=%q err=%v", ok, reason, err)
			}
			if !bytes.Equal(pc.TakeRelayPrefix(), []byte("keep-prefix")) {
				t.Fatal("rejected admission consumed prefix")
			}
			rejected = true
		}
		time.Sleep(5 * time.Millisecond)
	}

	stats := readOffloadStats(t, maps.stats)
	t.Logf("20-flow storm: peak_total=%.2f MiB (offered=320 MiB) flow_fuses=%d global_fuses=%d go_global_backlog=%.2f MiB admitted_rejected=%v",
		float64(peakTotal)/(1<<20), stats.FlowFuses, stats.GlobalFuses, float64(coord.globalBacklog.Load())/(1<<20), rejected)
	if peakTotal > 34<<20 {
		t.Fatalf("20-flow aggregate backlog exceeded bound: %.2f MiB (want <= 34 MiB)", float64(peakTotal)/(1<<20))
	}
	if stats.FlowFuses+stats.GlobalFuses == 0 {
		t.Fatalf("expected BPF fuses during 20-flow storm, got %+v", stats)
	}

	var drainWG sync.WaitGroup
	errs := make(chan error, numFlows)
	for i, f := range flows {
		drainWG.Add(1)
		go func(i int, f *flowInfo) {
			defer drainWG.Done()
			_ = f.server.SetReadBuffer(1 << 20)
			h := sha256.New()
			if n, err := io.CopyN(h, f.server, perFlowBytes); err != nil {
				errs <- fmt.Errorf("flow %d read %d: %w", i, n, err)
				return
			}
			if err := <-f.writeDone; err != nil {
				errs <- fmt.Errorf("flow %d write: %w", i, err)
				return
			}
			if !bytes.Equal(h.Sum(nil), f.wantHash) {
				errs <- fmt.Errorf("flow %d SHA256 mismatch", i)
				return
			}
			_ = f.server.CloseWrite()
			select {
			case err := <-f.runDone:
				if err != nil {
					errs <- fmt.Errorf("flow %d Run: %w", i, err)
				}
			case <-time.After(10 * time.Second):
				errs <- fmt.Errorf("flow %d Run timeout", i)
			}
			_ = f.s.Close()
		}(i, f)
	}
	drainWG.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for name, m := range map[string]*ebpf.Map{
		"fast_sock":         maps.fastSock,
		"tcp_offload_pause": maps.pause,
		"tcp_offload_state": maps.state,
	} {
		if n := countMapEntries(t, m); n != 0 {
			t.Fatalf("map %s leaked %d entries after 20-flow storm", name, n)
		}
	}
}

func TestTCPOffloadHealthyFlowZeroFalsePositive(t *testing.T) {
	t.Run("RouterPolicyPaced250MBps", func(t *testing.T) {
		_, maps := attachOffloadVerdictForTest(t)
		coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(977<<20), func() (uint64, error) {
			return 512 << 20, nil
		})
		client, left := offloadTCPPair(t)
		right, server := offloadTCPPair(t)
		s, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, left, right, func(int64) {}, func(int64) {})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		runDone := make(chan error, 1)
		go func() { _, _, err := s.Run(ctx); runDone <- err }()

		const total = 64 << 20
		chunk := makePayloadPattern(64<<10, 0x77)
		want := sha256.New()
		writeDone := make(chan error, 1)
		go func() {
			ticker := time.NewTicker(250 * time.Microsecond) // ~256 MiB/s
			defer ticker.Stop()
			for sent := 0; sent < total; sent += len(chunk) {
				<-ticker.C
				chunk[0] = byte(sent >> 16)
				want.Write(chunk)
				if _, err := client.Write(chunk); err != nil {
					writeDone <- err
					return
				}
			}
			writeDone <- client.CloseWrite()
		}()
		got := sha256.New()
		if _, err := io.CopyN(got, server, total); err != nil {
			t.Fatal(err)
		}
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Fatal("SHA256 mismatch")
		}
		_ = server.CloseWrite()
		if err := <-runDone; err != nil {
			t.Fatal(err)
		}
		if s.fused {
			t.Fatalf("healthy paced stream falsely fused (reason=%d)", s.fuseReason)
		}
		stats := readOffloadStats(t, maps.stats)
		if stats.FlowFuses != 0 || stats.GlobalFuses != 0 || stats.MemFuses != 0 {
			t.Fatalf("unexpected BPF fuses on healthy flow: %+v", stats)
		}
	})

	t.Run("HealthyBesideSaturatedSiblings", func(t *testing.T) {
		_, maps := attachOffloadVerdictForTest(t)
		policy := tcpOffloadPolicyForRAM(977 << 20)
		coord := newTCPOffloadCoordinator(policy, func() (uint64, error) {
			return 512 << 20, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		type stalled struct {
			c, s *net.TCPConn
			sess *tcpRelayOffloadSession
			done chan error
		}
		siblings := make([]stalled, 10)
		for i := range siblings {
			c, l, r, srv := stalledTCPPair(t)
			sess, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, l, r, func(int64) {}, func(int64) {})
			if err != nil {
				t.Fatal(err)
			}
			st := stalled{c: c, s: srv, sess: sess, done: make(chan error, 1)}
			siblings[i] = st
			go func() { _, _, err := sess.Run(ctx); st.done <- err }()
			go func(c *net.TCPConn) {
				buf := make([]byte, 64<<10)
				for range 128 {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}(c)
		}
		time.Sleep(300 * time.Millisecond)

		hc, hl := offloadTCPPair(t)
		hr, hs := offloadTCPPair(t)
		healthy, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, hl, hr, func(int64) {}, func(int64) {})
		if err != nil {
			t.Fatal(err)
		}
		defer healthy.Close()
		hDone := make(chan error, 1)
		go func() { _, _, err := healthy.Run(ctx); hDone <- err }()

		const total = 16 << 20
		chunk := makePayloadPattern(32<<10, 0x99)
		want := sha256.New()
		wDone := make(chan error, 1)
		go func() {
			for sent := 0; sent < total; sent += len(chunk) {
				want.Write(chunk)
				if _, err := hc.Write(chunk); err != nil {
					wDone <- err
					return
				}
				time.Sleep(150 * time.Microsecond)
			}
			wDone <- hc.CloseWrite()
		}()
		got := sha256.New()
		if _, err := io.CopyN(got, hs, total); err != nil {
			t.Fatal(err)
		}
		if err := <-wDone; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Fatal("healthy sibling SHA256 mismatch")
		}
		_ = hs.CloseWrite()
		if err := <-hDone; err != nil {
			t.Fatal(err)
		}
		if healthy.fused {
			t.Fatalf("healthy flow beside stalled siblings falsely fused (reason=%d)", healthy.fuseReason)
		}
		cancel()
		for _, st := range siblings {
			<-st.done
			_ = st.sess.Close()
		}
	})

	t.Run("DefaultPolicyBalanced500MBps", func(t *testing.T) {
		_, maps := attachOffloadVerdictForTest(t)
		coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(8<<30), func() (uint64, error) {
			return 4 << 30, nil
		})
		client, left := offloadTCPPair(t)
		right, server := offloadTCPPair(t)
		_ = client.SetDeadline(time.Now().Add(20 * time.Second))
		_ = server.SetDeadline(time.Now().Add(20 * time.Second))
		s, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, left, right, func(int64) {}, func(int64) {})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		runDone := make(chan error, 1)
		go func() { _, _, err := s.Run(ctx); runDone <- err }()

		const total = 128 << 20
		chunk := makePayloadPattern(128<<10, 0x55)
		want := sha256.New()
		wDone := make(chan error, 1)
		go func() {
			ticker := time.NewTicker(250 * time.Microsecond) // ~512 MiB/s (~4 Gbps)
			defer ticker.Stop()
			for sent := 0; sent < total; sent += len(chunk) {
				<-ticker.C
				chunk[0] = byte(sent >> 17)
				want.Write(chunk)
				if _, err := client.Write(chunk); err != nil {
					wDone <- err
					return
				}
			}
			wDone <- client.CloseWrite()
		}()
		got := sha256.New()
		if _, err := io.CopyN(got, server, total); err != nil {
			t.Fatal(err)
		}
		if err := <-wDone; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
			t.Fatal("SHA256 mismatch on balanced 500MiB/s healthy stream")
		}
		_ = server.CloseWrite()
		if err := <-runDone; err != nil {
			t.Fatal(err)
		}
		if s.fused {
			t.Fatalf("balanced 500MiB/s healthy stream falsely fused (reason=%d)", s.fuseReason)
		}
		stats := readOffloadStats(t, maps.stats)
		if stats.FlowFuses != 0 || stats.GlobalFuses != 0 || stats.MemFuses != 0 {
			t.Fatalf("unexpected BPF fuses on balanced 500MiB/s flow: %+v", stats)
		}
	})
}

func TestTCPOffloadMemPressureFuseAndRecovery(t *testing.T) {
	_, maps := attachOffloadVerdictForTest(t)
	var avail atomic.Uint64
	avail.Store(512 << 20)
	coord := newTCPOffloadCoordinator(tcpOffloadPolicyForRAM(977<<20), func() (uint64, error) {
		return avail.Load(), nil
	})
	client, left, right, server := stalledTCPPair(t)
	s, err := newTCPRelayOffloadSessionWithMaps(nil, maps, coord, left, right, func(int64) {}, func(int64) {})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	leftKey := s.leftKey
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { _, _, err := s.Run(ctx); runDone <- err }()

	// Drop MemAvailable below 150 MiB and wait past rate limit.
	avail.Store(100 << 20)
	time.Sleep(tcpOffloadMemCheckInterval + 50*time.Millisecond)
	if ok, reason := coord.allowAdmission(maps.ctrl); ok || reason != "low available memory" {
		t.Fatalf("low mem admission: ok=%v reason=%q", ok, reason)
	}

	const total = 2 << 20 // below 4 MiB per-flow cap, above 64 KiB mem floor
	want := makePayloadPattern(total, 0x33)
	wDone := make(chan error, 1)
	go func() {
		_, err := client.Write(want)
		if err == nil {
			err = client.CloseWrite()
		}
		wDone <- err
	}()

	var sawMemPause bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var st bpfTcpOffloadStateVal
		if err := maps.state.Lookup(&leftKey, &st); err == nil && st.Paused == tcpOffloadPauseBPFMem {
			sawMemPause = true
			break
		}
		var p uint8
		if err := maps.pause.Lookup(&leftKey, &p); err == nil && p == 1 {
			sawMemPause = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sawMemPause {
		t.Fatal("mem pressure did not fuse backlogged session")
	}

	_ = server.SetReadBuffer(1 << 20)
	got := make([]byte, total)
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatal(err)
	}
	if err := <-wDone; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("payload mismatch after mem-pressure fuse")
	}
	_ = server.CloseWrite()
	<-runDone

	// Recover above 192 MiB.
	avail.Store(220 << 20)
	time.Sleep(tcpOffloadMemCheckInterval + 50*time.Millisecond)
	if ok, reason := coord.allowAdmission(maps.ctrl); !ok {
		t.Fatalf("recovery admission failed: %s", reason)
	}
}
