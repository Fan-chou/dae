/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func TestTcpConnStateExpireTimeoutNs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		state             uint8
		seenNonSyn        uint8
		entryGeneration   uint16
		currentGeneration uint16
		aggressive        bool
		want              int64
	}{
		{
			name: "syn-only",
			want: tcpConnStateTimeoutSyn.Nanoseconds(),
		},
		{
			name:       "syn-only aggressive",
			aggressive: true,
			want:       tcpConnStateTimeoutSyn.Nanoseconds() / 2,
		},
		{
			name:              "old generation syn-only padding",
			entryGeneration:   1,
			currentGeneration: 2,
			want:              tcpConnStateTimeoutEstablished.Nanoseconds(),
		},
		{
			name:              "current generation syn-only",
			entryGeneration:   7,
			currentGeneration: 7,
			want:              tcpConnStateTimeoutSyn.Nanoseconds(),
		},
		{
			name:       "established",
			seenNonSyn: 1,
			want:       tcpConnStateTimeoutEstablished.Nanoseconds(),
		},
		{
			name:       "established aggressive",
			seenNonSyn: 1,
			aggressive: true,
			want:       tcpConnStateTimeoutEstablished.Nanoseconds() / 2,
		},
		{
			name:  "closing",
			state: tcpConnStateClosing,
			want:  tcpConnStateTimeoutClosing.Nanoseconds(),
		},
		{
			name:       "closing aggressive",
			state:      tcpConnStateClosing,
			seenNonSyn: 1,
			aggressive: true,
			want:       tcpConnStateTimeoutClosing.Nanoseconds() / 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tcpConnStateExpireTimeoutNs(tt.state, tt.seenNonSyn, tt.entryGeneration, tt.currentGeneration, tt.aggressive)
			if got != tt.want {
				t.Fatalf("timeout = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestTcpConnStateExpiredAndStalePolicy(t *testing.T) {
	t.Parallel()

	now := int64(10_000 * time.Second)
	normal := tcpConnStateBackstopsFor(false)
	aggressive := tcpConnStateBackstopsFor(true)

	makeState := func(age time.Duration, state, seenNonSyn, hasRouting, outbound uint8, mark uint32) bpfConnState {
		var s bpfConnState
		s.LastSeenNs = uint64(now - age.Nanoseconds())
		s.State = state
		s.SeenNonSyn = seenNonSyn
		s.Meta.Data.HasRouting = hasRouting
		s.Meta.Data.Outbound = outbound
		s.Meta.Data.Mark = mark
		return s
	}

	// Unstamped entries (LastSeenNs == 0) always expire even on fresh boot.
	var unstamped bpfConnState
	if !tcpConnStateExpired(&unstamped, int64(time.Second), 0, normal) {
		t.Fatal("unstamped TCP conn_state must expire immediately")
	}

	// Closing: 10s normal, 5s aggressive.
	closing6s := makeState(6*time.Second, tcpConnStateClosing, 1, 1, uint8(consts.OutboundDirect), 1)
	if tcpConnStateExpired(&closing6s, now, 0, normal) {
		t.Fatal("6s CLOSING should survive normal 10s backstop")
	}
	if !tcpConnStateExpired(&closing6s, now, 0, aggressive) {
		t.Fatal("6s CLOSING should expire under aggressive 5s backstop")
	}

	// Routingless: 5m normal, 2.5m aggressive.
	rl3m := makeState(3*time.Minute, 0, 1, 0, 0, 0)
	if tcpConnStateExpired(&rl3m, now, 0, normal) {
		t.Fatal("3m routingless should survive normal 5m backstop")
	}
	if !tcpConnStateExpired(&rl3m, now, 0, aggressive) {
		t.Fatal("3m routingless should expire under aggressive 2.5m backstop")
	}

	// Blocked: 5m normal.
	blk6m := makeState(6*time.Minute, 0, 1, 1, uint8(consts.OutboundBlock), 0)
	if !tcpConnStateExpired(&blk6m, now, 0, normal) {
		t.Fatal("6m blocked should expire under normal 5m backstop")
	}

	// Unpinned proxy: 10m normal.
	unpin11m := makeState(11*time.Minute, 0, 1, 1, uint8(consts.OutboundUserDefinedMin), 0)
	if !tcpConnStateExpired(&unpin11m, now, 0, normal) {
		t.Fatal("11m unpinned proxy should expire under normal 10m backstop")
	}

	// Unmarked DIRECT uses 10m unpinned backstop and is NOT reload-stale exempt.
	unmarkedDirect := makeState(11*time.Minute, 0, 1, 1, uint8(consts.OutboundDirect), 0)
	if !tcpConnStateExpired(&unmarkedDirect, now, 0, normal) {
		t.Fatal("11m unmarked DIRECT should expire under 10m unpinned backstop")
	}
	if !tcpConnStateStale(&unmarkedDirect, uint64(now)) {
		t.Fatal("unmarked DIRECT should NOT be exempt from reload stale retirement")
	}

	// Marked DIRECT uses 24h backstop and IS reload-stale exempt.
	markedDirect2h := makeState(2*time.Hour, 0, 1, 1, uint8(consts.OutboundDirect), 0x100)
	if tcpConnStateExpired(&markedDirect2h, now, 0, normal) {
		t.Fatal("2h marked DIRECT should survive normal 24h backstop")
	}
	if tcpConnStateStale(&markedDirect2h, uint64(now)) {
		t.Fatal("marked DIRECT must stay exempt from reload stale retirement")
	}
	markedDirect13h := makeState(13*time.Hour, 0, 1, 1, uint8(consts.OutboundDirect), 0x100)
	if !tcpConnStateExpired(&markedDirect13h, now, 0, aggressive) {
		t.Fatal("13h marked DIRECT should expire under aggressive 12h backstop")
	}
}
