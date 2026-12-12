// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func BenchmarkRelayAccounting(b *testing.B) {
	f := new(FlowRuntime)
	f.egressState.Store(&tcpEgressRuntimeState{})
	f.firstByte.Store(true)
	for b.Loop() {
		f.recordUpload(32768)
		f.recordDownload(32768)
	}
}

func BenchmarkPipelineEcho(b *testing.B) {
	a, z := net.Pipe()
	defer z.Close()
	pc := newPipelinedConn(a)
	defer pc.Close()
	go func() {
		var frame [14]byte
		for {
			if _, err := io.ReadFull(z, frame[:]); err != nil {
				return
			}
			frame[4] |= 0x80
			if _, err := z.Write(frame[:]); err != nil {
				return
			}
		}
	}()
	data := make([]byte, 12)
	binary.BigEndian.PutUint16(data, 1)
	for b.Loop() {
		if _, err := pc.RoundTrip(context.Background(), data); err != nil {
			b.Fatal(err)
		}
	}
}
