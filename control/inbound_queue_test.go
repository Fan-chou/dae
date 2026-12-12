// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"bytes"
	"testing"
)

func TestInboundUDPQueueDuringFlush(t *testing.T) {
	for _, abort := range []bool{false, true} {
		s := &inboundUDPSession{relay: &InboundUDPRelay{budget: newInboundBudget(1)}}
		s.relay.budget.acquire()
		s.send([]byte{1})
		s.send([]byte{2})
		var got []byte
		s.flushPending(func(p []byte) {
			got = append(got, p...)
			if p[0] == 1 {
				s.send([]byte{3})
				if abort {
					s.close()
				}
			}
		})
		want := []byte{1, 2, 3}
		if abort {
			want = want[:1]
		}
		if !bytes.Equal(got, want) || s.ready == abort || len(s.pending) > 0 {
			t.Fatalf("abort=%t writes=%v ready=%t", abort, got, s.ready)
		}
	}
}
