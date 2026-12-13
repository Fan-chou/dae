// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestCrossFamilyReplyBatchReversePublication(t *testing.T) {
	s := openCrossFamilyTestStore(t, t.TempDir())
	client := netip.MustParseAddrPort("[2001:db8::1]:11")
	ue := &UdpEndpoint{crossFamily: s, poolKey: UdpEndpointKey{Src: client}}
	first := netip.MustParseAddrPort("192.0.2.2:2")
	ue.preparePeerBatch([]*udpEndpointReply{{from: first}, {from: netip.MustParseAddrPort("192.0.2.3:3")}})
	alias, seq, err := s.store.reservePeerMapping(first.Addr(), false)
	if err != nil || seq == 0 {
		t.Fatalf("missing reservation: seq=%d err=%v", seq, err)
	}
	dst := netip.AddrPortFrom(alias, first.Port())
	checkPending := func() {
		t.Helper()
		if _, claimed, err := s.decode(dst); !claimed || err == nil {
			t.Fatalf("pending alias must be trapped but unresolved: claimed=%v err=%v", claimed, err)
		}
		if _, ok := s.reverse.Load(alias); ok {
			t.Fatal("cached a pending alias")
		}
	}
	checkPending()
	original := fakeIPFdatasync
	defer func() { fakeIPFdatasync = original }()
	fail := errors.New("injected sync failure")
	fakeIPFdatasync = func(int) error { return fail }
	if _, err := s.reply(first, client); !errors.Is(err, fail) {
		t.Fatalf("reply failed with %v, want sync error", err)
	}
	checkPending()
	fakeIPFdatasync = original
	if err := s.store.WaitDurable(seq); err != nil {
		t.Fatal(err)
	}
	if got, claimed, err := s.decode(dst); err != nil || !claimed || got != first {
		t.Fatalf("after sync: got=%v claimed=%v err=%v", got, claimed, err)
	}
}

func TestCrossFamilyReplyBatch(t *testing.T) {
	s := openCrossFamilyTestStore(t, t.TempDir())
	client := netip.MustParseAddrPort("[2001:db8::1]:11")
	warm := netip.MustParseAddrPort("192.0.2.9:1")
	if _, err := s.reply(warm, client); err != nil {
		t.Fatal(err)
	}
	original := fakeIPFdatasync
	defer func() { fakeIPFdatasync = original }()
	var syncs atomic.Int32
	fakeIPFdatasync = func(fd int) error { syncs.Add(1); return original(fd) }
	ue := &UdpEndpoint{crossFamily: s, poolKey: UdpEndpointKey{Src: client}}
	batch := []*udpEndpointReply{{from: netip.MustParseAddrPort("192.0.2.2:2")}, {from: warm}, {from: netip.MustParseAddrPort("192.0.2.3:3")}, {from: netip.MustParseAddrPort("192.0.2.2:4")}}
	ue.preparePeerBatch(batch)
	for i, r := range batch {
		if r.from.Port() != uint16(i+1) {
			t.Fatalf("unexpected position %d for %s", i, r.from)
		}
		if i == 1 {
			if _, ok := s.forward.Load(r.from.Addr()); ok {
				t.Fatal("alias published before sync")
			}
		}
		if _, err := s.reply(r.from, client); err != nil {
			t.Fatal(err)
		}
	}
	if got := syncs.Load(); got != 1 {
		t.Fatalf("got %d syncs for two new peers", got)
	}
}
