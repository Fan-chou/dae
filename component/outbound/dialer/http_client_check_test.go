/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"bytes"
	"context"
	stderrors "errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/dae/common/netutils"
	"github.com/sirupsen/logrus"
)

func TestGetHttpClientEvictsRotatedIPPerSlotAndFamily(t *testing.T) {
	d := &Dialer{
		httpClients: make(map[string]*http.Client),
	}

	c1 := d.GetHttpClient(IdxTcp4, netip.MustParseAddr("1.1.1.1"), 0, false)
	if c1Again := d.GetHttpClient(IdxTcp4, netip.MustParseAddr("1.1.1.1"), 0, false); c1Again != c1 {
		t.Fatal("same (idx, IP) must reuse cached http.Client")
	}

	// Rotate through 20 IPv4 probe targets on the same idx: map size must stay 1.
	for i := 2; i <= 21; i++ {
		ip := netip.AddrFrom4([4]byte{104, 18, 0, byte(i)})
		_ = d.GetHttpClient(IdxTcp4, ip, 0, false)
	}
	if got := len(d.httpClients); got != 1 {
		t.Fatalf("httpClients len after IPv4 rotations = %d, want 1", got)
	}

	// An IPv6 probe target on the same idx must coexist independently from IPv4.
	_ = d.GetHttpClient(IdxTcp4, netip.MustParseAddr("2606:4700::1"), 0, false)
	if got := len(d.httpClients); got != 2 {
		t.Fatalf("httpClients len with v4+v6 = %d, want 2", got)
	}

	// Rotating the IPv6 target keeps total entries bounded at 2.
	_ = d.GetHttpClient(IdxTcp4, netip.MustParseAddr("2606:4700::2"), 0, false)
	if got := len(d.httpClients); got != 2 {
		t.Fatalf("httpClients len after IPv6 rotation = %d, want 2", got)
	}
}

type probeRoundTripFunc func(*http.Request) (*http.Response, error)

func (f probeRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type countingBody struct {
	r      io.Reader
	read   atomic.Int64
	closed atomic.Bool
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read.Add(int64(n))
	return n, err
}

func (b *countingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestHttpCheckDrainsBodyAndHandlesNonNetError(t *testing.T) {
	parsed, err := url.Parse("http://cp.cloudflare.com/generate_204")
	if err != nil {
		t.Fatal(err)
	}
	u := &netutils.URL{URL: parsed}
	ip := netip.MustParseAddr("1.1.1.1")
	key := "4-4-" + ip.String()

	// 1. Body must be drained before Close on 403/200/204 so keep-alive can reuse connections.
	body := &countingBody{r: bytes.NewReader([]byte("challenge page payload"))}
	d := &Dialer{
		GlobalOption: &GlobalOption{Log: logrus.New()},
		httpClients: map[string]*http.Client{
			key: {
				Transport: probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusForbidden,
						Body:       body,
						Request:    r,
					}, nil
				}),
			},
		},
	}
	ok, err := d.HttpCheck(context.Background(), IdxTcp4, u, ip, http.MethodGet, 0, false)
	if !ok || err != nil {
		t.Fatalf("HttpCheck(403) = (%v, %v), want (true, nil)", ok, err)
	}
	if body.read.Load() == 0 || !body.closed.Load() {
		t.Fatalf("response body read=%d closed=%v, want drained and closed", body.read.Load(), body.closed.Load())
	}

	// 2. A non-timeout error must propagate cleanly without panicking.
	wantErr := stderrors.New("dial refused")
	d.httpClients[key] = &http.Client{
		Transport: probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, wantErr
		}),
	}
	ok, err = d.HttpCheck(context.Background(), IdxTcp4, u, ip, http.MethodGet, 0, false)
	if ok || !stderrors.Is(err, wantErr) {
		t.Fatalf("HttpCheck(non-timeout err) = (%v, %v), want (false, %v)", ok, err, wantErr)
	}
}
