/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package dnstransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
)

func TestNewHTTPTransportSetsResponseHeaderTimeout(t *testing.T) {
	tr := NewHTTPTransport("dns.example", func(context.Context, string, string) (net.Conn, error) {
		return nil, net.ErrClosed
	})
	if tr.ResponseHeaderTimeout != httpTLSHandshakeTimeout {
		t.Fatalf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, httpTLSHandshakeTimeout)
	}
	if tr.TLSHandshakeTimeout != httpTLSHandshakeTimeout {
		t.Fatalf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, httpTLSHandshakeTimeout)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Fatal("ForceAttemptHTTP2 = false, want true for HTTP/2 multiplexing with custom DialContext")
	}
	client := &http.Client{Transport: tr}
	if client.Timeout != 0 {
		t.Fatalf("http.Client.Timeout = %v, want 0 (request ctx is the deadline)", client.Timeout)
	}
}

type ctxRoundTripper struct {
	started chan struct{}
	sawCtx  atomic.Bool
}

func (t *ctxRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	close(t.started)
	select {
	case <-req.Context().Done():
		t.sawCtx.Store(true)
		return nil, req.Context().Err()
	case <-time.After(2 * time.Second):
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(http.NoBody),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	}
}

func TestSendHTTPDNSObservesRequestContext(t *testing.T) {
	rt := &ctxRoundTripper{started: make(chan struct{})}
	client := &http.Client{Transport: rt, Timeout: 0}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, sendErr := SendHTTPDNS(ctx, client, "127.0.0.1:443", &dns.Upstream{
			Hostname: "dns.example",
			Path:     "/dns-query",
		}, []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		errCh <- sendErr
	}()
	select {
	case <-rt.started:
	case <-time.After(time.Second):
		t.Fatal("RoundTrip did not observe the request")
	}
	cancel()
	select {
	case sendErr := <-errCh:
		if sendErr == nil {
			t.Fatal("SendHTTPDNS succeeded against a hanging transport")
		}
		if !errors.Is(sendErr, context.Canceled) {
			t.Fatalf("SendHTTPDNS error = %v, want context.Canceled", sendErr)
		}
	case <-time.After(time.Second):
		t.Fatal("SendHTTPDNS did not return after ctx cancel")
	}
	if !rt.sawCtx.Load() {
		t.Fatal("request context did not reach RoundTrip")
	}
}

type trackingReadCloser struct {
	r      io.Reader
	read   atomic.Int64
	closed atomic.Bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.read.Add(int64(n))
	return n, err
}

func (t *trackingReadCloser) Close() error {
	t.closed.Store(true)
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSendHTTPDNSHardening(t *testing.T) {
	upstream := &dns.Upstream{Hostname: "dns.example", Path: "/dns-query"}

	// Short wire payload (<2 bytes) must return an error instead of panicking.
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatal("short DNS payload must fail before issuing HTTP request")
		return nil, nil
	})}
	if _, err := SendHTTPDNS(context.Background(), client, "127.0.0.1:443", upstream, []byte{0x01}); err == nil {
		t.Fatal("expected error for <2 byte DNS wire message")
	}

	// Non-200 response must drain body before closing for keep-alive reuse.
	errBody := &trackingReadCloser{r: bytes.NewReader([]byte("service unavailable"))}
	client503 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       errBody,
			Request:    r,
		}, nil
	})}
	if _, err := SendHTTPDNS(context.Background(), client503, "127.0.0.1:443", upstream, make([]byte, 12)); err == nil {
		t.Fatal("expected error on HTTP 503")
	}
	if errBody.read.Load() == 0 || !errBody.closed.Load() {
		t.Fatalf("non-200 body read=%d closed=%v, want drained and closed", errBody.read.Load(), errBody.closed.Load())
	}

	// Parameterized Content-Type (RFC 8484 media type with parameters) must be accepted.
	reply := new(dnsmessage.Msg)
	reply.SetQuestion("example.com.", dnsmessage.TypeA)
	reply.SetReply(reply)
	replyWire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	clientParamCT := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/dns-message; charset=binary"}},
			Body:       io.NopCloser(bytes.NewReader(replyWire)),
			Request:    r,
		}, nil
	})}
	msg, err := SendHTTPDNS(context.Background(), clientParamCT, "127.0.0.1:443", upstream, replyWire)
	if err != nil {
		t.Fatalf("SendHTTPDNS with parameterized Content-Type failed: %v", err)
	}
	if len(msg.Question) != 1 || msg.Question[0].Name != "example.com." {
		t.Fatalf("unexpected unpacked DNS reply: %+v", msg)
	}
}

func TestSendHTTPDNSIPv6HostHeader(t *testing.T) {
	reply := new(dnsmessage.Msg)
	reply.SetQuestion("example.com.", dnsmessage.TypeA)
	reply.SetReply(reply)
	replyWire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		upstream dns.Upstream
		wantHost string
	}{
		{
			name:     "ipv6 default port 443",
			upstream: dns.Upstream{Hostname: "2606:4700:4700::1111", Port: 443, Path: "/dns-query"},
			wantHost: "[2606:4700:4700::1111]",
		},
		{
			name:     "ipv6 unset port",
			upstream: dns.Upstream{Hostname: "2606:4700:4700::1111", Port: 0, Path: "/dns-query"},
			wantHost: "[2606:4700:4700::1111]",
		},
		{
			name:     "ipv6 custom port",
			upstream: dns.Upstream{Hostname: "2606:4700:4700::1111", Port: 8443, Path: "/dns-query"},
			wantHost: "[2606:4700:4700::1111]:8443",
		},
		{
			name:     "ipv4 default port 443",
			upstream: dns.Upstream{Hostname: "1.1.1.1", Port: 443, Path: "/dns-query"},
			wantHost: "1.1.1.1",
		},
		{
			name:     "domain default port 443",
			upstream: dns.Upstream{Hostname: "dns.example", Port: 443, Path: "/dns-query"},
			wantHost: "dns.example",
		},
		{
			name:     "domain custom port",
			upstream: dns.Upstream{Hostname: "dns.example", Port: 8443, Path: "/dns-query"},
			wantHost: "dns.example:8443",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotHost string
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotHost = r.Host
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
					Body:       io.NopCloser(bytes.NewReader(replyWire)),
					Request:    r,
				}, nil
			})}
			target := "127.0.0.1:443"
			if tc.upstream.Port != 0 {
				target = net.JoinHostPort(tc.upstream.Hostname, "443")
				if tc.upstream.Port == 8443 {
					target = net.JoinHostPort(tc.upstream.Hostname, "8443")
				}
			}
			if _, err := SendHTTPDNS(context.Background(), client, target, &tc.upstream, replyWire); err != nil {
				t.Fatalf("SendHTTPDNS() error = %v", err)
			}
			if gotHost != tc.wantHost {
				t.Fatalf("req.Host = %q, want %q", gotHost, tc.wantHost)
			}
		})
	}
}
