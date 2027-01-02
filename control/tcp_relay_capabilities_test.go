/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/transport/ws"
	"github.com/gorilla/websocket"
)

func TestUnwrapRelayTCPConnDoesNotUnwrapWebSocket(t *testing.T) {
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	d, _, err := ws.NewWs(&dialer.ExtraOption{}, direct.SymmetricDirect, wsURL)
	if err != nil {
		t.Fatalf("ws.NewWs() error = %v", err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("ws DialContext() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	if tcp, ok := unwrapRelayTCPConn(conn); ok {
		t.Fatalf("unwrapRelayTCPConn(ws conn) unexpectedly returned %T", tcp)
	}
}
