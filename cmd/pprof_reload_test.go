// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"net"
	"net/http"
	"testing"
)

func TestPprofReloadLifecycle(t *testing.T) {
	var server *http.Server
	defer func() { refreshPprofServer(nil, &server, 0) }()
	reserve := func() net.Listener {
		l, err := net.Listen("tcp", "localhost:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	free := reserve()
	port := uint16(free.Addr().(*net.TCPAddr).Port)
	_ = free.Close()
	refreshPprofServer(nil, &server, port)
	previous := server
	if server == nil {
		t.Fatal("missing initial server")
	}
	refreshPprofServer(nil, &server, port)
	if previous != server {
		t.Fatal("unchanged port restarted")
	}
	busy := reserve()
	defer busy.Close()
	next := uint16(busy.Addr().(*net.TCPAddr).Port)
	refreshPprofServer(nil, &server, next)
	if previous != server {
		t.Fatal("busy port replaced active server")
	}
	_ = busy.Close()
	refreshPprofServer(nil, &server, next)
	if previous == server || server == nil {
		t.Fatal("new port did not take effect")
	}
	refreshPprofServer(nil, &server, 0)
	if server != nil {
		t.Fatal("pprof still active")
	}
}
