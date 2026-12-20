//go:build !linux

package control

import (
	"context"

	"github.com/daeuniverse/outbound/netproxy"
)

type tcpOffloadCoordinator struct{}

func (c *ControlPlane) tryOffloadTCPRelay(_ context.Context, _ netproxy.Conn, _ netproxy.Conn, _ func(int64), _ func(int64), _ *tcpOffloadLiveAccounting) (bool, string, error) {
	return false, "platform unsupported", nil
}

func (c *ControlPlane) prepareTCPRelayOffload() *tcpRelayOffloadRuntime { return nil }
func (r *tcpRelayOffloadRuntime) run(_ context.Context, _ netproxy.Conn, _ netproxy.Conn, _ func(int64), _ func(int64), _ *tcpOffloadLiveAccounting) (bool, string, error) {
	return false, "platform unsupported", nil
}
