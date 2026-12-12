/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	ob "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
)

func TestTcpFlowBindingCapturesFinalRouteAndEgress(t *testing.T) {
	program, err := routing.NewNormalizedProgram(nil, config.FunctionOrString("direct"))
	if err != nil {
		t.Fatalf("NewNormalizedProgram() error = %v", err)
	}
	identity, err := routing.NewPolicyIdentity(9, program)
	if err != nil {
		t.Fatalf("NewPolicyIdentity() error = %v", err)
	}
	d := newTestEndpointDialer()
	outbound := newTestFixedOutboundGroup(d)
	networkType := dialer.NetworkType{
		L4Proto:   consts.L4ProtoStr_TCP,
		IpVersion: consts.IpVersionStr_4,
	}
	result := &proxyDialResult{
		OutboundIndex:           consts.OutboundUserDefinedMin,
		Outbound:                outbound,
		Dialer:                  d,
		DialTarget:              "198.51.100.10:443",
		Network:                 "tcp+0x2a",
		Mark:                    42,
		Must:                    true,
		SniffedDomain:           "example.com",
		StickySite:              "example.com",
		IsDialIp:                true,
		SelectionNetworkTypeObj: &networkType,
	}

	binding := newTcpFlowBinding(identity.Epoch(), result, [6]uint8{2, 0, 0, 0, 0, 1})
	if binding.Route.PolicyEpoch != identity.Epoch() || binding.Route.Outbound != result.OutboundIndex || binding.Route.Mark != result.Mark || !binding.Route.Must {
		t.Fatalf("route binding = %+v", binding.Route)
	}
	if binding.Egress.Dialer != d || binding.Egress.Outbound != outbound || binding.Egress.Target != result.DialTarget || binding.Egress.Network != result.Network || binding.Egress.NetworkType != networkType || binding.Egress.SniffedDomain != result.SniffedDomain || binding.Egress.StickySite != result.StickySite || !binding.Egress.IsDialIp || binding.Mac != [6]uint8{2, 0, 0, 0, 0, 1} {
		t.Fatalf("egress binding = %+v", binding.Egress)
	}

	result.Mark = 7
	result.DialTarget = "203.0.113.20:443"
	networkType.IpVersion = consts.IpVersionStr_6
	if binding.Route.Mark != 42 || binding.Egress.Target != "198.51.100.10:443" || binding.Egress.NetworkType.IpVersion != consts.IpVersionStr_4 {
		t.Fatalf("binding changed after result mutation: %+v", binding)
	}
}

func TestExplicitInboundSkipsPinAndRetainsProcessOnReplay(t *testing.T) {
	c := &ControlPlane{}
	src := netip.MustParseAddrPort("192.0.2.1:4040")
	dst := netip.MustParseAddrPort("203.0.113.1:443")
	binding := TcpFlowBinding{Inbound: "socks", Process: "test-client"}
	flow, err := c.adoptTCPFlow(t.Context(), nil, &memoryLayoutConn{id: 1}, nil, binding, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.sessionManager.Close()
	defer flow.finish()
	if flow.pinKeyCount != 0 {
		t.Fatalf("inbound pinned %d kernel keys", flow.pinKeyCount)
	}
	if !flow.rebindAfterEarlyReplay(0, nil, &memoryLayoutConn{id: 2}, nil, &proxyDialResult{}) {
		t.Fatal("rebind failed")
	}
	if got := flow.Binding(); got.Process != binding.Process || got.Inbound != binding.Inbound {
		t.Fatalf("identity changed to %s/%s", got.Process, got.Inbound)
	}
}

func TestAdoptTCPStoresConnectionIdentity(t *testing.T) {
	manager := NewSessionManager(context.Background())
	t.Cleanup(func() { _ = manager.Close() })
	runtime := newEgressRuntime(nil, nil)
	t.Cleanup(func() { _ = runtime.releaseOwner() })
	src := netip.MustParseAddrPort("192.168.124.202:44321")
	dst := netip.MustParseAddrPort("198.51.100.10:443")
	mac := [6]uint8{0x3e, 0x0a, 0xa5, 0xde, 0xae, 0xa3}
	flow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 1},
		nil,
		TcpFlowBinding{Mac: mac},
		runtime,
		nil,
		src,
		dst,
	)
	if err != nil {
		t.Fatal(err)
	}
	if flow.id == 0 || flow.src != src || flow.dst != dst || flow.mac != mac || flow.network != "tcp4" || flow.startUnixNano == 0 {
		t.Fatalf("identity = id=%d src=%v dst=%v mac=%x net=%s start=%d", flow.id, flow.src, flow.dst, flow.mac, flow.network, flow.startUnixNano)
	}
	flow.finish()
}

func TestFlowRuntimeRecordsBytesWithoutMapLookup(t *testing.T) {
	manager := NewSessionManager(context.Background())
	t.Cleanup(func() { _ = manager.Close() })
	runtime := newEgressRuntime(nil, nil)
	t.Cleanup(func() { _ = runtime.releaseOwner() })
	flow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 2},
		nil,
		TcpFlowBinding{},
		runtime,
		nil,
		netip.MustParseAddrPort("192.0.2.1:1"),
		netip.MustParseAddrPort("198.51.100.1:443"),
	)
	if err != nil {
		t.Fatal(err)
	}
	flow.recordUpload(100)
	flow.recordDownload(250)
	if flow.uploadBytes.Load() != 100 || flow.downloadBytes.Load() != 250 {
		t.Fatalf("bytes up=%d down=%d", flow.uploadBytes.Load(), flow.downloadBytes.Load())
	}
	flow.finish()
}

func TestRouteDialReturnsFailedTcpSelection(t *testing.T) {
	d, _ := newTestEndpointErrorDialer("hysteria2", "proxy.example:443", io.ErrUnexpectedEOF)
	cp := newTestDialControlPlane(newTestFixedOutboundGroup(d))

	conn, result, err := cp.routeDial(context.Background(), &proxyDialParam{
		Outbound: consts.OutboundUserDefinedMin,
		Src:      netip.MustParseAddrPort("192.0.2.10:42687"),
		Dest:     netip.MustParseAddrPort("198.51.100.10:443"),
		Network:  "tcp",
	})
	if err == nil {
		t.Fatal("routeDial() error = nil, want dial error")
	}
	if conn != nil {
		t.Fatalf("routeDial() connection = %v, want nil", conn)
	}
	if result == nil {
		t.Fatal("routeDial() result = nil, want failed selection result")
	}
}

func TestRouteDialCanceledDoesNotFailSite(t *testing.T) {
	dFail, _ := newTestEndpointErrorDialer("hysteria2", "proxy.example:443", context.Canceled)
	dOk := newTestEndpointDialer()
	defer dFail.Close()
	defer dOk.Close()
	g := newTestOutboundGroup(ob.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, dFail, dOk)
	defer g.Close()

	g.PinSite("youtube.com", dFail, false)
	cp := newTestDialControlPlane(g)
	_, _, err := cp.routeDial(context.Background(), &proxyDialParam{
		Outbound: consts.OutboundUserDefinedMin,
		Domain:   "youtube.com",
		Src:      netip.MustParseAddrPort("192.0.2.10:42687"),
		Dest:     netip.MustParseAddrPort("198.51.100.10:443"),
		Network:  "tcp",
	})
	if err == nil {
		t.Fatal("routeDial() error = nil, want canceled")
	}

	nt := &dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	selected, _, _, selErr := g.SelectWithExclusionResultForSite(nt, true, nil, "youtube.com")
	if selErr != nil {
		t.Fatalf("SelectForSite() error = %v", selErr)
	}
	if selected != dFail {
		t.Fatalf("selected %p after canceled dial, want original pin %p", selected, dFail)
	}
}

func TestIdleFinishDoesNotFailSiteOrDegrade(t *testing.T) {
	d := newTestEndpointDialer()
	other := newTestEndpointDialer()
	defer d.Close()
	defer other.Close()
	g := newTestOutboundGroup(ob.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, d, other)
	defer g.Close()

	g.PinSite("youtube.com", d, false)
	nt := dialer.NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
	manager := NewSessionManager(context.Background())
	t.Cleanup(func() { _ = manager.Close() })
	runtime := newEgressRuntime(nil, nil)
	t.Cleanup(func() { _ = runtime.releaseOwner() })
	flow, err := manager.adoptTCP(
		&memoryLayoutConn{id: 3},
		nil,
		TcpFlowBinding{
			Egress: TcpEgressBinding{
				Dialer:        d,
				Outbound:      g,
				NetworkType:   nt,
				SniffedDomain: "youtube.com",
			},
		},
		runtime,
		nil,
		netip.MustParseAddrPort("192.0.2.1:1"),
		netip.MustParseAddrPort("198.51.100.1:443"),
	)
	if err != nil {
		t.Fatal(err)
	}
	flow.startUnixNano = time.Now().Add(-4 * time.Second).UnixNano()
	flow.finish()

	if d.AdmissionState(&nt) == dialer.AdmissionDegraded {
		t.Fatal("idle finish must not mark the node Degraded")
	}
	selected, _, _, selErr := g.SelectWithExclusionResultForSite(&nt, true, nil, "youtube.com")
	if selErr != nil {
		t.Fatalf("SelectForSite() error = %v", selErr)
	}
	if selected != d {
		t.Fatalf("selected %p after idle finish, want original pin %p", selected, d)
	}
}

func TestRouteDialRetrySuccessDoesNotPolluteProbeRTT(t *testing.T) {
	dFail, _ := newTestEndpointErrorDialer("hysteria2", "proxy.example:443", errors.New("network is unreachable"))
	dOk := newDelayedTestEndpointDialer(5*time.Millisecond, &memoryLayoutConn{id: 4})
	defer dFail.Close()
	defer dOk.Close()
	g := newTestOutboundGroup(ob.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Fallback}, dFail, dOk)
	defer g.Close()

	cp := newTestDialControlPlane(g)
	conn, result, err := cp.routeDial(context.Background(), &proxyDialParam{
		Outbound: consts.OutboundUserDefinedMin,
		Domain:   "youtube.com",
		Src:      netip.MustParseAddrPort("192.0.2.10:42687"),
		Dest:     netip.MustParseAddrPort("198.51.100.10:443"),
		Network:  "tcp",
	})
	if err != nil {
		t.Fatalf("routeDial() error = %v", err)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if result == nil || result.Dialer != dOk {
		t.Fatalf("retry result dialer = %p, want %p", result.Dialer, dOk)
	}
	nt := result.SelectionNetworkTypeObj
	if nt == nil {
		t.Fatal("retry result missing selection network type")
	}
	if got := dOk.HealthSnapshot().Health[nt.Index()].LastSampleRTT; got != 0 {
		t.Fatalf("retry success LastSampleRTT = %v, business handshake must not write probe RTT", got)
	}
}

func TestTCPNodeLoadAccountingAndDuplicateAdoption(t *testing.T) {
	manager := NewSessionManager(context.Background())
	defer manager.Close()
	runtime := newEgressRuntime(nil, nil)
	defer runtime.releaseOwner()
	d := newTestEndpointDialer()
	defer d.Close()
	conn := &memoryLayoutConn{id: 91}
	binding := TcpFlowBinding{Egress: TcpEgressBinding{Dialer: d}}
	src, dst := netip.MustParseAddrPort("192.0.2.1:1234"), netip.MustParseAddrPort("198.51.100.1:443")
	f, err := manager.adoptTCP(conn, nil, binding, runtime, nil, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = manager.adoptTCP(conn, nil, binding, runtime, nil, src, dst); !errors.Is(err, ErrFlowAlreadyRegistered) {
		t.Fatalf("duplicate: %v", err)
	}
	f.recordUpload(4096)
	f.recordDownload(8192)
	load := d.LoadContext(time.Now().Add(5 * time.Second))
	if load.Active != 1 || load.Upload <= 0 || load.Download <= load.Upload {
		t.Fatalf("bad accounting: %+v", load)
	}
	f.finish()
	f.finish()
	if got := d.LoadContext(time.Now()); got.Active != 0 {
		t.Fatalf("finish count: %+v", got)
	}
}
