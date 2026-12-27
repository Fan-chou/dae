package dialer

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/daeuniverse/dae/common/netutils"
	"github.com/daeuniverse/dae/component/outbound/ecmp"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// DialContextForTransportClass keeps selection and health on the original node,
// while explicitly classified traffic uses a private, persistent transport.
// The owner remains leased by established flows, including full-cone UDP flows.
func (d *Dialer) DialContextForTransportClass(ctx context.Context, network, addr, class string) (netproxy.Conn, error) {
	transport, err := d.transportForClass(class)
	if err != nil {
		return nil, err
	}
	// Capture this dialer's DNS generation in the new association. Publishing
	// a package-global callback while building a candidate would affect active
	// connections even if that candidate was subsequently rejected.
	if transport.GlobalOption != nil && transport.SystemDNSResolver != nil && transport.DirectDialer != nil {
		ctx = protocol.WithDatapathResolver(ctx, transport.resolveDatapathPeer)
	}
	return transport.Dialer.DialContext(ctx, network, addr)
}

func (d *Dialer) resolveDatapathPeer(ctx context.Context, host string) (netip.Addr, error) {
	server, err := d.SystemDNSResolver.SystemDNS()
	if err != nil {
		return netip.Addr{}, err
	}
	ips, err4, err6 := netutils.ResolveIp46(ctx, d.DirectDialer, server, host, "udp", true)
	if ips.Ip4.IsValid() {
		return ips.Ip4, nil
	}
	if ips.Ip6.IsValid() {
		return ips.Ip6, nil
	}
	if err4 != nil {
		return netip.Addr{}, err4
	}
	if err6 != nil {
		return netip.Addr{}, err6
	}
	return netip.Addr{}, fmt.Errorf("no peer address for %q", host)
}

func (d *Dialer) transportForClass(class string) (*Dialer, error) {
	// Builtin direct/block have no share link or multiplexed proxy transport.
	if class == "" || d.property == nil || d.property.Link == "" {
		return d, nil
	}
	d.transportClassMu.Lock()
	defer d.transportClassMu.Unlock()
	if d.transportClassesRetired {
		return nil, net.ErrClosed
	}
	if transport := d.transportClasses[class]; transport != nil {
		return transport, nil
	}
	option := d.GlobalOption.cloneForTransportClass()
	// Share the node's resolution cache so its existing failure/health machinery
	// invalidates the addresses used by both normal and isolated connections.
	transport, err := NewFromLinkWithProxyCacheContext(d.ctx, option, d.InstanceOption,
		d.property.Link, d.property.SubscriptionTag, d.proxyIpCache)
	if err != nil {
		return nil, fmt.Errorf("create transport class %q: %w", class, err)
	}
	transport.resolveDNS = d.resolveDNS
	transport.resolveDNSPrefer = d.resolveDNSPrefer
	ecmp.SetNodeName(transport.Dialer, d.Property().Name)
	if d.transportClasses == nil {
		d.transportClasses = make(map[string]*Dialer)
	}
	d.transportClasses[class] = transport
	return transport, nil
}

func (d *Dialer) retireTransportClasses() {
	d.transportClassMu.Lock()
	defer d.transportClassMu.Unlock()
	d.transportClassesRetired = true
	for _, transport := range d.transportClasses {
		transport.RetireForEstablishedFlows()
	}
}

func (d *Dialer) closeTransportClasses() {
	d.transportClassMu.Lock()
	transports := d.transportClasses
	d.transportClasses = nil
	d.transportClassMu.Unlock()
	for _, transport := range transports {
		_ = transport.Close()
		CleanupTransportCacheNamespace(transport.TransportCacheNamespace)
	}
}

// cloneForTransportClass copies configuration, not mutexes or lazy parse state.
// Runtime resolvers are intentionally shared with the owner for invalidation.
func (o *GlobalOption) cloneForTransportClass() *GlobalOption {
	o.metadataMu.Lock()
	defer o.metadataMu.Unlock()
	tcp, dns := &o.TcpCheckOptionRaw, &o.CheckDnsOptionRaw
	// Raw configuration is immutable after construction. Do not wait on lazy
	// DNS parsing: its locks protect opt, which is deliberately not copied.
	return &GlobalOption{
		ExtraOption: o.ExtraOption, Log: o.Log, DaeDNS: o.DaeDNS,
		DirectDialer: o.DirectDialer, FullconeDirectDialer: o.FullconeDirectDialer,
		SystemDNSResolver: o.SystemDNSResolver,
		TcpCheckOptionRaw: TcpCheckOptionRaw{Log: tcp.Log, Raw: append([]string(nil), tcp.Raw...), ResolverNetwork: tcp.ResolverNetwork, Method: tcp.Method, DirectDialer: tcp.DirectDialer, SystemDNSResolver: tcp.SystemDNSResolver},
		CheckDnsOptionRaw: CheckDnsOptionRaw{Raw: append([]string(nil), dns.Raw...), ResolverNetwork: dns.ResolverNetwork, Somark: dns.Somark, DirectDialer: dns.DirectDialer, SystemDNSResolver: dns.SystemDNSResolver},
		CheckInterval:     o.CheckInterval, CheckTolerance: o.CheckTolerance, CheckDnsTcp: o.CheckDnsTcp,
		SoMarkFromDae: o.SoMarkFromDae, Mptcp: o.Mptcp, ECMPManager: o.ECMPManager, TransportCacheNamespace: newTransportCacheNamespace(),
	}
}
