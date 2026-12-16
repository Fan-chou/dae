package ruleprovider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/daeuniverse/dae/config"
)

type providerSecurityError struct {
	err error
}

func (e *providerSecurityError) Error() string {
	if e == nil || e.err == nil {
		return "provider security policy rejected request"
	}
	return e.err.Error()
}

func (e *providerSecurityError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func securityError(err error) error {
	if err == nil {
		return nil
	}
	var existing *providerSecurityError
	if errors.As(err, &existing) {
		return err
	}
	return &providerSecurityError{err: err}
}

func isSecurityError(err error) bool {
	var securityErr *providerSecurityError
	return errors.As(err, &securityErr)
}

func safeTransport(roundTripper http.RoundTripper) (http.RoundTripper, error) {
	if roundTripper == nil {
		roundTripper = http.DefaultTransport
	}
	transport, ok := roundTripper.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("http transport must be *http.Transport")
	}
	clone := transport.Clone()
	clone.Proxy = nil
	clone.OnProxyConnectResponse = nil
	clone.ProxyConnectHeader = nil
	clone.GetProxyConnectHeader = nil
	// A custom DialTLSContext takes precedence over DialContext for HTTPS and
	// could otherwise bypass the resolved-address policy below.
	clone.DialTLSContext = nil
	clone.DialTLS = nil
	clone.Dial = nil
	// A custom alternate-protocol handler receives the original authority and
	// can establish its own connection without going through DialContext.
	clone.TLSNextProto = nil
	clone.ForceAttemptHTTP2 = false
	// Go 1.26 exposes protocol negotiation independently of TLSNextProto and
	// ForceAttemptHTTP2. Keep the provider transport explicitly HTTP/1-only so
	// HTTP/2 and unencrypted HTTP/2 cannot be re-enabled by the caller's clone.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	clone.Protocols = protocols
	if clone.TLSClientConfig != nil {
		tlsConfig := clone.TLSClientConfig.Clone()
		tlsConfig.InsecureSkipVerify = false
		tlsConfig.ServerName = ""
		tlsConfig.VerifyPeerCertificate = nil
		tlsConfig.VerifyConnection = nil
		// A transport that was used before carries the ALPN list it built
		// then, which offers h2. A server that picks it would answer HTTP/2
		// frames to a transport that only speaks HTTP/1.
		tlsConfig.NextProtos = []string{"http/1.1"}
		clone.TLSClientConfig = tlsConfig
	}
	// Do not retain a caller-provided dial function: it could ignore the
	// already validated address and connect to a different endpoint.
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	clone.DialContext = safeDialContext(dialer.DialContext)
	if clone.MaxResponseHeaderBytes <= 0 || clone.MaxResponseHeaderBytes > maxResponseHeaderBytes {
		clone.MaxResponseHeaderBytes = maxResponseHeaderBytes
	}
	return clone, nil
}

func safeDialContext(original func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("split provider address %q: %w", address, err)
		}
		if strings.ContainsRune(host, '%') {
			return nil, securityError(fmt.Errorf("provider host %q has a zone", host))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve provider host %q: %w", host, err)
		}
		var lastErr error
		for _, resolved := range ips {
			if resolved.Zone != "" {
				lastErr = securityError(fmt.Errorf("resolved provider host %q has a zone", host))
				continue
			}
			if blockedIP(resolved.IP) {
				lastErr = securityError(fmt.Errorf("resolved provider host %q to blocked address %s", host, resolved.IP))
				continue
			}
			conn, dialErr := original(ctx, network, net.JoinHostPort(resolved.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		if lastErr == nil {
			lastErr = errors.New("provider host has no usable address")
		}
		return nil, lastErr
	}
}

func validatePublicURL(value *url.URL) error {
	return config.ValidatePublicHTTPURL(value)
}

func blockedIP(ip net.IP) bool {
	return config.IsBlockedPublicIP(ip)
}
