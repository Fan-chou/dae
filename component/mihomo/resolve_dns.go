/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package mihomo

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const defaultResolveDNSPort = 53

// normalizeResolveDNSPreference maps optional preference suffixes to the
// canonical resolve_dns_prefer query value. Empty/"auto" returns "".
func normalizeResolveDNSPreference(val string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "", "auto":
		return "", nil
	case "prefer_ipv4", "ipv4", "v4", "46":
		return "prefer_ipv4", nil
	case "prefer_ipv6", "ipv6", "v6", "64":
		return "prefer_ipv6", nil
	case "ipv4_only", "4":
		return "ipv4_only", nil
	case "ipv6_only", "6":
		return "ipv6_only", nil
	default:
		return "", fmt.Errorf("invalid resolve_dns preference %q", val)
	}
}

// normalizeResolveDNS accepts an IP address with an optional port, optional
// udp:// prefix, optional quotes, and optional #<prefer> suffix (e.g. #v6, #64,
// #v4, #46, #4, #6, #prefer_ipv6, #prefer_ipv4, #ipv4_only, #ipv6_only), and
// returns ("ip:port", canonicalPrefer). A name is not accepted: the DNS server
// must be reachable without resolving anything.
func normalizeResolveDNS(value string) (string, string, error) {
	s := strings.Trim(strings.TrimSpace(value), `'"`)
	var prefer string
	if hostPart, prefPart, hasHash := strings.Cut(s, "#"); hasHash {
		prefPart = strings.TrimSpace(prefPart)
		if prefPart == "" {
			return "", "", errors.New("empty resolve_dns preference suffix")
		}
		var err error
		prefer, err = normalizeResolveDNSPreference(prefPart)
		if err != nil {
			return "", "", err
		}
		s = strings.TrimSpace(hostPart)
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "udp://"), "UDP://")
	if s == "" {
		return "", "", errors.New("resolve_dns must be an IP address")
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if !ap.Addr().IsValid() || ap.Addr().IsUnspecified() {
			return "", "", fmt.Errorf("invalid resolve_dns address")
		}
		return ap.String(), prefer, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", errors.New("resolve_dns must be an IP address")
	}
	if !addr.IsValid() || addr.IsUnspecified() {
		return "", "", fmt.Errorf("invalid resolve_dns address")
	}
	return netip.AddrPortFrom(addr, defaultResolveDNSPort).String(), prefer, nil
}

// withResolveDNS sets the resolve_dns (and optional resolve_dns_prefer) query
// parameters on a node link, replacing any existing ones.
func withResolveDNS(link, dns string) (string, error) {
	normalized, prefer, err := normalizeResolveDNS(dns)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(link)
	if err != nil || u == nil || u.Scheme == "" {
		return "", errors.New("cannot attach resolve_dns to generated link")
	}
	var kept []string
	if u.RawQuery != "" {
		for _, part := range strings.Split(u.RawQuery, "&") {
			name, _, _ := strings.Cut(part, "=")
			if decoded, err := url.QueryUnescape(name); err == nil {
				name = decoded
			}
			if name != "resolve_dns" && name != "resolve_dns_prefer" {
				kept = append(kept, part)
			}
		}
	}
	kept = append(kept, "resolve_dns="+url.QueryEscape(normalized))
	if prefer != "" {
		kept = append(kept, "resolve_dns_prefer="+url.QueryEscape(prefer))
	}
	u.RawQuery = strings.Join(kept, "&")
	return u.String(), nil
}
