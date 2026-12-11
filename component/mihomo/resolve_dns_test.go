/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package mihomo

import (
	"strings"
	"testing"
)

func TestWithResolveDNSPreference(t *testing.T) {
	base := "hysteria2://pass@example.com:443?sni=example.com"

	got, err := withResolveDNS(base, "127.0.0.2:53#v6")
	if err != nil {
		t.Fatalf("withResolveDNS(#v6): %v", err)
	}
	if !strings.Contains(got, "resolve_dns=127.0.0.2%3A53&resolve_dns_prefer=prefer_ipv6") {
		t.Fatalf("got %q", got)
	}

	got, err = withResolveDNS(got, "udp://[2001:4860:4860::8888]:53#6")
	if err != nil {
		t.Fatalf("withResolveDNS(#6 replace): %v", err)
	}
	if strings.Count(got, "resolve_dns_prefer=") != 1 || !strings.Contains(got, "resolve_dns_prefer=ipv6_only") {
		t.Fatalf("replace got %q", got)
	}

	got, err = withResolveDNS(got, "127.0.0.2:53#auto")
	if err != nil {
		t.Fatalf("withResolveDNS(#auto): %v", err)
	}
	if strings.Contains(got, "resolve_dns_prefer=") {
		t.Fatalf("auto should omit resolve_dns_prefer, got %q", got)
	}

	if _, err := withResolveDNS(base, "127.0.0.2:53#invalid"); err == nil {
		t.Fatal("expected error for invalid preference")
	}
	if _, err := withResolveDNS(base, "127.0.0.2:53#"); err == nil {
		t.Fatal("expected error for empty preference")
	}
}
