/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package repolint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repository root containing go.mod")
		}
		dir = parent
	}
}

func TestRepositoryNamingPolicy(t *testing.T) {
	violations, err := CheckRepoNaming(repoRoot(t))
	if err != nil {
		t.Fatalf("CheckRepoNaming failed: %v", err)
	}
	if len(violations) > 0 {
		var b strings.Builder
		for _, v := range violations {
			b.WriteString("  - ")
			b.WriteString(v.String())
			b.WriteByte('\n')
		}
		t.Fatalf("domain naming policy violations (%d):\n%s", len(violations), b.String())
	}
}

func TestBuildSystemReferencedFilesExist(t *testing.T) {
	violations, err := CheckBuildSystemRefs(repoRoot(t))
	if err != nil {
		t.Fatalf("CheckBuildSystemRefs failed: %v", err)
	}
	if len(violations) > 0 {
		var b strings.Builder
		for _, v := range violations {
			b.WriteString("  - ")
			b.WriteString(v.String())
			b.WriteByte('\n')
		}
		t.Fatalf("missing build-system referenced files (%d):\n%s", len(violations), b.String())
	}
}

func TestNamingPolicyRejectsForbiddenIdentifiersAndComments(t *testing.T) {
	badSource := []byte(`package sample

// Added in Phase 1 to work around an earlier reload race.
type phase2PeerPacketConn struct {
	stage4ACount int
}

func projectCacheSprint5() {}

func TestAdminWebSocketP0Health(t *testing.T) {}

func TestResolveDNSABComparison(t *testing.T) {}

func TestResolveDNSFix(t *testing.T) {}

func helper2() {}
`)

	violations, err := CheckGoSource("control/sample_test.go", badSource)
	if err != nil {
		t.Fatalf("CheckGoSource failed: %v", err)
	}
	if len(violations) < 7 {
		t.Fatalf("expected at least 7 violations, got %d: %v", len(violations), violations)
	}
}

func TestNamingPolicyAllowsDomainAndProtocolTerminology(t *testing.T) {
	goodSource := []byte(`package sample

// Handshake phase tracks the runtime TLS negotiation state machine.
type tlsHandshakePhase int

type sip008Provider struct {
	ss2022Key string
	uotV2Mode bool
}

func TestSafeTransportAllowsOnlyHTTP1AndHTTP2Protocols(t *testing.T) {}

func TestBpfHostABILpmIndexBothByteOrders(t *testing.T) {}

func TestIPv4AndIPv6TLS13Dialer(t *testing.T) {}
`)

	violations, err := CheckGoSource("control/protocol_contract_test.go", goodSource)
	if err != nil {
		t.Fatalf("CheckGoSource failed: %v", err)
	}
	if len(violations) > 0 {
		t.Fatalf("expected 0 violations for legitimate protocol/domain names, got: %v", violations)
	}
}

func TestNamingPolicyRejectsForbiddenFilenames(t *testing.T) {
	dir := t.TempDir()
	badFiles := []string{
		"resolve_dns_phase1_test.go",
		"resolve_dns_fix_test.go",
		"resolve_dns_ab_bench_test.go",
		"phase2_sanitized_config.dae",
	}
	for _, name := range badFiles {
		content := []byte("package sample\n")
		if strings.HasSuffix(name, ".dae") {
			content = []byte("global {}\n")
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	violations, err := CheckRepoNaming(dir)
	if err != nil {
		t.Fatalf("CheckRepoNaming failed: %v", err)
	}
	if len(violations) != len(badFiles) {
		t.Fatalf("expected %d filename violations, got %d: %v", len(badFiles), len(violations), violations)
	}
}
