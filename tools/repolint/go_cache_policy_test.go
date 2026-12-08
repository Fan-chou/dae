/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package repolint

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHackEnvRewritesEphemeralGoCache(t *testing.T) {
	root := repoRoot(t)
	envScript := filepath.Join(root, "hack", "env.sh")

	cases := []struct {
		name    string
		gocache string
	}{
		{name: "tmp_cache", gocache: "/tmp/ephemeral-go-cache-test"},
		{name: "cursor_sandbox_cache", gocache: "/tmp/cursor-sandbox-cache/session-xyz/go-build"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `. "$1" && printf '%s' "$GOCACHE"`, "_", envScript)
			cmd.Dir = root
			cmd.Env = append(filterEnv(os.Environ(), "GOCACHE", "KDAE_ROOT"),
				"GOCACHE="+tc.gocache,
				"KDAE_ROOT="+root,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("hack/env.sh failed: %v\n%s", err, out)
			}
			got := strings.TrimSpace(string(out))
			if got == "" || strings.HasPrefix(got, "/tmp/") || strings.Contains(got, "cursor-sandbox-cache") {
				t.Fatalf("expected durable GOCACHE outside /tmp and cursor-sandbox-cache, got %q", got)
			}
		})
	}
}

func TestCursorGoCacheHookRewritesGoAndMakeCommands(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	root := repoRoot(t)
	hookPath := filepath.Join(root, ".cursor", "hooks", "pin-go-cache.py")

	type hookResult struct {
		Permission   string         `json:"permission"`
		UpdatedInput map[string]any `json:"updated_input"`
	}

	runHook := func(command string) hookResult {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"tool_input": map[string]any{"command": command},
		})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("python3", hookPath)
		cmd.Dir = root
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("hook failed for %q: %v\n%s", command, err, out)
		}
		var res hookResult
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatalf("invalid hook JSON %q: %v", out, err)
		}
		return res
	}

	for _, cmdStr := range []string{"go test ./config/...", "make test", "GOOS=linux go vet ./..."} {
		res := runHook(cmdStr)
		updated, _ := res.UpdatedInput["command"].(string)
		if !strings.Contains(updated, "hack/bin") || !strings.Contains(updated, "hack/env.sh") {
			t.Fatalf("expected hook to wrap %q with hack/bin and hack/env.sh, got %q", cmdStr, updated)
		}
	}

	for _, cmdStr := range []string{"git status", ". hack/env.sh && go test ./..."} {
		res := runHook(cmdStr)
		if res.UpdatedInput != nil {
			t.Fatalf("expected hook to leave %q untouched, got %#v", cmdStr, res.UpdatedInput)
		}
	}
}

func TestNoTrackedGoCacheOrModDump(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := repoRoot(t)
	cmd := exec.Command("git", "ls-files", ".gocache", ".gotmp", ".gomodcache", "go-mod")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files failed: %v", err)
	}
	if tracked := strings.TrimSpace(string(out)); tracked != "" {
		t.Fatalf("Go cache or module dump must not be tracked in git:\n%s", tracked)
	}
}

func filterEnv(env []string, drop ...string) []string {
	skip := make(map[string]bool, len(drop))
	for _, k := range drop {
		skip[k] = true
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if !skip[key] {
			out = append(out, kv)
		}
	}
	return out
}
