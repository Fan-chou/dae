// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestDnsDefaults(t *testing.T) {
	f := filepath.Join(t.TempDir(), "main.dae")
	if err := os.WriteFile(f, []byte("include { missing.dae }\nglobal {}\nrouting { fallback: direct }"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := NewMerger(f).Merge()
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing include: %v", err)
	}
	if err := os.WriteFile(f, []byte("include { *.missing }\nglobal {}\nrouting { fallback: direct }"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewMerger(f).Merge(); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"", "dns {}", "dns { max_cache_size: 0 }"} {
		s, err := config_parser.Parse("global {}\nrouting { fallback: direct }\n" + extra)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(s)
		if err != nil {
			t.Fatal(err)
		}
		want := 65536
		if extra == "dns { max_cache_size: 0 }" {
			want = 0
		}
		if int(c.Dns.MaxCacheSize) != want {
			t.Fatalf("section=%q max=%d want=%d", extra, c.Dns.MaxCacheSize, want)
		}
	}
}
