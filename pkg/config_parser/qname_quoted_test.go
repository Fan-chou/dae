// SPDX-License-Identifier: AGPL-3.0-only

package config_parser

import (
	"strings"
	"testing"
)

func TestQnameQuoted(t *testing.T) {
	for _, line := range []string{"# note", "# }", "qname(regex: 'foo}bar') -> skip"} {
		s := "filter {\n" + line + "\nqname(suffix: example.org)\n}"
		got := rewriteBareQnameInFilterBlocks(s)
		if !strings.Contains(got, "example.org) -> skip") || !strings.Contains(got, line) {
			t.Errorf("rewrote %q as %q", s, got)
		}
	}
}
