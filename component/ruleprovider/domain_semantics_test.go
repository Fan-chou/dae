// SPDX-License-Identifier: AGPL-3.0-only
package ruleprovider

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/component/routing/domain_matcher"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/sirupsen/logrus"
)

func TestDomainProviderLabelSemantics(t *testing.T) {
	m := domain_matcher.NewAhocorasickSlimtrie(logrus.New(), 6)
	for i, raw := range []string{"example.com", "+.example.com", "*.example.com", ".example.com", "+.*.example.com", ".*.example.com"} {
		f, err := parseItem(raw, "domain")
		if err != nil {
			t.Fatal(err)
		}
		p := f.Params[0]
		m.AddSet(i, []string{p.Val}, consts.RoutingDomainKey(p.Key))
	}
	if err := m.Build(); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]uint32{"example.com": 3, "a.example.com": 30, "b.a.example.com": 58, "notexample.com": 0} {
		if got := m.MatchDomainBitmap(host)[0]; got != want {
			t.Errorf("%s bits=%b want=%b", host, got, want)
		}
	}
}

func TestProviderRefreshPreservesCompiledExpression(t *testing.T) {
	atom := &routing.OrderedExpr{Op: "atom", Atom: &config_parser.Function{Name: "ruleset", Params: []*config_parser.Param{{Val: "p"}}}}
	root := &routing.OrderedExpr{Op: "and", MemoID: 7, Children: []*routing.OrderedExpr{atom}}
	f, err := routing.WrapOrderedExpr(root)
	if err != nil {
		t.Fatal(err)
	}
	rules := []*config_parser.RoutingRule{{AndFunctions: []*config_parser.Function{f}, Outbound: config_parser.Function{Name: "proxy"}}}
	for _, name := range []string{"first.test", "second.test"} {
		domain, err := parseItem(name, "domain")
		if err != nil {
			t.Fatal(err)
		}
		out, err := ExpandRoutingRules(rules, Registry{"p": {Functions: []*config_parser.Function{domain}}})
		if err != nil {
			t.Fatal(err)
		}
		e, err := routing.DecodeOrderedExpr(out[0].AndFunctions[0])
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if err := e.Walk(func(fn *config_parser.Function) error { got = fn.Params[0].Val; return nil }); err != nil {
			t.Fatal(err)
		}
		if got != name || root.Children[0] != atom || root.MemoID != 7 {
			t.Fatalf("refresh returned %q for %q or mutated input", got, name)
		}
	}
}
