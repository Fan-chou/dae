// SPDX-License-Identifier: AGPL-3.0-only

package mihomo

import (
	"testing"

	"github.com/daeuniverse/dae/common"
)

func TestNestedArguments(t *testing.T) {
	l := newLowerer(RuleEnv{})
	f, err := l.action(action{target: "COMPATIBLE"})
	if err != nil || f.Name != "direct" {
		t.Fatalf("COMPATIBLE: %v %v", f, err)
	}
	e, err := parseExpression("DOMAIN-REGEX,^a{1,3}$", Rule{})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.atom.args) != 1 || e.atom.args[0] != "^a{1,3}$" {
		t.Fatal(e.atom.args)
	}
	p, err := l.lowerAtom(atom{typ: "DST-PORT", args: []string{"80/443"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Params) != 2 || p.Params[0].Val != "80" || p.Params[1].Val != "443" {
		t.Fatal(p.Params)
	}
	for _, arg := range p.Params {
		if _, err = common.ParsePortRange(arg.Val); err != nil {
			t.Fatal(err)
		}
	}
}
