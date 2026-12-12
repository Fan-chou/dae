//go:build trace

// SPDX-License-Identifier: AGPL-3.0-only

package trace

import "testing"

func TestNearestSymbolUint64(t *testing.T) {
	saved := kallsyms
	defer func() { kallsyms = saved }()
	kallsyms = nil
	if got := NearestSymbol(10); got != (Symbol{}) {
		t.Fatal(got)
	}
	kallsyms = []Symbol{{Addr: 1}, {Addr: 1<<63 + 1}, {Addr: 1<<63 + 100}}
	if got := NearestSymbol(1); got.Addr != 1 {
		t.Fatal(got)
	}
	if got := NearestSymbol(1<<63 + 2); got.Addr != 1<<63+1 {
		t.Fatal(got)
	}
}
