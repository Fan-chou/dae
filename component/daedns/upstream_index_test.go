// SPDX-License-Identifier: AGPL-3.0-only

package daedns

import (
	"testing"

	componentdns "github.com/daeuniverse/dae/component/dns"
	"github.com/daeuniverse/dae/config"
)

func TestUpstreamIndex(t *testing.T) {
	raw := []config.KeyableString{"udp://192.0.2.1:53", "main:udp://192.0.2.2:53", "udp://192.0.2.3:53", "alt:udp://192.0.2.4:53", "main:udp://192.0.2.5:53"}
	r := &Router{upstreams: make(map[string]*componentdns.UpstreamResolver)}
	if err := r.initUpstreams(raw); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alt", "main"} {
		idx, ok := r.upstreamIDs[name]
		if !ok || int(idx) >= len(r.upstreamByIndex) || r.upstreamByIndex[idx] != r.upstreams[name] {
			t.Errorf("bad index for %s: %d", name, idx)
		}
	}
}
