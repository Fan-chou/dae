// SPDX-License-Identifier: AGPL-3.0-only

package routing

import (
	"testing"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/pkg/config_parser"
)

func TestInvalidIpversion(t *testing.T) {
	p := IpVersionParserFactory(func(_ *config_parser.Function, ver consts.IpVersionType, _ *Outbound) error {
		t.Errorf("invalid ipversion mask=%d", ver)
		return nil
	})
	err := p(nil, &config_parser.Function{}, "", []string{"7"}, nil)
	if err == nil {
		t.Fatal("accepted ipversion(7)")
	}
}
