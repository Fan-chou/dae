// SPDX-License-Identifier: AGPL-3.0-only

package dialer

import (
	"strconv"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
)

func BenchmarkURLTestSelection(b *testing.B) {
	typ := newTestNetworkType()
	var ds []*Dialer
	var attrs []*Annotation
	for i := range 64 {
		d := newNamedTestDialer(b, strconv.Itoa(i))
		d.mustGetCollection(typ).MovingAverage = time.Duration(i+10) * time.Millisecond
		ds = append(ds, d)
		attrs = append(attrs, &Annotation{})
	}
	a := NewAliveDialerSet(ds[0].Log, "test", typ, 0, consts.DialerSelectionPolicy_UrlTest, ds, attrs, func(bool) {}, true)
	for b.Loop() {
		if d, _ := a.GetMinLatency(nil); d == nil {
			b.Fatal("no candidate")
		}
	}
}
