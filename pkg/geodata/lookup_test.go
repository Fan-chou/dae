// SPDX-License-Identifier: AGPL-3.0-only
package geodata

import (
	"bytes"
	"os"
	"testing"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestDecodeEntryBounds(t *testing.T) {
	for _, raw := range [][]byte{{10, 1, 10, 0}, {10, 2, 10, 9}, {10, 7, 10, 2, 'C', 'N'}, {10, 2, 10, 128}} {
		if _, err := emitBytes(bytes.NewReader(raw), "CN"); err == nil {
			t.Fatalf("accepted %x", raw)
		}
	}
	first := append([]byte{10, 2, 'U', 'S'}, make([]byte, 128<<10)...)
	last := []byte{10, 2, 'C', 'N'}
	raw := protowire.AppendBytes([]byte{10}, first)
	raw = protowire.AppendBytes(append(raw, 10), last)
	got, err := emitBytes(bytes.NewReader(raw), "cn")
	if err != nil || !bytes.Equal(got, last) {
		t.Fatalf("got %x, err=%v", got, err)
	}
}

func BenchmarkGeoSiteLookup(b *testing.B) {
	path := os.Getenv("DAE_BENCH_GEOSITE")
	if path == "" {
		b.Skip("set DAE_BENCH_GEOSITE to a geosite.dat containing geolocation-!cn")
	}
	b.Run("Decode", func(b *testing.B) {
		for b.Loop() {
			if data, err := Decode(path, "geolocation-!cn"); err != nil || len(data) == 0 {
				b.Fatal(err)
			}
		}
	})
	b.Run("Unmarshal", func(b *testing.B) {
		log := logrus.New()
		for b.Loop() {
			site, err := UnmarshalGeoSite(log, path, "geolocation-!cn")
			if err != nil || len(site.Domain) == 0 {
				b.Fatal(err)
			}
		}
	})
}
