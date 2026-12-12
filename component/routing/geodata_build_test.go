// SPDX-License-Identifier: AGPL-3.0-only
package routing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/common/assets"
	"github.com/sirupsen/logrus"
)

// Simulate four consumers within one control-plane build. No decoded
// entries survive between builds, so a reload always reads fresh data.
func BenchmarkGeoSiteBuild(b *testing.B) {
	path := os.Getenv("DAE_BENCH_GEOSITE")
	if path == "" {
		b.Skip("set DAE_BENCH_GEOSITE to a geosite.dat containing geolocation-!cn")
	}
	log := logrus.New()
	finder := assets.NewLocationFinder([]string{filepath.Dir(path)})
	for _, mode := range []string{"Separate", "Shared"} {
		b.Run(mode, func(b *testing.B) {
			for b.Loop() {
				var reader *DatReaderOptimizer
				for range 4 {
					if reader == nil || mode == "Separate" {
						reader = &DatReaderOptimizer{Logger: log, LocationFinder: finder}
					}
					params, err := reader.loadGeoSite(filepath.Base(path), "geolocation-!cn")
					if err != nil || len(params) == 0 {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
