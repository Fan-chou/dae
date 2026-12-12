// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"testing"
	"time"
)

func BenchmarkAnyfromAfterWrite(b *testing.B) {
	a := &Anyfrom{ttl: time.Minute}
	for b.Loop() {
		a.afterWrite(nil)
	}
}
