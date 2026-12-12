// SPDX-License-Identifier: AGPL-3.0-only

package quicutils

import "testing"

func TestCloseLength(t *testing.T) {
	// A 62-bit varint encoding 2^32 cannot fit into int on 32-bit routers.
	if _, err := skipConnectionCloseFrame([]byte{0, 0xc0, 0, 0, 1, 0, 0, 0, 0}, false); err == nil {
		t.Fatal("accepted oversized reason")
	}
}
