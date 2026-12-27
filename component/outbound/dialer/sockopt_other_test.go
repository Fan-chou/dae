//go:build !linux

// SPDX-License-Identifier: AGPL-3.0-only

package dialer

import (
	"errors"
	"testing"
)

func TestTransparentSocketsUnsupported(t *testing.T) {
	if !errors.Is(TproxyControl(nil), errors.ErrUnsupported) ||
		!errors.Is(UDPTproxyControl(nil), errors.ErrUnsupported) ||
		!errors.Is(TransparentControl(nil), errors.ErrUnsupported) {
		t.Fatal("transparent socket options require Linux")
	}
}
