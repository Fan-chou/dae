//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import "github.com/sirupsen/logrus"

// ResolveEffectivePortRange returns the configured range unchanged on non-Linux systems.
func ResolveEffectivePortRange(minPort, maxPort uint16, _ *logrus.Logger) (uint16, uint16) {
	return minPort, maxPort
}
