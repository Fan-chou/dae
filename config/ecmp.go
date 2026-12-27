/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package config

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	DefaultEcmpPortMin uint16 = 20000
	DefaultEcmpPortMax uint16 = 29999
	minEcmpPort               = 1024
	minEcmpRangeSpan          = 256
)

// EcmpPolicy is a validated, generation-local snapshot of global ECMP
// source-port and IPv6 flow-label optimization settings.
type EcmpPolicy struct {
	Enabled       bool
	PortMin       uint16
	PortMax       uint16
	IPv6FlowLabel bool
}

// EcmpPolicy parses and validates ecmp_* global settings regardless of whether
// optimization is enabled, so malformed port ranges fail validation early.
func (g Global) EcmpPolicy() (EcmpPolicy, error) {
	p := EcmpPolicy{
		Enabled:       g.EcmpSourcePortOpt,
		PortMin:       DefaultEcmpPortMin,
		PortMax:       DefaultEcmpPortMax,
		IPv6FlowLabel: g.EcmpIPv6FlowLabel,
	}
	raw := strings.TrimSpace(g.EcmpSourcePortRange)
	if raw == "" {
		return p, nil
	}
	lowStr, highStr, ok := strings.Cut(raw, "-")
	if !ok || strings.Contains(highStr, "-") {
		return p, fmt.Errorf("ecmp_source_port_range %q must have form low-high", g.EcmpSourcePortRange)
	}
	low, err := strconv.ParseUint(strings.TrimSpace(lowStr), 10, 16)
	if err != nil {
		return p, fmt.Errorf("invalid ecmp_source_port_range start %q: %w", lowStr, err)
	}
	high, err := strconv.ParseUint(strings.TrimSpace(highStr), 10, 16)
	if err != nil {
		return p, fmt.Errorf("invalid ecmp_source_port_range end %q: %w", highStr, err)
	}
	if low < minEcmpPort || high > 65535 || low >= high {
		return p, fmt.Errorf("ecmp_source_port_range %q must satisfy %d <= low < high <= 65535", g.EcmpSourcePortRange, minEcmpPort)
	}
	if high-low+1 < minEcmpRangeSpan {
		return p, fmt.Errorf("ecmp_source_port_range %q must span at least %d ports", g.EcmpSourcePortRange, minEcmpRangeSpan)
	}
	p.PortMin = uint16(low)
	p.PortMax = uint16(high)
	return p, nil
}

func patchEcmp(c *Config) error {
	_, err := c.Global.EcmpPolicy()
	return err
}
