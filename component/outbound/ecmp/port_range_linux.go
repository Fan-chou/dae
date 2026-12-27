//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"os"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
)

const (
	ipLocalPortRangePath = "/proc/sys/net/ipv4/ip_local_port_range"
	minShrunkPortSpan    = 64
)

// ResolveEffectivePortRange trims [minPort, maxPort] away from the Linux
// ephemeral port range when an overlap exists and a sufficiently wide
// non-overlapping subinterval remains.
func ResolveEffectivePortRange(minPort, maxPort uint16, log *logrus.Logger) (uint16, uint16) {
	if minPort >= maxPort {
		return minPort, maxPort
	}
	data, err := os.ReadFile(ipLocalPortRangePath)
	if err != nil {
		return minPort, maxPort
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return minPort, maxPort
	}
	ephLow, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return minPort, maxPort
	}
	ephHigh, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil || ephLow >= ephHigh {
		return minPort, maxPort
	}
	outLow, outHigh, trimmed := trimOverlappingPortRange(minPort, maxPort, uint16(ephLow), uint16(ephHigh))
	if trimmed && log != nil {
		log.WithFields(logrus.Fields{
			"configured_range": strconv.Itoa(int(minPort)) + "-" + strconv.Itoa(int(maxPort)),
			"ephemeral_range":  strconv.Itoa(int(ephLow)) + "-" + strconv.Itoa(int(ephHigh)),
			"effective_range":  strconv.Itoa(int(outLow)) + "-" + strconv.Itoa(int(outHigh)),
		}).Warn("ECMP source port range overlaps kernel ephemeral range; trimmed to non-overlapping subrange")
	}
	return outLow, outHigh
}

func trimOverlappingPortRange(minPort, maxPort, ephLow, ephHigh uint16) (uint16, uint16, bool) {
	if maxPort < ephLow || minPort > ephHigh {
		return minPort, maxPort, false
	}
	var bestLow, bestHigh uint16
	var bestSpan int
	if minPort < ephLow {
		candLow := minPort
		candHigh := ephLow - 1
		if span := int(candHigh) - int(candLow) + 1; span > bestSpan {
			bestLow, bestHigh, bestSpan = candLow, candHigh, span
		}
	}
	if maxPort > ephHigh {
		candLow := ephHigh + 1
		candHigh := maxPort
		if span := int(candHigh) - int(candLow) + 1; span > bestSpan {
			bestLow, bestHigh, bestSpan = candLow, candHigh, span
		}
	}
	if bestSpan >= minShrunkPortSpan {
		return bestLow, bestHigh, true
	}
	return minPort, maxPort, false
}
