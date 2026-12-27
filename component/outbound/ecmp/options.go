/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package ecmp

import (
	"context"
	"net/netip"
	"time"

	"github.com/sirupsen/logrus"
)

const (
	DefaultPortMin uint16 = 20000
	DefaultPortMax uint16 = 29999

	defaultScanCount           = 48
	defaultConfirmCount        = 3
	defaultConfirmRepeats      = 2
	defaultConfirmDelay        = 500 * time.Millisecond
	defaultMinGain             = 2 * time.Millisecond
	defaultMinGainRatio        = 0.025
	defaultInactiveBackoff     = 45 * time.Minute
	defaultTCPPoolTarget       = 24
	defaultTCPPoolMax          = 32
	defaultTCPCooldown         = 105 * time.Second
	defaultUDPPoolTarget       = 12
	defaultUDPPoolMax          = 16
	defaultUDPCooldown         = 3 * time.Second
	defaultConflictCooldown    = 30 * time.Second
	defaultRevalidateInterval  = 5 * time.Minute
	defaultPassiveFreshWindow  = 2 * time.Minute
	defaultExploreCount        = 4
	defaultProbeTimeout        = 2 * time.Second
	defaultProbeSpacing        = 75 * time.Millisecond
	defaultMaxConcurrentProbes = 2
	defaultStaleRTTThreshold   = 500 * time.Millisecond
	defaultToleranceAbs        = 2 * time.Millisecond
	defaultToleranceRatio      = 0.02
	defaultEvictAbs            = 5 * time.Millisecond
	defaultEvictRatio          = 1.35
	defaultRouteCacheTTL       = 10 * time.Second
)

// Prober performs a single active RTT measurement for one target/candidate.
type Prober interface {
	Probe(ctx context.Context, key TargetKey, cand Candidate, spec ProbeSpec, timeout time.Duration, mark uint32) (time.Duration, error)
}

// RouteResolver returns the egress source IP selected by the kernel for dst.
type RouteResolver interface {
	ResolveSrcIP(ctx context.Context, proto string, dstIP netip.Addr, dstPort uint16, mark uint32) (netip.Addr, error)
}

// Options configures an ECMP source-port and IPv6 flow-label Manager.
type Options struct {
	Enabled             bool
	PortMin             uint16
	PortMax             uint16
	EnableIPv6FlowLabel bool
	SoMark              uint32
	Log                 *logrus.Logger

	ScanCount           int
	ConfirmCount        int
	ConfirmRepeats      int
	ConfirmDelay        time.Duration
	MinGain             time.Duration
	MinGainRatio        float64
	InactiveBackoff     time.Duration
	TCPPoolTarget       int
	TCPPoolMax          int
	TCPCooldown         time.Duration
	UDPPoolTarget       int
	UDPPoolMax          int
	UDPCooldown         time.Duration
	ConflictCooldown    time.Duration
	RevalidateInterval  time.Duration
	PassiveFreshWindow  time.Duration
	ExploreCount        int
	ProbeTimeout        time.Duration
	ProbeSpacing        time.Duration
	MaxConcurrentProbes int
	StaleRTTThreshold   time.Duration
	ToleranceAbs        time.Duration
	ToleranceRatio      float64
	EvictAbs            time.Duration
	EvictRatio          float64
	RouteCacheTTL       time.Duration

	Now           func() time.Time
	Prober        Prober
	RouteResolver RouteResolver
}

func (o Options) withDefaults() Options {
	if o.PortMin == 0 && o.PortMax == 0 {
		o.PortMin = DefaultPortMin
		o.PortMax = DefaultPortMax
	}
	if o.ScanCount <= 0 {
		o.ScanCount = defaultScanCount
	}
	if o.ConfirmCount <= 0 {
		o.ConfirmCount = defaultConfirmCount
	}
	if o.ConfirmRepeats <= 0 {
		o.ConfirmRepeats = defaultConfirmRepeats
	}
	if o.ConfirmDelay < 0 {
		o.ConfirmDelay = 0
	} else if o.ConfirmDelay == 0 {
		o.ConfirmDelay = defaultConfirmDelay
	}
	if o.MinGain <= 0 {
		o.MinGain = defaultMinGain
	}
	if o.MinGainRatio <= 0 {
		o.MinGainRatio = defaultMinGainRatio
	}
	if o.InactiveBackoff <= 0 {
		o.InactiveBackoff = defaultInactiveBackoff
	}
	if o.TCPPoolTarget <= 0 {
		o.TCPPoolTarget = defaultTCPPoolTarget
	}
	if o.TCPPoolMax <= 0 {
		o.TCPPoolMax = defaultTCPPoolMax
	}
	if o.TCPPoolMax < o.TCPPoolTarget {
		o.TCPPoolMax = o.TCPPoolTarget
	}
	if o.TCPCooldown <= 0 {
		o.TCPCooldown = defaultTCPCooldown
	}
	if o.UDPPoolTarget <= 0 {
		o.UDPPoolTarget = defaultUDPPoolTarget
	}
	if o.UDPPoolMax <= 0 {
		o.UDPPoolMax = defaultUDPPoolMax
	}
	if o.UDPPoolMax < o.UDPPoolTarget {
		o.UDPPoolMax = o.UDPPoolTarget
	}
	if o.UDPCooldown <= 0 {
		o.UDPCooldown = defaultUDPCooldown
	}
	if o.ConflictCooldown <= 0 {
		o.ConflictCooldown = defaultConflictCooldown
	}
	if o.RevalidateInterval <= 0 {
		o.RevalidateInterval = defaultRevalidateInterval
	}
	if o.PassiveFreshWindow <= 0 {
		o.PassiveFreshWindow = defaultPassiveFreshWindow
	}
	if o.ExploreCount < 0 {
		o.ExploreCount = 0
	} else if o.ExploreCount == 0 {
		o.ExploreCount = defaultExploreCount
	}
	if o.ProbeTimeout <= 0 {
		o.ProbeTimeout = defaultProbeTimeout
	}
	if o.ProbeSpacing < 0 {
		o.ProbeSpacing = 0
	} else if o.ProbeSpacing == 0 {
		o.ProbeSpacing = defaultProbeSpacing
	}
	if o.MaxConcurrentProbes <= 0 {
		o.MaxConcurrentProbes = defaultMaxConcurrentProbes
	}
	if o.StaleRTTThreshold <= 0 {
		o.StaleRTTThreshold = defaultStaleRTTThreshold
	}
	if o.ToleranceAbs <= 0 {
		o.ToleranceAbs = defaultToleranceAbs
	}
	if o.ToleranceRatio <= 0 {
		o.ToleranceRatio = defaultToleranceRatio
	}
	if o.EvictAbs <= 0 {
		o.EvictAbs = defaultEvictAbs
	}
	if o.EvictRatio <= 1 {
		o.EvictRatio = defaultEvictRatio
	}
	if o.RouteCacheTTL <= 0 {
		o.RouteCacheTTL = defaultRouteCacheTTL
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Prober == nil {
		o.Prober = defaultProber{}
	}
	if o.RouteResolver == nil {
		o.RouteResolver = defaultRouteResolver{}
	}
	return o
}
