// SPDX-License-Identifier: AGPL-3.0-only

package outbound

import "time"

// Reason counts include events hidden by log level or log throttling. They
// count decisions, not packets, and reset with the owning group generation.
func countRecoveryReason(counts map[string]uint64, reason string) map[string]uint64 {
	if counts == nil {
		counts = make(map[string]uint64)
	}
	if _, exists := counts[reason]; !exists && len(counts) >= 32 {
		reason = "other"
	}
	counts[reason]++
	return counts
}

type RecoveryDiagnostics struct {
	PolicyEpoch        uint64                    `json:"policy_epoch"`
	Group              string                    `json:"group"`
	QualityMode        string                    `json:"quality_mode"`
	QualityReasons     map[string]uint64         `json:"quality_reasons"`
	QualitySwitches    int                       `json:"quality_switches_in_window"`
	QualitySwitchLimit int                       `json:"quality_switch_limit"`
	QualityWindowMS    int64                     `json:"quality_window_ms"`
	SiteRecovery       []SiteRecoveryDiagnostics `json:"site_recovery"`
}

type SiteRecoveryDiagnostics struct {
	Network        string            `json:"network"`
	Reasons        map[string]uint64 `json:"reasons"`
	Switches       int               `json:"switches_in_window"`
	SwitchLimit    int               `json:"switch_limit"`
	WindowMS       int64             `json:"window_ms"`
	InFlight       int               `json:"in_flight"`
	LastProbeAt    time.Time         `json:"last_probe_at"`
	LastRecoveryAt time.Time         `json:"last_recovery_at"`
}

func copyRecoveryCounts(in map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(in))
	for k, n := range in {
		out[k] = n
	}
	return out
}

func countRecentRecoverySwitches(times []time.Time, now time.Time) int {
	n := 0
	for _, t := range times {
		if now.Sub(t) < siteStickyDiagnosticWindow {
			n++
		}
	}
	return n
}

// RecoveryDiagnostics is a read-only view. It never prunes budget slices,
// advances a retry deadline, expires a probe or changes node admission.
func (g *DialerGroup) RecoveryDiagnostics(now time.Time) RecoveryDiagnostics {
	s := RecoveryDiagnostics{
		Group:              g.Name,
		QualityMode:        "off",
		QualityReasons:     map[string]uint64{},
		SiteRecovery:       []SiteRecoveryDiagnostics{},
		QualitySwitchLimit: 10,
		QualityWindowMS:    siteStickyDiagnosticWindow.Milliseconds(),
	}
	if q := g.quality; q != nil {
		q.mu.Lock()
		s.QualityMode = q.options.Mode
		s.QualityReasons = copyRecoveryCounts(q.diagnosticReasons)
		s.QualitySwitches = countRecentRecoverySwitches(q.switches, now)
		q.mu.Unlock()
	}
	if t := g.siteSticky; t != nil {
		t.mu.Lock()
		var inFlight [2]int
		for key, e := range t.entries {
			if e != nil && e.trial != nil {
				inFlight[l4StatsIndex(key.net)]++
			}
		}
		for i, network := range [2]string{"tcp", "udp"} {
			stats := &t.l4Stats[i]
			s.SiteRecovery = append(s.SiteRecovery, SiteRecoveryDiagnostics{
				Network:        network,
				Reasons:        copyRecoveryCounts(stats.diagnosticReasons),
				Switches:       countRecentRecoverySwitches(stats.switches, now),
				SwitchLimit:    siteStickySiteSwitchCap,
				WindowMS:       siteStickySiteSwitchWindow.Milliseconds(),
				InFlight:       inFlight[i],
				LastProbeAt:    stats.lastProbeAt,
				LastRecoveryAt: stats.lastRecoveryAt,
			})
		}
		t.mu.Unlock()
	}
	return s
}
