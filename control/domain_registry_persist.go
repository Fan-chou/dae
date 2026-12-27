/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

const (
	domainRegistryVersion       = 1
	domainRegistryMaxEntries    = 16384
	domainRegistryFlushInterval = 60 * time.Second
)

type domainRegistryEntry struct {
	FQDN         string   `json:"fqdn"`
	QType        uint16   `json:"qtype"`
	IPs          []string `json:"ips"`
	DeadlineUnix int64    `json:"deadline_unix"`
}

type domainRegistrySnapshot struct {
	Version int                   `json:"version"`
	Entries []domainRegistryEntry `json:"entries"`
}

type domainRegistryPersister struct {
	path  string
	log   *logrus.Logger
	dirty atomic.Bool
	mu    sync.Mutex
	stop  chan struct{}
	done  chan struct{}
	once  sync.Once
}

type domainRegistryBaseDirKey struct{}

// WithDomainRegistryBaseDir sets the directory used to resolve a relative
// domain_registry_path (typically the directory containing config.dae).
func WithDomainRegistryBaseDir(ctx context.Context, dir string) context.Context {
	if ctx == nil || dir == "" {
		return ctx
	}
	return context.WithValue(ctx, domainRegistryBaseDirKey{}, dir)
}

func domainRegistryBaseDirFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if dir, ok := ctx.Value(domainRegistryBaseDirKey{}).(string); ok {
		return dir
	}
	return ""
}

// FlushDomainRegistry writes the current DNS cache snapshot synchronously when
// domain registry persistence is enabled. Safe to call on a nil ControlPlane.
func (c *ControlPlane) FlushDomainRegistry() error {
	if c == nil || c.domainRegistry == nil {
		return nil
	}
	return c.domainRegistry.saveFromController(c.dnsController)
}

func resolveDomainRegistryPath(baseDir, configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed == "" {
		return "", nil
	}
	if filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("domain_registry_path must be relative to persist.d/")
	}
	clean := filepath.Clean(trimmed)
	if !strings.HasPrefix(clean, "persist.d"+string(filepath.Separator)) {
		return "", fmt.Errorf("domain_registry_path %q must reside under persist.d/", configured)
	}
	if baseDir == "" {
		baseDir = "."
	}
	return filepath.Join(baseDir, clean), nil
}

func newDomainRegistryPersister(path string, log *logrus.Logger) *domainRegistryPersister {
	return &domainRegistryPersister{
		path: path,
		log:  log,
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
}

func (p *domainRegistryPersister) start(controller *DnsController) {
	if p == nil || p.path == "" || controller == nil {
		close(p.done)
		return
	}
	go func() {
		defer close(p.done)
		ticker := time.NewTicker(domainRegistryFlushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if p.dirty.Swap(false) {
					if err := p.saveFromController(controller); err != nil && p.log != nil {
						p.log.WithError(err).Warn("Failed to flush domain registry snapshot")
					}
				}
			case <-p.stop:
				return
			}
		}
	}()
}

func (p *domainRegistryPersister) markDirty() {
	if p == nil || p.path == "" {
		return
	}
	p.dirty.Store(true)
}

func (p *domainRegistryPersister) stopAndFlush(controller *DnsController) error {
	if p == nil || p.path == "" {
		return nil
	}
	p.once.Do(func() {
		close(p.stop)
	})
	<-p.done
	if controller == nil {
		return nil
	}
	return p.saveFromController(controller)
}

func collectDomainRegistrySnapshot(caches map[string]*DnsCache, now time.Time) domainRegistrySnapshot {
	snap := domainRegistrySnapshot{
		Version: domainRegistryVersion,
		Entries: make([]domainRegistryEntry, 0, min(len(caches), domainRegistryMaxEntries)),
	}
	for key, c := range caches {
		if len(snap.Entries) >= domainRegistryMaxEntries {
			break
		}
		if c == nil || c.RouteOnly {
			continue
		}
		deadline := c.OriginalDeadline
		if deadline.IsZero() {
			deadline = c.Deadline
		}
		if !deadline.After(now) {
			continue
		}
		var fqdn string
		var ips []string
		var qtype uint16
		for _, rr := range c.Answer {
			switch a := rr.(type) {
			case *dnsmessage.A:
				if addr, ok := netip.AddrFromSlice(a.A); ok && addr.Is4() {
					if fqdn == "" {
						fqdn = strings.ToLower(a.Hdr.Name)
					}
					if qtype == 0 {
						qtype = dnsmessage.TypeA
					}
					ips = append(ips, addr.String())
				}
			case *dnsmessage.AAAA:
				if addr, ok := netip.AddrFromSlice(a.AAAA); ok && addr.Is6() {
					if fqdn == "" {
						fqdn = strings.ToLower(a.Hdr.Name)
					}
					if qtype == 0 {
						qtype = dnsmessage.TypeAAAA
					}
					ips = append(ips, addr.String())
				}
			}
		}
		if fqdn == "" && key != "" {
			if name, _, ok := strings.Cut(key, ":"); ok && name != "" {
				fqdn = strings.ToLower(dnsmessage.Fqdn(name))
			}
		}
		if fqdn == "" || len(ips) == 0 {
			continue
		}
		snap.Entries = append(snap.Entries, domainRegistryEntry{
			FQDN:         fqdn,
			QType:        qtype,
			IPs:          ips,
			DeadlineUnix: deadline.Unix(),
		})
	}
	return snap
}

func writeDomainRegistryFile(path string, snap domainRegistrySnapshot) error {
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func readDomainRegistryFile(path string, now time.Time) ([]domainRegistryEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap domainRegistrySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("decode domain registry snapshot: %w", err)
	}
	if snap.Version != domainRegistryVersion {
		return nil, fmt.Errorf("unsupported domain registry snapshot version %d", snap.Version)
	}
	valid := make([]domainRegistryEntry, 0, min(len(snap.Entries), domainRegistryMaxEntries))
	nowUnix := now.Unix()
	for _, entry := range snap.Entries {
		if len(valid) >= domainRegistryMaxEntries {
			break
		}
		if entry.FQDN == "" || entry.DeadlineUnix <= nowUnix || len(entry.IPs) == 0 {
			continue
		}
		valid = append(valid, entry)
	}
	return valid, nil
}

func (p *domainRegistryPersister) saveFromController(controller *DnsController) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if controller == nil {
		return nil
	}
	caches := controller.CloneCacheForReload()
	snap := collectDomainRegistrySnapshot(caches, time.Now())
	return writeDomainRegistryFile(p.path, snap)
}

func (p *domainRegistryPersister) restoreIntoController(controller *DnsController, isFakeIP func(netip.Addr) bool) (int, error) {
	if p == nil || p.path == "" || controller == nil {
		return 0, nil
	}
	now := time.Now()
	entries, err := readDomainRegistryFile(p.path, now)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	restored := 0
	for _, entry := range entries {
		ttl := int(entry.DeadlineUnix - now.Unix())
		if ttl <= 0 {
			continue
		}
		fqdn := dnsmessage.Fqdn(strings.ToLower(entry.FQDN))
		var answersA, answersAAAA []dnsmessage.RR
		for _, ipStr := range entry.IPs {
			addr, parseErr := netip.ParseAddr(ipStr)
			if parseErr != nil || (isFakeIP != nil && isFakeIP(addr)) {
				continue
			}
			if addr.Is4() {
				answersA = append(answersA, &dnsmessage.A{
					Hdr: dnsmessage.RR_Header{Name: fqdn, Rrtype: dnsmessage.TypeA, Class: dnsmessage.ClassINET, Ttl: uint32(ttl)},
					A:   addr.AsSlice(),
				})
			} else if addr.Is6() {
				answersAAAA = append(answersAAAA, &dnsmessage.AAAA{
					Hdr:  dnsmessage.RR_Header{Name: fqdn, Rrtype: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, Ttl: uint32(ttl)},
					AAAA: addr.AsSlice(),
				})
			}
		}
		if len(answersA) > 0 {
			if err := controller.UpdateDnsCacheTtl(fqdn, dnsmessage.TypeA, answersA, nil, nil, ttl); err == nil {
				restored++
			}
		}
		if len(answersAAAA) > 0 {
			if err := controller.UpdateDnsCacheTtl(fqdn, dnsmessage.TypeAAAA, answersAAAA, nil, nil, ttl); err == nil {
				restored++
			}
		}
	}
	return restored, nil
}
