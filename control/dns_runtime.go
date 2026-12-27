/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/dns"
	"github.com/sirupsen/logrus"
)

type controlPlaneDNSRuntime struct {
	dnsController     *DnsController
	dnsRouting        *dns.Dns
	dnsFixedDomainTtl map[string]int
	// The config-derived controller tunables are retained here so that every
	// dnsControllerOption() caller — the initial build, reload reuse, and the
	// staged handoff — assembles the same behaviour. Patching them onto the
	// option at one call site silently resets them to zero at the others,
	// which turned the cache size limit off after a reload.
	dnsOptimisticCache    bool
	dnsOptimisticCacheTtl int
	dnsMaxCacheSize       int
	dnsIpVersionPrefer    int

	dnsListener               *DNSListener
	dnsListenerAddr           atomic.Pointer[string]
	dnsListenerStopRegistered bool
	delayDNSListenerStart     bool
	preparedDNSControllerHook func() error
	preparedDNSReuseHook      func() error
	preparedDNSStartHook      func() error
	dnsUpstreamsReady         chan struct{}
	dnsUpstreamAvailable      chan struct{}
	dnsUpstreamAvailableOnce  sync.Once
}

func newControlPlaneDNSRuntime(delayDNSListenerStart bool) controlPlaneDNSRuntime {
	return controlPlaneDNSRuntime{
		delayDNSListenerStart: delayDNSListenerStart,
		dnsUpstreamsReady:     make(chan struct{}),
		dnsUpstreamAvailable:  make(chan struct{}),
	}
}

func (r *controlPlaneDNSRuntime) cloneDnsCache() map[string]*DnsCache {
	if r == nil || r.dnsController == nil {
		return nil
	}
	return r.dnsController.CloneCacheForReload()
}

func (r *controlPlaneDNSRuntime) activeController(handoff *atomic.Pointer[DnsController]) *DnsController {
	if r == nil {
		return nil
	}
	if handoff != nil {
		if controller := handoff.Load(); controller != nil {
			return controller
		}
	}
	return r.dnsController
}

func (r *controlPlaneDNSRuntime) setDNSListener(listener *DNSListener) {
	if r == nil {
		return
	}
	r.dnsListener = listener
	if listener == nil {
		r.dnsListenerAddr.Store(nil)
		return
	}
	addr := listener.Addr()
	r.dnsListenerAddr.Store(&addr)
}

func (r *controlPlaneDNSRuntime) DNSListenerAddr() string {
	if r == nil {
		return ""
	}
	if addr := r.dnsListenerAddr.Load(); addr != nil {
		return *addr
	}
	return ""
}

func (r *controlPlaneDNSRuntime) registerListenerStop(deferFuncs *[]func() error, stop func() error) {
	if r == nil || r.dnsListener == nil || r.dnsListenerStopRegistered {
		return
	}
	r.dnsListenerStopRegistered = true
	if deferFuncs != nil && stop != nil {
		*deferFuncs = append(*deferFuncs, stop)
	}
}

func (r *controlPlaneDNSRuntime) stopOwnedDNSListener() error {
	if r == nil || r.dnsListener == nil {
		return nil
	}
	return r.dnsListener.Stop()
}

func (r *controlPlaneDNSRuntime) closeOwnedDNSController() error {
	if r == nil || r.dnsController == nil {
		return nil
	}
	return r.dnsController.Close()
}

func (r *controlPlaneDNSRuntime) restartDNSListener(deferFuncs *[]func() error, stop func() error) error {
	if r == nil || r.dnsListener == nil {
		return nil
	}
	if err := r.dnsListener.Start(); err != nil {
		return err
	}
	r.registerListenerStop(deferFuncs, stop)
	return nil
}

func (r *controlPlaneDNSRuntime) reuseDNSListenerFrom(previous *controlPlaneDNSRuntime, owner *ControlPlane, deferFuncs *[]func() error, stop func() error) bool {
	if r == nil || previous == nil || previous.dnsListener == nil {
		return false
	}
	if r.dnsListener == nil || previous.dnsListener.endpoint != r.dnsListener.endpoint {
		return false
	}

	listener := previous.dnsListener
	previous.setDNSListener(nil)
	listener.SwapController(owner)
	r.setDNSListener(listener)
	r.delayDNSListenerStart = false
	r.registerListenerStop(deferFuncs, stop)
	return true
}

// reuseDNSControllerFrom transfers DNS runtime ownership for reload by sharing
// the previous controller's long-lived store but binding a fresh facade to the
// replacement generation. The previous generation publishes that fresh facade
// through its handoff pointer via publishHandoff, so old in-flight DNS work and
// the new generation both resolve ActiveDnsController to the same replacement
// runtime while cache and forwarder state remain shared.
func (r *controlPlaneDNSRuntime) reuseDNSControllerFrom(previous *controlPlaneDNSRuntime, option *DnsControllerOption, routing *dns.Dns, log *logrus.Logger, publishHandoff func(*DnsController)) bool {
	if r == nil || previous == nil || previous.dnsController == nil {
		return false
	}

	oldController := previous.dnsController
	replacementController := r.dnsController
	reusedController, err := oldController.ReuseForReload(option, routing)
	if err != nil {
		if log != nil {
			log.WithError(err).Warn("failed to reuse DNS controller for reload")
		}
		return false
	}
	if replacementController != nil && replacementController != oldController {
		_ = replacementController.Close()
	}
	if publishHandoff != nil {
		publishHandoff(reusedController)
	}
	previous.dnsController = nil
	r.dnsController = reusedController
	return true
}

func (r *controlPlaneDNSRuntime) setPreparedDNSStartHook(hook func() error) {
	if r == nil {
		return
	}
	r.preparedDNSStartHook = hook
}

// setPreparedDNSControllerHook installs the controller ownership transfer that
// must happen before the prepared datapath refresh publishes the new slot.
func (r *controlPlaneDNSRuntime) setPreparedDNSControllerHook(hook func() error) {
	if r == nil {
		return
	}
	r.preparedDNSControllerHook = hook
}

func (r *controlPlaneDNSRuntime) setPreparedDNSReuseHook(hook func() error) {
	if r == nil {
		return
	}
	r.preparedDNSReuseHook = hook
}

func (r *controlPlaneDNSRuntime) waitDNSUpstreamsReady(ctx context.Context, timeout time.Duration) error {
	if r == nil || r.dnsUpstreamsReady == nil {
		return nil
	}
	if timeout <= 0 {
		select {
		case <-r.dnsUpstreamsReady:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.dnsUpstreamsReady:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("dns upstream warmup timed out after %v", timeout)
	}
}

func (r *controlPlaneDNSRuntime) waitDNSUpstreamAvailable(ctx context.Context, timeout time.Duration) error {
	if r == nil || r.dnsUpstreamAvailable == nil {
		return nil
	}
	if timeout <= 0 {
		select {
		case <-r.dnsUpstreamAvailable:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.dnsUpstreamAvailable:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("dns upstream availability timed out after %v", timeout)
	}
}

func (r *controlPlaneDNSRuntime) noteDNSUpstreamAvailable() {
	if r == nil || r.dnsUpstreamAvailable == nil {
		return
	}
	r.dnsUpstreamAvailableOnce.Do(func() {
		close(r.dnsUpstreamAvailable)
	})
}

func (r *controlPlaneDNSRuntime) startPreparedDNSListener(ctx context.Context, log *logrus.Logger, deferFuncs *[]func() error, stop func() error) error {
	return r.startPreparedDNSListenerWithWarmupTimeout(ctx, log, deferFuncs, stop, preparedDNSWarmupTimeout)
}

// clearPreparedDNSHooks drops the hooks installed for a staged reload. They
// close over the reload handoff, and through it the previous generation and its
// configuration, so a hook that outlives its use keeps every earlier generation
// reachable: each new generation would hold the one before it.
func (r *controlPlaneDNSRuntime) clearPreparedDNSHooks() {
	if r == nil {
		return
	}
	r.preparedDNSControllerHook = nil
	r.preparedDNSReuseHook = nil
	r.preparedDNSStartHook = nil
}

func (r *controlPlaneDNSRuntime) startPreparedDNSListenerWithWarmupTimeout(ctx context.Context, log *logrus.Logger, deferFuncs *[]func() error, stop func() error, warmupTimeout time.Duration) error {
	if r == nil {
		return nil
	}
	if !r.delayDNSListenerStart {
		// Nothing is deferred, so the hooks will never run.
		r.clearPreparedDNSHooks()
		return nil
	}
	if err := r.waitDNSUpstreamAvailable(ctx, warmupTimeout); err != nil {
		return fmt.Errorf("wait for DNS upstream availability before prepared cutover: %w", err)
	}
	if r.preparedDNSReuseHook != nil {
		if err := r.preparedDNSReuseHook(); err != nil {
			return err
		}
		r.preparedDNSReuseHook = nil
		if !r.delayDNSListenerStart {
			// The listener was reused, so the start hook is skipped. Drop it
			// as well: it still references the previous generation.
			r.preparedDNSStartHook = nil
			return nil
		}
	}
	if r.preparedDNSStartHook != nil {
		if err := r.preparedDNSStartHook(); err != nil {
			return err
		}
		r.preparedDNSStartHook = nil
	}
	if !r.delayDNSListenerStart {
		return nil
	}
	if err := r.restartDNSListener(deferFuncs, stop); err != nil {
		return err
	}
	r.delayDNSListenerStart = false
	return nil
}

// RestorePreparedDNSRuntimeForRollback returns DNS resources transferred to a
// prepared candidate back to the still-active previous generation.
func (c *ControlPlane) RestorePreparedDNSRuntimeForRollback(
	previous *ControlPlane,
	restoreController bool,
	restoreListener bool,
) (listenerRestoredActive bool, err error) {
	if c == nil || previous == nil {
		return false, fmt.Errorf("restore prepared DNS runtime: both control planes are required")
	}
	activeControlPlanePublication.mu.Lock()
	defer activeControlPlanePublication.mu.Unlock()

	if restoreController {
		if c.dnsController == nil {
			return false, fmt.Errorf("restore prepared DNS runtime: candidate controller is unavailable")
		}
		if previous.dnsController != nil {
			return false, fmt.Errorf("restore prepared DNS runtime: previous controller still owns a controller")
		}
	}
	if restoreListener {
		if c.dnsListener == nil {
			return false, fmt.Errorf("restore prepared DNS runtime: candidate listener is unavailable")
		}
		if previous.dnsListener != nil {
			return false, fmt.Errorf("restore prepared DNS runtime: previous listener still owns a listener")
		}
	}

	if restoreController {
		transferred := c.dnsController
		restored, restoreErr := transferred.ReuseForReload(previous.dnsControllerOption(), previous.dnsRouting)
		if restoreErr != nil {
			return false, fmt.Errorf("restore prepared DNS controller: %w", restoreErr)
		}
		if restored == nil {
			return false, fmt.Errorf("restore prepared DNS controller: restored controller is nil")
		}
		c.dnsController = nil
		previous.dnsController = restored
		previous.clearDNSHandoffControllerIfMatch(transferred)
	}

	if restoreListener {
		listener := c.dnsListener
		c.setDNSListener(nil)
		c.dnsListenerStopRegistered = false
		previous.setDNSListener(listener)
		listener.SwapController(previous)
		listenerRestoredActive = true
	}

	return listenerRestoredActive, nil
}
