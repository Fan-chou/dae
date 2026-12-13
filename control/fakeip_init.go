/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/daeuniverse/dae/component/routing"
	"github.com/daeuniverse/dae/config"
	"github.com/sirupsen/logrus"
)

func (c *ControlPlane) initFakeIP(
	ctx context.Context,
	log *logrus.Logger,
	dnsConfig *config.Dns,
	tagToNodeList map[string][]string,
	datReader *routing.DatReaderOptimizer,
) error {
	if c == nil || dnsConfig == nil {
		return nil
	}
	fake := dnsConfig.FakeIP
	store := fakeIPStoreFromContext(ctx)
	inet4, err := fake.Inet4Prefix()
	if err != nil {
		return err
	}
	inet6, err := fake.Inet6Prefix()
	if err != nil {
		return err
	}
	c.fakeIPConfiguredEnable = fake.Enable
	c.fakeIPSharedStore = store
	if !fake.Enable {
		// Disabled policies have no active pool, including the implicit
		// default range. They may still need to route retired addresses.
		if store == nil {
			return nil
		}
		// DNS and the datapath share this policy. Opening the shared store
		// during the first enable must not expose a prepared candidate.
		if !store.Ready() {
			c.fakeIPPolicy = NewFakeIPPolicy(fake, nil, c.routingMatcher, nil, uint64(c.policyIdentity.Epoch()))
			return nil
		}
		c.fakeIPPolicy = NewFakeIPPolicy(fake, store, c.routingMatcher, nil, uint64(c.policyIdentity.Epoch()))
		retire := func() { c.fakeIPPolicy.retainMappings(store) }
		if c.preparedDatapathCommit {
			c.pendingFakeIPRangeApply = retire
		} else {
			retire()
		}
		return nil
	}
	if err := fake.Validate(); err != nil {
		return err
	}
	c.fakeIPConfiguredInet4 = inet4
	c.fakeIPConfiguredInet6 = inet6
	if store == nil {
		store = NewFakeIPStore(FakeIPStorePath(".", fake.Path), fake.ResolvedMaxEntries())
		if err := store.Open(inet4, inet6); err != nil {
			return fmt.Errorf("open fakeip store: %w", err)
		}
		c.deferFuncs = append(c.deferFuncs, store.Close)
		c.fakeIPSharedStore = store
	} else if opened, err := store.ensureDNSOpen(ctx, fake, inet4, inet6); err != nil {
		return fmt.Errorf("open fakeip store: %w", err)
	} else if opened {
		if c.preparedDatapathCommit {
			c.fakeIPOpenedUncommitted = true
			c.deferFuncs = append(c.deferFuncs, c.rollbackUncommittedFakeIPOpen)
		}
	} else {
		if c.preparedDatapathCommit {
			c.pendingFakeIPRangeApply = func() {
				store.ApplyRanges(inet4, inet6)
			}
		} else {
			store.ApplyRanges(inet4, inet6)
		}
	}
	if warn := store.LoadWarning(); warn != nil && log != nil {
		log.WithError(warn).Warn("fakeip store snapshot reset")
	}

	filter, err := buildFakeIPFilterMatcher(log, datReader, fake, hostnamesFromNodeList(tagToNodeList))
	if err != nil {
		return err
	}
	c.fakeIPPolicy = NewFakeIPPolicy(fake, store, c.routingMatcher, filter, uint64(c.policyIdentity.Epoch()))
	if log != nil && fake.Enable {
		inet6Text := "off"
		if inet6.IsValid() {
			inet6Text = inet6.String()
		}
		log.Infof("selective FakeIP enabled: inet4=%s inet6=%s filter_mode=%s", inet4, inet6Text, fake.ResolvedFilterMode())
	}
	return nil
}

func (c *ControlPlane) fakeIPStore() *FakeIPStore {
	if c == nil {
		return nil
	}
	return c.fakeIPPolicy.Store()
}

func (c *ControlPlane) rollbackUncommittedFakeIPOpen() error {
	if c == nil || !c.fakeIPOpenedUncommitted {
		return nil
	}
	c.fakeIPOpenedUncommitted = false
	if c.fakeIPSharedStore != nil {
		c.fakeIPSharedStore.revertUncommittedOpen()
	}
	return nil
}

// Publish the read-only view only after retiring the candidate pool. The
// serving DNS controller may still be reading the policy during rollback.
func (p *FakeIPPolicy) retainMappings(store *FakeIPStore) {
	store.RetireActive(netip.Prefix{}, netip.Prefix{})
	if p != nil {
		p.store.Store(store)
	}
}
