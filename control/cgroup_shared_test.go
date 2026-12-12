// SPDX-License-Identifier: AGPL-3.0-only

package control

import (
	"context"
	"errors"
	"testing"

	ciliumLink "github.com/cilium/ebpf/link"
	"github.com/sirupsen/logrus"
)

func TestSharedSkPidMonitor(t *testing.T) {
	path, attach := detectCgroupPathFunc, attachCgroupFunc
	defer func() { detectCgroupPathFunc = path; attachCgroupFunc = attach }()
	detectCgroupPathFunc = func() (string, error) { return "/test", nil }
	var links []*lookupTestLink
	failAt := 3
	attachCgroupFunc = func(ciliumLink.CgroupOptions) (cgroupAttachment, error) {
		if len(links) == failAt {
			return nil, errors.New("attach failed")
		}
		l := new(lookupTestLink)
		links = append(links, l)
		return l, nil
	}
	obj := new(bpfObjects)
	core := func() *controlPlaneCore {
		c := &controlPlaneCore{closed: context.Background(), log: logrus.New()}
		c.bpf.Store(obj)
		return c
	}
	first, second := core(), core()
	if err := first.setupSkPidMonitor(); err == nil {
		t.Fatal("missing attach error")
	}
	for _, l := range links {
		if l.closed != 1 {
			t.Fatal("partially attached link leaked")
		}
	}
	failAt = -1
	links = nil
	for _, c := range []*controlPlaneCore{first, second} {
		if err := c.setupSkPidMonitor(); err != nil {
			t.Fatal(err)
		}
	}
	if len(links) != 6 {
		t.Fatalf("attachments=%d", len(links))
	}
	for i, c := range []*controlPlaneCore{first, second} {
		if err := c.DetachBpfHooks(); err != nil {
			t.Fatal(err)
		}
		for _, l := range links {
			if l.closed != i {
				t.Fatalf("detach count %d want %d", l.closed, i)
			}
		}
	}
}
