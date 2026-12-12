package control

import (
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/cilium/ebpf/link"
)

// A shared BPF generation owns one attachment per hook set. Distinct BPF
// objects must never share an attachment across fresh datapath reloads.
type sharedBPFHooks struct {
	sync.Mutex
	entries map[*bpfObjects]*sharedBPFHook
}

var tcpListenerLookups, skPidMonitors sharedBPFHooks

type sharedBPFHook struct {
	refs int
	link io.Closer
}

func (hooks *sharedBPFHooks) acquire(bpf *bpfObjects, attach func() (io.Closer, error)) error {
	hooks.Lock()
	defer hooks.Unlock()
	if entry := hooks.entries[bpf]; entry != nil {
		entry.refs++
		return nil
	}
	l, err := attach()
	if err != nil {
		return err
	}
	if hooks.entries == nil {
		hooks.entries = make(map[*bpfObjects]*sharedBPFHook)
	}
	hooks.entries[bpf] = &sharedBPFHook{refs: 1, link: l}
	return nil
}

func (hooks *sharedBPFHooks) release(bpf *bpfObjects) error {
	hooks.Lock()
	defer hooks.Unlock()
	entry := hooks.entries[bpf]
	if entry == nil {
		return nil
	}
	if entry.refs > 1 {
		entry.refs--
		return nil
	}
	if err := entry.link.Close(); err != nil {
		return err
	}
	delete(hooks.entries, bpf)
	return nil
}

func (c *controlPlaneCore) bindTCPListenerLookup(ns *DaeNetns, bpf *bpfObjects) error {
	err := tcpListenerLookups.acquire(bpf, func() (io.Closer, error) {
		var attached link.Link
		err := ns.WithRequired("attach TCP listener lookup", func() error {
			// WithRequired locks this goroutine to the thread inside daens.
			fd, err := os.Open("/proc/thread-self/ns/net")
			if err != nil {
				return err
			}
			defer fd.Close()
			attached, err = link.AttachNetNs(int(fd.Fd()), bpf.TproxyTcpListener)
			return err
		})
		if err != nil {
			closeQuietly(attached)
			return nil, err
		}
		return attached, nil
	})
	if err != nil {
		return fmt.Errorf("install TCP listener lookup: %w", err)
	}
	c.addManagedBpfHookCleanup(func() error { return tcpListenerLookups.release(bpf) })
	return nil
}
