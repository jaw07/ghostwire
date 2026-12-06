package tunnel

import (
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// PacketFilter decides whether an IP packet may traverse the data path.
//
// direction is "egress" for packets read from the local TUN (outbound, this
// node is the source), "ingress" for packets received from a peer that are
// about to be written to the local TUN, and "forward" for packets a relay
// node received from one peer and is about to send on to another. It mirrors
// the direction argument of policy.Enforcer.CheckPacket so the enforcer can be
// adapted directly.
type PacketFilter interface {
	Allow(packet []byte, direction string) bool
}

// filteredTUN wraps a tun.Device and applies a PacketFilter to every packet in
// both directions. The filter is swappable at runtime (and may be nil, meaning
// allow-all) so the device can be created before the policy enforcer exists and
// have the enforcer attached during startup. Read/Write are the only methods
// that need policy; all others are promoted from the embedded tun.Device.
type filteredTUN struct {
	tun.Device
	filter atomic.Pointer[filterHolder]

	// relay is non-nil on a node that forwards between peers (see relay.go).
	relay *relayState
}

// filterHolder boxes a PacketFilter so it can be stored in an atomic.Pointer
// regardless of the filter's concrete type.
type filterHolder struct {
	f PacketFilter
}

func newFilteredTUN(dev tun.Device) *filteredTUN {
	return &filteredTUN{Device: dev}
}

// newRelayTUN is newFilteredTUN for a relay node: packets arriving from one
// peer for another mesh address are turned around instead of delivered.
func newRelayTUN(dev tun.Device, local netip.Addr, prefix netip.Prefix) *filteredTUN {
	f := &filteredTUN{Device: dev, relay: newRelayState(local, prefix)}
	go f.pump()
	return f
}

// Close stops the relay pump (if any) and closes the underlying device.
func (f *filteredTUN) Close() error {
	if f.relay != nil {
		f.relay.once.Do(func() { close(f.relay.closed) })
	}
	return f.Device.Close()
}

// SetFilter installs (or clears, with nil) the active packet filter.
func (f *filteredTUN) SetFilter(filter PacketFilter) {
	if filter == nil {
		f.filter.Store(nil)
		return
	}
	f.filter.Store(&filterHolder{f: filter})
}

func (f *filteredTUN) current() PacketFilter {
	h := f.filter.Load()
	if h == nil {
		return nil
	}
	return h.f
}

// Read reads packets from the underlying TUN (outbound traffic from local
// applications) and drops any the filter denies, compacting the survivors to
// the front of bufs/sizes so the returned count reflects only allowed packets.
func (f *filteredTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if f.relay != nil {
		return f.readRelay(bufs, sizes, offset)
	}
	n, err := f.Device.Read(bufs, sizes, offset)
	if err != nil || n == 0 {
		return n, err
	}
	filter := f.current()
	if filter == nil {
		return n, nil
	}

	w := 0
	for i := 0; i < n; i++ {
		pkt := bufs[i][offset : offset+sizes[i]]
		if filter.Allow(pkt, "egress") {
			if w != i {
				copy(bufs[w][offset:offset+sizes[i]], pkt)
				sizes[w] = sizes[i]
			}
			w++
		}
	}
	return w, nil
}

// Write writes packets to the underlying TUN (inbound traffic received from
// peers) after dropping any the filter denies. Denied packets are removed
// in place; the caller's count semantics are preserved by reporting all
// packets as consumed (wireguard-go ignores the returned count on write).
func (f *filteredTUN) Write(bufs [][]byte, offset int) (int, error) {
	filter := f.current()
	if filter == nil && f.relay == nil {
		return f.Device.Write(bufs, offset)
	}

	w := 0
	for i := range bufs {
		pkt := bufs[i][offset:]
		if f.relay != nil && f.relay.isTransit(pkt) {
			// For another peer: forward it, never deliver it locally.
			if filter == nil || filter.Allow(pkt, "forward") {
				f.relay.forward(pkt)
			}
			continue
		}
		if filter == nil || filter.Allow(pkt, "ingress") {
			bufs[w] = bufs[i]
			w++
		}
	}
	if w == 0 {
		// Everything dropped; nothing to write but the batch is consumed.
		return len(bufs), nil
	}
	if _, err := f.Device.Write(bufs[:w], offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}
