package tunnel

import (
	"net/netip"
	"os"
	"sync"
)

// Relay forwarding.
//
// A relay node carries traffic between two peers that cannot reach each other
// directly (both behind NAT). Each of them routes the other's mesh IP through
// the relay's WireGuard session; the relay decrypts a packet from one, sees
// that its destination is another mesh address, and hands it straight back to
// WireGuard, which encrypts it for the destination peer.
//
// The turn-around happens here, in the TUN wrapper, rather than in the kernel:
// a transit packet written towards the TUN is queued and returned from the
// next Read as if a local application had sent it. That needs no IP forwarding
// sysctl or routing configuration on the relay host, and works the same on
// every platform and with the userspace network stack.
//
// The relay sees transit packets in the clear (it terminates both WireGuard
// sessions), which is why only nodes holding the CA-signed relay or admin
// role forward.

// relayPumpOffset is the headroom the pump leaves in front of each packet it
// reads from the real TUN. Platform TUN implementations need a few bytes
// there; 16 matches what wireguard-go itself uses.
const relayPumpOffset = 16

// relayState is the forwarding half of a filteredTUN. It is nil on nodes that
// do not relay, whose data path is then exactly as before.
type relayState struct {
	local  netip.Addr   // this node's mesh IP
	prefix netip.Prefix // the mesh subnet

	fromTUN chan []byte // packets read from the real TUN
	transit chan []byte // packets turned around towards another peer
	closed  chan struct{}
	once    sync.Once
	pool    sync.Pool
}

func newRelayState(local netip.Addr, prefix netip.Prefix) *relayState {
	r := &relayState{
		local:   local,
		prefix:  prefix,
		fromTUN: make(chan []byte, 256),
		transit: make(chan []byte, 1024),
		closed:  make(chan struct{}),
	}
	r.pool.New = func() any {
		b := make([]byte, 0, 2048)
		return &b
	}
	return r
}

func (r *relayState) get(n int) []byte {
	bp := r.pool.Get().(*[]byte)
	if cap(*bp) < n {
		return make([]byte, n)
	}
	return (*bp)[:n]
}

func (r *relayState) put(b []byte) {
	if cap(b) <= 4096 {
		b = b[:0]
		r.pool.Put(&b)
	}
}

// isTransit reports whether an inbound packet should be forwarded to another
// peer rather than delivered locally: IPv4, addressed inside the mesh subnet,
// and not to this node.
func (r *relayState) isTransit(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	return dst != r.local && r.prefix.Contains(dst)
}

// decrementTTL lowers the IPv4 TTL by one and patches the header checksum
// (RFC 1624). It reports false if the packet has no hops left. Two relays
// routing a destination through each other would otherwise loop a packet
// forever.
func decrementTTL(pkt []byte) bool {
	if pkt[8] <= 1 {
		return false
	}
	pkt[8]--
	// The TTL is the high byte of the 16-bit word at offset 8, so lowering it
	// by one raises the one's-complement checksum by 0x0100.
	sum := uint32(pkt[10])<<8 | uint32(pkt[11])
	sum += 0x0100
	sum = (sum & 0xffff) + (sum >> 16)
	pkt[10], pkt[11] = byte(sum>>8), byte(sum)
	return true
}

// forward queues a transit packet for the next Read. The packet is copied:
// the caller's buffer belongs to wireguard-go.
func (r *relayState) forward(pkt []byte) {
	cp := r.get(len(pkt))
	copy(cp, pkt)
	if !decrementTTL(cp) {
		r.put(cp)
		return
	}
	select {
	case r.transit <- cp:
	default:
		r.put(cp) // queue full: drop, as any congested router would
	}
}

// pump moves packets from the real TUN into fromTUN so Read can wait on local
// and transit packets at once.
func (f *filteredTUN) pump() {
	r := f.relay
	batch := f.Device.BatchSize()
	if batch < 1 {
		batch = 1
	}
	mtu, err := f.Device.MTU()
	if err != nil || mtu <= 0 {
		mtu = 1500
	}
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, relayPumpOffset+mtu+64)
	}
	sizes := make([]int, batch)

	for {
		n, err := f.Device.Read(bufs, sizes, relayPumpOffset)
		for i := 0; i < n; i++ {
			pkt := r.get(sizes[i])
			copy(pkt, bufs[i][relayPumpOffset:relayPumpOffset+sizes[i]])
			select {
			case r.fromTUN <- pkt:
			case <-r.closed:
				return
			}
		}
		if err != nil {
			r.once.Do(func() { close(r.closed) })
			return
		}
		select {
		case <-r.closed:
			return
		default:
		}
	}
}

// readRelay is Read for a relay node: it returns whichever of local and
// transit packets are ready, filling as much of the batch as is waiting.
func (f *filteredTUN) readRelay(bufs [][]byte, sizes []int, offset int) (int, error) {
	r := f.relay
	filter := f.current()
	n := 0

	// take copies pkt into the next slot; local packets pass the egress
	// filter, transit packets were already checked when they arrived.
	take := func(pkt []byte, local bool) {
		defer r.put(pkt)
		if len(pkt) > len(bufs[n])-offset {
			return
		}
		if local && filter != nil && !filter.Allow(pkt, "egress") {
			return
		}
		sizes[n] = copy(bufs[n][offset:], pkt)
		n++
	}

	for n == 0 {
		select {
		case pkt := <-r.fromTUN:
			take(pkt, true)
		case pkt := <-r.transit:
			take(pkt, false)
		case <-r.closed:
			return 0, os.ErrClosed
		}
	}
	for n < len(bufs) {
		select {
		case pkt := <-r.fromTUN:
			take(pkt, true)
		case pkt := <-r.transit:
			take(pkt, false)
		default:
			return n, nil
		}
	}
	return n, nil
}
