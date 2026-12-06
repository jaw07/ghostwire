package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// memBind is an in-memory conn.Bind for tests in this package: packets sent to
// an address are delivered to whichever bind is wired to it.
type memBind struct {
	mu     sync.Mutex
	recvCh chan memPacket
	peers  map[string]*memBind // remote address -> bind
	done   chan struct{}
	closed bool
}

type memPacket struct {
	data []byte
	from string
}

type memEndpoint struct{ addr string }

func (e *memEndpoint) ClearSrc()           {}
func (e *memEndpoint) SrcToString() string { return "" }
func (e *memEndpoint) DstToString() string { return e.addr }
func (e *memEndpoint) DstToBytes() []byte  { return []byte(e.addr) }
func (e *memEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *memEndpoint) DstIP() netip.Addr {
	ap, _ := netip.ParseAddrPort(e.addr)
	return ap.Addr()
}

func newMemBind() *memBind {
	return &memBind{recvCh: make(chan memPacket, 1024), peers: make(map[string]*memBind), done: make(chan struct{})}
}

// wire connects two binds: what A sends to addrB reaches B, and vice versa.
func wire(a *memBind, addrA string, b *memBind, addrB string) {
	a.mu.Lock()
	a.peers[addrB] = b
	a.mu.Unlock()
	b.mu.Lock()
	b.peers[addrA] = a
	b.mu.Unlock()
}

func (b *memBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.closed {
		b.closed = false
		b.done = make(chan struct{})
	}
	done := b.done
	b.mu.Unlock()
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		// Closed wins over queued packets: other nodes keep sending to a
		// closed bind, and wireguard-go only stops its receive routine on
		// net.ErrClosed.
		select {
		case <-done:
			return 0, net.ErrClosed
		default:
		}
		select {
		case p := <-b.recvCh:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = &memEndpoint{addr: p.from}
			return 1, nil
		case <-done:
			return 0, net.ErrClosed
		}
	}
	return []conn.ReceiveFunc{recv}, 1, nil
}

func (b *memBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		close(b.done)
	}
	return nil
}

func (b *memBind) SetMark(uint32) error { return nil }
func (b *memBind) BatchSize() int       { return 1 }

func (b *memBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst := ep.DstToString()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	peer, ok := b.peers[dst]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("no path to %s", dst)
	}

	// Our address as the receiver knows it.
	var from string
	peer.mu.Lock()
	for addr, other := range peer.peers {
		if other == b {
			from = addr
		}
	}
	peer.mu.Unlock()

	for _, buf := range bufs {
		select {
		case peer.recvCh <- memPacket{data: append([]byte(nil), buf...), from: from}:
		default: // receiver's queue is full: drop, as a network would
		}
	}
	return nil
}

func (b *memBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return &memEndpoint{addr: s}, nil
}
