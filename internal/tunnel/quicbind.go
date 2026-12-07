package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.zx2c4.com/wireguard/conn"
)

// QUIC datagram transport.
//
// Each WireGuard packet travels as one QUIC DATAGRAM frame (RFC 9221) inside
// a QUIC connection that presents itself as HTTP/3. On the wire it is QUIC:
// encrypted headers, UDP port of your choosing, the traffic class a great
// deal of ordinary web video already uses. Unlike the HTTPS transport there
// is no TCP underneath, so a lost packet does not hold up the ones behind it;
// DATAGRAM frames are never retransmitted.
//
// Two costs compared with plain UDP. QUIC's congestion controller also
// governs datagrams, so under sustained loss it slows the sender and packets
// queue briefly. And a QUIC connection has a client and a server, so two
// nodes that are both behind NAT cannot punch through to each other; they
// use a relay.

// QUICMTU is the tunnel MTU for the QUIC transport: a WireGuard packet has to
// fit in a single DATAGRAM frame of a minimum-size (1280-byte) QUIC packet.
const QUICMTU = 1150

// QUICBind implements conn.Bind over QUIC datagrams.
type QUICBind struct {
	serverName string

	mu     sync.Mutex
	udp    *net.UDPConn
	tr     *quic.Transport
	ln     *quic.Listener
	conns  map[string]*quicPeer
	recv   chan recvPacket
	done   chan struct{}
	closed bool
}

// quicPeer is one QUIC connection and its short send queue.
//
// SendDatagram blocks while QUIC's congestion controller is holding the
// sender back, and a blocked sender means packets waiting: on a lossy link
// that turned into seconds of delay. Late packets are worth less than lost
// ones here, so sends go through a queue with an age limit: a burst (a video
// keyframe is dozens of packets at once) passes straight through on a clear
// path, but a packet that has waited longer than quicMaxQueueDelay is
// discarded instead of sent.
type quicPeer struct {
	c *quic.Conn
	q chan quicPacket
}

type quicPacket struct {
	data   []byte
	queued time.Time
}

const (
	quicSendQueue     = 512
	quicMaxQueueDelay = 40 * time.Millisecond
)

func (p *quicPeer) run() {
	for {
		select {
		case pkt := <-p.q:
			if time.Since(pkt.queued) > quicMaxQueueDelay {
				continue
			}
			if p.c.SendDatagram(pkt.data) != nil {
				return
			}
		case <-p.c.Context().Done():
			return
		}
	}
}

type quicEndpoint struct{ addr string }

func (e *quicEndpoint) ClearSrc()           {}
func (e *quicEndpoint) SrcToString() string { return "" }
func (e *quicEndpoint) DstToString() string { return e.addr }
func (e *quicEndpoint) DstToBytes() []byte  { return []byte(e.addr) }
func (e *quicEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *quicEndpoint) DstIP() netip.Addr {
	ap, _ := netip.ParseAddrPort(e.addr)
	return ap.Addr()
}

// NewQUICBind creates the bind. serverName is the TLS SNI clients present.
func NewQUICBind(serverName string) *QUICBind {
	return &QUICBind{serverName: serverName, closed: true}
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
}

// Open binds the UDP port and starts accepting. One socket serves both
// incoming and outgoing connections.
func (b *QUICBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	cert, err := quicSelfSigned(b.serverName)
	if err != nil {
		udp.Close()
		return nil, 0, err
	}
	tr := &quic.Transport{Conn: udp}
	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h3"},
		MinVersion:   tls.VersionTLS13,
	}, quicConfig())
	if err != nil {
		udp.Close()
		return nil, 0, err
	}
	b.udp, b.tr, b.ln = udp, tr, ln
	b.conns = make(map[string]*quicPeer)
	b.recv = make(chan recvPacket, 1024)
	b.done = make(chan struct{})
	b.closed = false

	recv, done := b.recv, b.done
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			b.adopt(c, recv, done)
		}
	}()

	fn := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		default:
		}
		select {
		case p := <-recv:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = p.endpoint
			return 1, nil
		case <-done:
			return 0, net.ErrClosed
		}
	}
	return []conn.ReceiveFunc{fn}, uint16(udp.LocalAddr().(*net.UDPAddr).Port), nil
}

// adopt registers a connection under its peer address and starts reading
// datagrams from it.
func (b *QUICBind) adopt(qc *quic.Conn, recv chan recvPacket, done chan struct{}) *quicPeer {
	addr := qc.RemoteAddr().String()
	c := &quicPeer{c: qc, q: make(chan quicPacket, quicSendQueue)}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		qc.CloseWithError(0, "")
		return c
	}
	old := b.conns[addr]
	b.conns[addr] = c
	b.mu.Unlock()
	if old != nil {
		old.c.CloseWithError(0, "")
	}
	go c.run()

	go func() {
		ep := &quicEndpoint{addr: addr}
		for {
			data, err := qc.ReceiveDatagram(context.Background())
			if err != nil {
				b.mu.Lock()
				if b.conns[addr] == c {
					delete(b.conns, addr)
				}
				b.mu.Unlock()
				return
			}
			select {
			case recv <- recvPacket{data: data, endpoint: ep}:
			case <-done:
				return
			default: // receiver is behind: drop, as UDP would
			}
		}
	}()
	return c
}

func (b *QUICBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	close(b.done)
	for _, c := range b.conns {
		c.c.CloseWithError(0, "")
	}
	b.ln.Close()
	b.tr.Close()
	b.udp.Close()
	return nil
}

func (b *QUICBind) SetMark(uint32) error { return nil }
func (b *QUICBind) BatchSize() int       { return 1 }

func (b *QUICBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if _, err := netip.ParseAddrPort(s); err != nil {
		// Allow host names: resolve once.
		ua, rerr := net.ResolveUDPAddr("udp4", s)
		if rerr != nil {
			return nil, rerr
		}
		s = ua.String()
	}
	return &quicEndpoint{addr: s}, nil
}

func (b *QUICBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	ep, ok := endpoint.(*quicEndpoint)
	if !ok {
		return fmt.Errorf("invalid endpoint type")
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	c, tr, recv, done := b.conns[ep.addr], b.tr, b.recv, b.done
	b.mu.Unlock()

	if c == nil {
		ua, err := net.ResolveUDPAddr("udp4", ep.addr)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// The peer's certificate is not verified: as with the HTTPS
		// transport, the WireGuard handshake inside authenticates the peer.
		qc, err := tr.Dial(ctx, ua, &tls.Config{
			ServerName:         b.serverName,
			NextProtos:         []string{"h3"},
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		}, quicConfig())
		if err != nil {
			return fmt.Errorf("quic dial %s: %w", ep.addr, err)
		}
		c = b.adopt(qc, recv, done)
	}

	for _, buf := range bufs {
		select {
		// (copied: WireGuard reuses buf after Send returns)
		case c.q <- quicPacket{data: append([]byte(nil), buf...), queued: time.Now()}:
		default: // queue full: drop rather than delay
		}
	}
	return nil
}

// quicSelfSigned makes the throwaway certificate the listener presents.
func quicSelfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if name != "" {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

var (
	_ conn.Bind     = (*QUICBind)(nil)
	_ conn.Endpoint = (*quicEndpoint)(nil)
)
