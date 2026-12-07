package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ipv4Packet builds an IPv4/UDP packet with a correct header checksum.
func ipv4Packet(src, dst string, ttl byte) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 28)
	p[8] = ttl
	p[9] = 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:12], headerChecksum(p[:20]))
	return p
}

// headerChecksum computes the IPv4 header checksum from scratch (with the
// checksum field treated as zero).
func headerChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i < len(h); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// The incremental checksum update must agree with recomputing it, for every
// TTL and across header contents that exercise the carry.
func TestDecrementTTLChecksum(t *testing.T) {
	for ttl := 2; ttl <= 255; ttl++ {
		for _, dst := range []string{"10.0.0.3", "10.255.255.254", "10.0.255.1"} {
			p := ipv4Packet("10.0.0.1", dst, byte(ttl))
			if !decrementTTL(p) {
				t.Fatalf("ttl %d: refused", ttl)
			}
			if p[8] != byte(ttl-1) {
				t.Fatalf("ttl %d: now %d", ttl, p[8])
			}
			if got, want := binary.BigEndian.Uint16(p[10:12]), headerChecksum(p[:20]); got != want {
				t.Fatalf("ttl %d dst %s: checksum %#04x, recomputed %#04x", ttl, dst, got, want)
			}
		}
	}
	for _, ttl := range []byte{0, 1} {
		if decrementTTL(ipv4Packet("10.0.0.1", "10.0.0.3", ttl)) {
			t.Errorf("ttl %d: packet with no hops left was forwarded", ttl)
		}
	}
}

func TestIsTransit(t *testing.T) {
	r := newRelayState(netip.MustParseAddr("10.0.0.2"), netip.MustParsePrefix("10.0.0.0/24"))
	cases := []struct {
		dst  string
		want bool
	}{
		{"10.0.0.3", true},   // another mesh node
		{"10.0.0.2", false},  // this node
		{"192.0.2.1", false}, // outside the mesh: never forwarded
		{"10.0.1.3", false},
	}
	for _, c := range cases {
		if got := r.isTransit(ipv4Packet("10.0.0.1", c.dst, 64)); got != c.want {
			t.Errorf("dst %s: isTransit = %v, want %v", c.dst, got, c.want)
		}
	}
	if r.isTransit([]byte{0x60, 0, 0, 0}) {
		t.Error("a short / non-IPv4 packet was treated as transit")
	}
}

func TestPlanRoutes(t *testing.T) {
	peer := func(id string, alive, relay bool, via string) routePeer {
		return routePeer{NodeID: id, Alive: alive, IsRelay: relay, Via: via}
	}
	cases := []struct {
		name        string
		peers       []routePeer
		selfIsRelay bool
		want        map[string]string
	}{
		{"direct link up stays direct",
			[]routePeer{peer("b", true, false, ""), peer("r", true, true, "")}, false,
			map[string]string{"b": "", "r": ""}},
		{"no direct link goes through the relay",
			[]routePeer{peer("b", false, false, ""), peer("r", true, true, "")}, false,
			map[string]string{"b": "r", "r": ""}},
		{"direct link recovered: back to direct",
			[]routePeer{peer("b", true, false, "r"), peer("r", true, true, "")}, false,
			map[string]string{"b": "", "r": ""}},
		{"relay itself down: nothing to route through",
			[]routePeer{peer("b", false, false, "r"), peer("r", false, true, "")}, false,
			map[string]string{"b": "", "r": ""}},
		{"current relay is kept while it is up",
			[]routePeer{peer("b", false, false, "r2"), peer("r1", true, true, ""), peer("r2", true, true, "")}, false,
			map[string]string{"b": "r2", "r1": "", "r2": ""}},
		{"current relay down: fail over to another",
			[]routePeer{peer("b", false, false, "r2"), peer("r1", true, true, ""), peer("r2", false, true, "")}, false,
			map[string]string{"b": "r1", "r1": "", "r2": "r1"}},
		{"a non-relay peer is never used as a relay",
			[]routePeer{peer("b", false, false, ""), peer("c", true, false, "")}, false,
			map[string]string{"b": "", "c": ""}},
		{"a relay node never routes through another relay",
			[]routePeer{peer("b", false, false, ""), peer("r", true, true, "")}, true,
			map[string]string{"b": "", "r": ""}},
		{"a new peer gets time to connect directly first",
			[]routePeer{{NodeID: "b", Pending: true}, peer("r", true, true, "")}, false,
			map[string]string{"b": "", "r": ""}},
	}
	for _, c := range cases {
		got := planRoutes(c.peers, c.selfIsRelay)
		for id, want := range c.want {
			if got[id] != want {
				t.Errorf("%s: route for %s = %q, want %q", c.name, id, got[id], want)
			}
		}
	}
}

func TestParseLinkStats(t *testing.T) {
	ipc := "private_key=aa\nlisten_port=51820\n" +
		"public_key=1111\nendpoint=203.0.113.5:40000\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=0\nrx_bytes=4096\ntx_bytes=10\nallowed_ip=10.0.0.2/32\n" +
		"public_key=2222\nlast_handshake_time_sec=0\nrx_bytes=0\n"
	got := parseLinkStats(ipc)
	if len(got) != 2 {
		t.Fatalf("parsed %d peers, want 2", len(got))
	}
	if a := got["1111"]; a.Endpoint != "203.0.113.5:40000" || a.RxBytes != 4096 || a.LastHandshake.Unix() != 1700000000 {
		t.Errorf("peer 1111: %+v", a)
	}
	if b := got["2222"]; !b.LastHandshake.IsZero() || b.Endpoint != "" {
		t.Errorf("peer 2222 (never connected): %+v", b)
	}
}

// --- three real WireGuard nodes, A and B reachable only through relay R ---

type relayTestNode struct {
	dev  *Device
	bind *memBind
	net  *netstack.Net
	pub  [32]byte
	ip   netip.Addr
}

func newRelayTestNode(t testing.TB, name, ip string, relay bool) *relayTestNode {
	t.Helper()
	var priv [32]byte
	copy(priv[:], []byte(name+"-ghostwire-relay-test-key-seed!!"))
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	addr := netip.MustParseAddr(ip)
	prefix := netip.MustParsePrefix("10.0.0.0/24")
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	var ft *filteredTUN
	if relay {
		ft = newRelayTUN(tunDev, addr, prefix)
	} else {
		ft = newFilteredTUN(tunDev)
	}
	bind := newMemBind()
	wg := device.NewDevice(ft, bind, device.NewLogger(device.LogLevelError, "("+name+") "))
	if err := wg.IpcSet("private_key=" + hex.EncodeToString(priv[:]) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := wg.Up(); err != nil {
		t.Fatal(err)
	}
	d := &Device{
		wgDevice: wg, tunDevice: tunDev, filterTUN: ft, wgBind: bind,
		publicKey: pub, meshIP: addr, meshPrefix: prefix,
		peers: make(map[string]*Peer), logger: device.NewLogger(device.LogLevelSilent, ""),
	}
	t.Cleanup(func() { wg.Close(); bind.Close() })
	return &relayTestNode{dev: d, bind: bind, net: tnet, pub: pub, ip: addr}
}

// peerWith adds other as a peer; an empty endpoint makes this side passive.
func (n *relayTestNode) peerWith(t testing.TB, id string, other *relayTestNode, endpoint string) {
	t.Helper()
	cfg := &PeerConfig{NodeID: id, PublicKey: other.pub, MeshIP: other.ip}
	if endpoint != "" {
		cfg.Endpoints = []string{endpoint}
		cfg.PersistentKeepalive = 1
	}
	if err := n.dev.AddPeer(NewPeer(cfg)); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// echoOnce serves one TCP connection on the node's mesh address, echoing what
// it reads, and reports the remote address it saw.
func echoOnce(t *testing.T, n *relayTestNode, port int) <-chan string {
	t.Helper()
	ln, err := n.net.ListenTCP(&net.TCPAddr{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	from := make(chan string, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		from <- c.RemoteAddr().String()
		io.Copy(c, c)
	}()
	return from
}

func roundTrip(t *testing.T, from *relayTestNode, to netip.Addr, port int, payload []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := from.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to, uint16(port)))
	if err != nil {
		t.Fatalf("dial %s:%d: %v", to, port, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed data differs")
	}
}

// A and B have no path to each other. Their route monitors must notice, send
// each other's traffic through R, and R must forward it — with real WireGuard
// sessions end to end. When a direct path appears they must move back to it.
func TestRelayEndToEnd(t *testing.T) {
	a := newRelayTestNode(t, "alpha", "10.0.0.1", false)
	r := newRelayTestNode(t, "relay", "10.0.0.2", true)
	b := newRelayTestNode(t, "bravo", "10.0.0.3", false)

	// Underlay: A-R and B-R only.
	wire(a.bind, "10.0.0.1:1", r.bind, "10.0.0.2:1")
	wire(b.bind, "10.0.0.3:1", r.bind, "10.0.0.2:1")

	a.peerWith(t, "r", r, "10.0.0.2:1")
	a.peerWith(t, "b", b, "10.0.0.3:1") // unreachable for now
	b.peerWith(t, "r", r, "10.0.0.2:1")
	b.peerWith(t, "a", a, "") // passive: only one side of a pair initiates
	r.peerWith(t, "a", a, "")
	r.peerWith(t, "b", b, "")

	relays := func() map[string]bool { return map[string]bool{"r": true} }
	// The monitors run on a clock we can move, to step past the grace period
	// a new peer gets before being relayed.
	var skew time.Duration
	clock := func() time.Time { return time.Now().Add(skew) }
	ma := NewRouteMonitor(a.dev, false, relays, false)
	mb := NewRouteMonitor(b.dev, false, relays, false)
	mr := NewRouteMonitor(r.dev, true, relays, false)
	ma.now, mb.now, mr.now = clock, clock, clock

	// Both must first reach the relay directly.
	// The relay's monitor runs too: it is what turns on keepalives towards
	// nodes that connected to it, which is how they keep seeing it as up.
	eventually(t, "A and B to connect to the relay", 20*time.Second, func() bool {
		ma.Tick()
		mb.Tick()
		mr.Tick()
		return ma.DirectAlive("r") && mb.DirectAlive("r") && mr.DirectAlive("a") && mr.DirectAlive("b")
	})

	// (Checked against a monitor that has only just seen B, so the result
	// does not depend on how long the nodes took to reach the relay.)
	fresh := NewRouteMonitor(a.dev, false, relays, false)
	fresh.Tick()
	if pa, _ := a.dev.GetPeer("b"); pa.Via != "" {
		t.Fatalf("B was relayed inside its grace period (via %q)", pa.Via)
	}

	time.Sleep(6 * time.Second) // a keepalive from the relay reaches each node
	ma.Tick()
	mb.Tick()

	skew = linkGrace + time.Second
	ma.Tick()
	mb.Tick()
	pa, _ := a.dev.GetPeer("b")
	pb, _ := b.dev.GetPeer("a")
	if pa.Via != "r" || pb.Via != "r" {
		t.Fatalf("routes after grace: A->B via %q, B->A via %q; want both via r", pa.Via, pb.Via)
	}

	// Traffic between A and B now flows through R.
	from := echoOnce(t, b, 7001)
	payload := bytes.Repeat([]byte("relayed "), 2000) // 16 KB: many packets each way
	roundTrip(t, a, b.ip, 7001, payload)
	if got := <-from; got != "10.0.0.1:"+portOf(got) {
		t.Errorf("B saw the connection from %s, want A's mesh address", got)
	}

	// A direct path appears (as after a successful hole punch).
	wire(a.bind, "10.0.0.1:1", b.bind, "10.0.0.3:1")
	eventually(t, "A and B to move to the direct path", 40*time.Second, func() bool {
		ma.Tick()
		mb.Tick()
		pa, _ := a.dev.GetPeer("b")
		pb, _ := b.dev.GetPeer("a")
		return pa.Via == "" && pb.Via == "" && ma.DirectAlive("b") && mb.DirectAlive("a")
	})
	echoOnce(t, b, 7002)
	roundTrip(t, a, b.ip, 7002, payload)
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// A relay must not forward when its policy denies the transit flow.
func TestRelayHonorsForwardFilter(t *testing.T) {
	a := newRelayTestNode(t, "alpha", "10.0.0.1", false)
	r := newRelayTestNode(t, "relay", "10.0.0.2", true)
	b := newRelayTestNode(t, "bravo", "10.0.0.3", false)
	wire(a.bind, "10.0.0.1:1", r.bind, "10.0.0.2:1")
	wire(b.bind, "10.0.0.3:1", r.bind, "10.0.0.2:1")
	a.peerWith(t, "r", r, "10.0.0.2:1")
	b.peerWith(t, "r", r, "10.0.0.2:1")
	r.peerWith(t, "a", a, "")
	r.peerWith(t, "b", b, "")
	a.peerWith(t, "b", b, "")
	b.peerWith(t, "a", a, "")
	if err := a.dev.SetPeerRoute("b", "r"); err != nil {
		t.Fatal(err)
	}
	if err := b.dev.SetPeerRoute("a", "r"); err != nil {
		t.Fatal(err)
	}

	r.dev.SetPacketFilter(denyForward{})
	echoOnce(t, b, 7003)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c, err := a.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.ip, 7003)); err == nil {
		c.Close()
		t.Fatal("connection through the relay succeeded although its filter denies forwarding")
	}
}

type denyForward struct{}

func (denyForward) Allow(_ []byte, direction string) bool { return direction != "forward" }
