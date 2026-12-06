package gossip

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// A member that has not been heard from is addressed both ways it might be
// reached: its advertised underlay endpoint and its mesh IP through the
// tunnel. Once heard from, only that address is used.
func TestAddrsOfUnderlayAndMesh(t *testing.T) {
	g, _ := startNode(t, "a", "10.0.0.1")
	_, port, _ := net.SplitHostPort(g.conn.LocalAddr().String())

	m := &Member{NodeID: "b", MeshIP: netip.MustParseAddr("10.0.0.2"), Endpoints: []string{"203.0.113.7:7947"}}
	addrs := g.addrsOf(m)
	if len(addrs) != 2 || addrs[0].String() != "203.0.113.7:7947" || addrs[1].String() != "10.0.0.2:"+port {
		t.Fatalf("addrsOf = %v, want the advertised endpoint and the mesh IP on the gossip port", addrs)
	}

	// No usable underlay address at all (behind a CDN): the mesh path remains.
	onlyMesh := &Member{NodeID: "c", MeshIP: netip.MustParseAddr("10.0.0.3")}
	if addrs := g.addrsOf(onlyMesh); len(addrs) != 1 || addrs[0].String() != "10.0.0.3:"+port {
		t.Fatalf("addrsOf with no advertised endpoint = %v", addrs)
	}

	seen := &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 40000}
	g.seenAtMu.Lock()
	g.seenAt["b"] = seenAddr{addr: seen, at: time.Now()}
	g.seenAtMu.Unlock()
	if addrs := g.addrsOf(m); len(addrs) != 1 || addrs[0].String() != seen.String() {
		t.Fatalf("addrsOf after hearing from the member = %v, want only %v", addrs, seen)
	}
}

// With a tunnel-side socket configured, mesh addresses go out on it and
// everything else on the underlay socket.
func TestConnForSelectsMeshSocket(t *testing.T) {
	meshConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g, _ := startNode(t, "a", "10.0.0.1", func(cfg *Config, _ *Member) {
		cfg.MeshConn = meshConn
		cfg.MeshPrefix = netip.MustParsePrefix("10.0.0.0/24")
	})
	if got := g.connFor(&net.UDPAddr{IP: net.ParseIP("10.0.0.9"), Port: 7947}); got != meshConn {
		t.Error("a mesh address was not sent on the mesh socket")
	}
	if got := g.connFor(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 7947}); got != g.conn {
		t.Error("an underlay address was not sent on the underlay socket")
	}
}

// Messages arriving on the tunnel-side socket are processed like any other.
func TestGossipReceivesOnMeshSocket(t *testing.T) {
	meshConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := startNode(t, "a", "10.0.0.1", func(cfg *Config, _ *Member) { cfg.MeshConn = meshConn })
	b, _ := startNode(t, "b", "10.0.0.2")

	// b talks to a's tunnel-side socket only.
	b.sendTo(&Message{Type: MsgPing, SeqNo: b.nextSeqNo(), From: "b",
		Members: []*Member{b.members.Self()}, Timestamp: time.Now().UnixNano()}, meshConn.LocalAddr())
	waitFor(t, "a to learn of b from a message on its mesh socket", func() bool {
		return a.members.Get("b") != nil
	})
}
