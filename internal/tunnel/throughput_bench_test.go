package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// These benchmarks measure what a pipe carries on one machine, which bounds
// what it can carry anywhere: CPU cost only, no real network in the way.
// Run: go test ./internal/tunnel/ -run xxx -bench Throughput -benchtime 3s

// streamThroughput pushes b.N 64 KB chunks through an established TCP
// connection and reports MB/s.
func streamThroughput(b *testing.B, dial func() (net.Conn, error), accept func() (net.Conn, error)) {
	b.Helper()
	done := make(chan int64, 1)
	go func() {
		c, err := accept()
		if err != nil {
			done <- -1
			return
		}
		defer c.Close()
		n, _ := io.Copy(io.Discard, c)
		done <- n
	}()

	var c net.Conn
	var err error
	deadline := time.Now().Add(30 * time.Second)
	for {
		if c, err = dial(); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	// Warm up: complete handshakes and open the congestion window.
	chunk := make([]byte, 64<<10)
	for i := 0; i < 32; i++ {
		c.Write(chunk)
	}

	b.SetBytes(int64(len(chunk)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(chunk); err != nil {
			b.Fatalf("write: %v", err)
		}
	}
	c.Close()
	if n := <-done; n < int64(b.N)*int64(len(chunk)) {
		b.Fatalf("receiver got %d bytes, want at least %d", n, int64(b.N)*int64(len(chunk)))
	}
	b.StopTimer()
}

// Userspace mode end to end: in-process TCP/IP stack on both ends, real
// WireGuard, real UDP sockets on localhost. This is the Kasm-style path.
func BenchmarkThroughputUserspaceDirectUDP(b *testing.B) {
	a, bb := userspacePair(b)
	ln, err := bb.MeshNet().ListenTCP(9000)
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	streamThroughput(b,
		func() (net.Conn, error) {
			return a.MeshNet().Dial("tcp", net.JoinHostPort(bb.MeshIP().String(), "9000"), 3*time.Second)
		},
		ln.Accept)
}

// Two nodes through a relay (in-memory underlay): what forwarding costs
// relative to the direct case below.
func BenchmarkThroughputRelayed(b *testing.B) {
	a := newRelayTestNode(b, "alpha", "10.0.0.1", false)
	r := newRelayTestNode(b, "relay", "10.0.0.2", true)
	c := newRelayTestNode(b, "bravo", "10.0.0.3", false)
	wire(a.bind, "10.0.0.1:1", r.bind, "10.0.0.2:1")
	wire(c.bind, "10.0.0.3:1", r.bind, "10.0.0.2:1")
	a.peerWith(b, "r", r, "10.0.0.2:1")
	c.peerWith(b, "r", r, "10.0.0.2:1")
	r.peerWith(b, "a", a, "")
	r.peerWith(b, "b", c, "")
	a.peerWith(b, "b", c, "")
	c.peerWith(b, "a", a, "")
	if err := a.dev.SetPeerRoute("b", "r"); err != nil {
		b.Fatal(err)
	}
	if err := c.dev.SetPeerRoute("a", "r"); err != nil {
		b.Fatal(err)
	}
	ln, err := c.net.ListenTCP(&net.TCPAddr{Port: 9001})
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	streamThroughput(b,
		func() (net.Conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return a.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(c.ip, 9001))
		},
		ln.Accept)
}

// The same two nodes with a direct in-memory link, for comparison.
func BenchmarkThroughputDirectInMemory(b *testing.B) {
	a := newRelayTestNode(b, "alpha", "10.0.0.1", false)
	c := newRelayTestNode(b, "bravo", "10.0.0.3", false)
	wire(a.bind, "10.0.0.1:1", c.bind, "10.0.0.3:1")
	a.peerWith(b, "b", c, "10.0.0.3:1")
	c.peerWith(b, "a", a, "")
	ln, err := c.net.ListenTCP(&net.TCPAddr{Port: 9002})
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	streamThroughput(b,
		func() (net.Conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return a.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(c.ip, 9002))
		},
		ln.Accept)
}

// The HTTPS-mimic transport alone: full-size tunnel packets through TLS,
// WebSocket framing and padding over loopback TCP, counted at the far side's
// receive function. No WireGuard and no TCP-in-TCP effects, so this is the
// ceiling the transport itself imposes.
func benchHTTPSTransport(b *testing.B, obfuscate bool) {
	set := func(c *BindConfig) { c.Obfuscate = obfuscate }
	server := newBindNode(b, testSecret(), set)
	client := newBindNode(b, testSecret(), set)
	server.bind.transport.AddPeer(client.pub)
	addr := server.listen(b)
	ep, _ := client.bind.ParseEndpoint(addr)

	var received atomic.Int64
	go func() {
		bufs := [][]byte{make([]byte, 65536)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		for {
			if _, err := server.recv(bufs, sizes, eps); err != nil {
				return
			}
			received.Add(1)
		}
	}()

	pkt := make([]byte, 1452)
	bufs := [][]byte{pkt}
	if err := client.bind.Send(bufs, ep); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(pkt)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := client.bind.Send(bufs, ep); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	// The receive queue drops when full, as it does in production; report it.
	time.Sleep(100 * time.Millisecond)
	b.ReportMetric(100*float64(received.Load())/float64(b.N+1), "%delivered")
}

func BenchmarkThroughputHTTPSTransport(b *testing.B)           { benchHTTPSTransport(b, false) }
func BenchmarkThroughputHTTPSTransportObfuscated(b *testing.B) { benchHTTPSTransport(b, true) }
