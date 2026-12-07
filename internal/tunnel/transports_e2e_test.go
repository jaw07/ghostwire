package tunnel

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func transportDevice(t testing.TB, ip string, port int, mode string, mutate func(*Config)) *Device {
	t.Helper()
	var priv [32]byte
	rand.Read(priv[:])
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	cfg := &Config{
		InterfaceName: "gw0", PrivateKey: priv,
		MeshIP: netip.MustParseAddr(ip), MeshPrefix: netip.MustParsePrefix("10.77.0.0/24"),
		ListenPort: port, MTU: 1380, TransportMode: mode, Userspace: true,
		Obfs:           &ObfsConfig{Secret: bytes.Repeat([]byte{3}, 32), FEC: 4},
		QUICServerName: "cdn.example",
	}
	if mode == "quic" {
		cfg.MTU = QUICMTU
	}
	if mutate != nil {
		mutate(cfg)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func transportPair(t testing.TB, mode string) (a, b *Device) {
	t.Helper()
	portA, portB := freeUDPPort(t), freeUDPPort(t)
	a = transportDevice(t, "10.77.0.1", portA, mode, nil)
	b = transportDevice(t, "10.77.0.2", portB, mode, nil)
	if err := a.AddPeer(NewPeer(&PeerConfig{NodeID: "b", PublicKey: b.PublicKey(), MeshIP: b.MeshIP(),
		Endpoints: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(portB))}, PersistentKeepalive: 1})); err != nil {
		t.Fatal(err)
	}
	if err := b.AddPeer(NewPeer(&PeerConfig{NodeID: "a", PublicKey: a.PublicKey(), MeshIP: a.MeshIP()})); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// Each UDP-based transport, end to end: two real WireGuard devices over
// localhost UDP, a full-MTU TCP transfer in both directions.
func TestTransportsEndToEnd(t *testing.T) {
	for _, mode := range []string{"udp-obfs", "quic"} {
		t.Run(mode, func(t *testing.T) {
			a, b := transportPair(t, mode)
			ln, err := b.MeshNet().ListenTCP(9000)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				io.Copy(c, c)
			}()

			var c net.Conn
			deadline := time.Now().Add(20 * time.Second)
			for {
				c, err = a.MeshNet().Dial("tcp", "10.77.0.2:9000", 3*time.Second)
				if err == nil || time.Now().After(deadline) {
					break
				}
			}
			if err != nil {
				t.Fatalf("dial through %s: %v", mode, err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			payload := make([]byte, 300<<10)
			rand.Read(payload)
			go c.Write(payload)
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("echoed data differs")
			}
		})
	}
}

// A node with a different mesh secret cannot talk to an obfuscated node, and
// plain WireGuard cannot either.
func TestObfsRejectsOutsiders(t *testing.T) {
	portA, portB := freeUDPPort(t), freeUDPPort(t)
	a := transportDevice(t, "10.77.0.1", portA, "udp-obfs", func(c *Config) { c.Obfs.Secret = bytes.Repeat([]byte{9}, 32) })
	b := transportDevice(t, "10.77.0.2", portB, "udp-obfs", nil)
	a.AddPeer(NewPeer(&PeerConfig{NodeID: "b", PublicKey: b.PublicKey(), MeshIP: b.MeshIP(),
		Endpoints: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(portB))}, PersistentKeepalive: 1}))
	b.AddPeer(NewPeer(&PeerConfig{NodeID: "a", PublicKey: a.PublicKey(), MeshIP: a.MeshIP()}))
	time.Sleep(3 * time.Second)
	if st, _ := a.LinkStats(); !st["b"].LastHandshake.IsZero() {
		t.Fatal("a WireGuard handshake completed across different mesh secrets")
	}
}

func BenchmarkThroughputUserspaceObfsFEC(b *testing.B) { benchTransport(b, "udp-obfs") }
func BenchmarkThroughputUserspaceQUIC(b *testing.B)    { benchTransport(b, "quic") }

func benchTransport(b *testing.B, mode string) {
	x, y := transportPair(b, mode)
	ln, err := y.MeshNet().ListenTCP(9000)
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	streamThroughput(b,
		func() (net.Conn, error) { return x.MeshNet().Dial("tcp", "10.77.0.2:9000", 3*time.Second) },
		ln.Accept)
}
