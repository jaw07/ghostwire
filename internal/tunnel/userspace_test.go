package tunnel

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// newUserspaceDevice builds a Device the way the daemon does (tunnel.New, real
// UDP on localhost), but with the in-process network stack: no root needed.
func newUserspaceDevice(t *testing.T, ip string, port int) *Device {
	t.Helper()
	var priv [32]byte
	rand.Read(priv[:])
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	d, err := New(&Config{
		InterfaceName: "gw0",
		PrivateKey:    priv,
		MeshIP:        netip.MustParseAddr(ip),
		MeshPrefix:    netip.MustParsePrefix("10.77.0.0/24"),
		ListenPort:    port,
		MTU:           1420,
		LogLevel:      0,
		TransportMode: "direct",
		Userspace:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatalf("Up in userspace mode: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	if d.PublicKey() != pub {
		t.Fatal("device public key mismatch")
	}
	return d
}

func userspacePair(t *testing.T) (a, b *Device) {
	t.Helper()
	portA, portB := freeUDPPort(t), freeUDPPort(t)
	a = newUserspaceDevice(t, "10.77.0.1", portA)
	b = newUserspaceDevice(t, "10.77.0.2", portB)
	if a.MeshNet() == nil || b.MeshNet() == nil {
		t.Fatal("userspace device has no mesh network")
	}
	if err := a.AddPeer(NewPeer(&PeerConfig{NodeID: "b", PublicKey: b.PublicKey(), MeshIP: b.MeshIP(),
		Endpoints: []string{net.JoinHostPort("127.0.0.1", itoa(portB))}, PersistentKeepalive: 1})); err != nil {
		t.Fatal(err)
	}
	if err := b.AddPeer(NewPeer(&PeerConfig{NodeID: "a", PublicKey: a.PublicKey(), MeshIP: a.MeshIP()})); err != nil {
		t.Fatal(err)
	}
	return a, b
}

func itoa(n int) string { return strconv.Itoa(n) }

// hostEcho runs a TCP echo server on the host loopback.
func hostEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// socksConnect performs a SOCKS5 CONNECT and returns the reply code.
func socksConnect(t *testing.T, proxy string, atyp byte, addr []byte, port uint16, cmd byte) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	c.Write([]byte{0x05, 0x01, 0x00})
	var method [2]byte
	if _, err := io.ReadFull(c, method[:]); err != nil || method != [2]byte{0x05, 0x00} {
		t.Fatalf("socks greeting: %v %v", method, err)
	}
	req := append([]byte{0x05, cmd, 0x00, atyp}, addr...)
	req = binary.BigEndian.AppendUint16(req, port)
	c.Write(req)
	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		t.Fatalf("socks reply: %v", err)
	}
	return c, reply[1]
}

// The whole userspace path with two real devices over localhost UDP: a client
// on host A reaches, through A's SOCKS proxy and the WireGuard tunnel, a
// service on host B that B exposes on its mesh IP.
func TestUserspaceSOCKSToExposedService(t *testing.T) {
	a, b := userspacePair(t)
	mesh := netip.MustParsePrefix("10.77.0.0/24")

	if _, err := b.Expose("7000=" + hostEcho(t)); err != nil {
		t.Fatal(err)
	}
	_, proxyAddr, err := a.MeshNet().ServeSOCKS5("127.0.0.1:0", mesh)
	if err != nil {
		t.Fatal(err)
	}

	bIP := b.MeshIP().As4()
	c, code := socksConnect(t, proxyAddr.String(), 0x01, bIP[:], 7000, 0x01)
	defer c.Close()
	if code != socksOK {
		t.Fatalf("CONNECT to the exposed service: reply %#x", code)
	}
	payload := bytes.Repeat([]byte("through the mesh "), 4000) // 68 KB
	go c.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed data differs")
	}

	// The same destination given as a "domain name" that is an IP literal.
	name := []byte(b.MeshIP().String())
	c2, code := socksConnect(t, proxyAddr.String(), 0x03, append([]byte{byte(len(name))}, name...), 7000, 0x01)
	c2.Close()
	if code != socksOK {
		t.Errorf("CONNECT by IP-literal name: reply %#x", code)
	}
}

// The proxy is a door into the mesh only.
func TestUserspaceSOCKSRefusals(t *testing.T) {
	a, _ := userspacePair(t)
	_, proxyAddr, err := a.MeshNet().ServeSOCKS5("127.0.0.1:0", netip.MustParsePrefix("10.77.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := proxyAddr.String()

	c, code := socksConnect(t, proxy, 0x01, []byte{93, 184, 216, 34}, 80, 0x01)
	c.Close()
	if code != socksNotAllowed {
		t.Errorf("destination outside the mesh: reply %#x, want %#x", code, socksNotAllowed)
	}
	c, code = socksConnect(t, proxy, 0x01, []byte{127, 0, 0, 1}, 22, 0x01)
	c.Close()
	if code != socksNotAllowed {
		t.Errorf("host loopback: reply %#x, want %#x", code, socksNotAllowed)
	}
	name := []byte("example.com")
	c, code = socksConnect(t, proxy, 0x03, append([]byte{byte(len(name))}, name...), 80, 0x01)
	c.Close()
	if code != socksAddrUnsupported {
		t.Errorf("host name: reply %#x, want %#x", code, socksAddrUnsupported)
	}
	c, code = socksConnect(t, proxy, 0x01, []byte{10, 77, 0, 2}, 7000, 0x02) // BIND
	c.Close()
	if code != socksCmdUnsupported {
		t.Errorf("BIND: reply %#x, want %#x", code, socksCmdUnsupported)
	}
}

// A UDP service (telemetry, video) exposed on a mesh port, reached with the
// daemon's own dialer.
func TestUserspaceExposeUDP(t *testing.T) {
	a, b := userspacePair(t)

	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], from)
		}
	}()
	if _, err := b.Expose("udp:7001=" + echo.LocalAddr().String()); err != nil {
		t.Fatal(err)
	}

	c, err := a.MeshNet().Dial("udp", net.JoinHostPort(b.MeshIP().String(), "7001"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := make([]byte, 1200)
	rand.Read(msg)
	got := make([]byte, 2048)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) { // first datagrams may precede the handshake
		c.Write(msg)
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := c.Read(got); err == nil {
			if !bytes.Equal(got[:n], msg) {
				t.Fatal("echoed datagram differs")
			}
			return
		}
	}
	t.Fatal("no UDP echo through the mesh")
}

func TestParseExpose(t *testing.T) {
	good := map[string][3]string{
		"5760":                    {"tcp", "5760", "127.0.0.1:5760"},
		"tcp:5760":                {"tcp", "5760", "127.0.0.1:5760"},
		"udp:14550":               {"udp", "14550", "127.0.0.1:14550"},
		"8080=127.0.0.1:3000":     {"tcp", "8080", "127.0.0.1:3000"},
		"udp:5600=192.168.1.9:56": {"udp", "5600", "192.168.1.9:56"},
	}
	for spec, want := range good {
		proto, port, target, err := ParseExpose(spec)
		if err != nil || proto != want[0] || itoa(port) != want[1] || target != want[2] {
			t.Errorf("%q: got %s %d %s (%v), want %v", spec, proto, port, target, err, want)
		}
	}
	for _, spec := range []string{"", "abc", "0", "70000", "udp:", "80=nohostport", "sctp:80"} {
		if _, _, _, err := ParseExpose(spec); err == nil {
			t.Errorf("%q: accepted", spec)
		}
	}
}

// Userspace-only features are refused cleanly on a kernel-TUN device.
func TestExposeRequiresUserspace(t *testing.T) {
	d := &Device{}
	if d.MeshNet() != nil {
		t.Fatal("a device without a userspace stack reported a mesh network")
	}
	if _, err := d.Expose("7000"); err == nil {
		t.Fatal("Expose succeeded without userspace mode")
	}
}
