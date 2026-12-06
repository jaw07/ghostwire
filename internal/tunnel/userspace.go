package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Userspace mode.
//
// Normally the tunnel is a kernel TUN interface, which needs root or
// CAP_NET_ADMIN and /dev/net/tun. Containers that grant neither (a Kasm
// workspace, an unprivileged pod) cannot create one. In userspace mode the
// "interface" is a TCP/IP stack inside this process instead: no privileges,
// no host network changes. The host's own applications cannot route to mesh
// addresses, so the mesh is reached through this process:
//
//   - a SOCKS5 proxy on a local address, for outbound connections;
//   - forwards from a port on this node's mesh IP to a local service, for
//     inbound ones;
//   - Dial, for the daemon's own needs (certificate renewal, MAVLink links).

// Options adjusts how a Device is created from a mesh config.
type Options struct {
	// Userspace uses an in-process network stack instead of a kernel TUN.
	Userspace bool
}

// MeshNet is the network as seen from inside the mesh, available in
// userspace mode.
type MeshNet struct {
	net *netstack.Net
}

// MeshNet returns the in-process mesh network, or nil when the device uses a
// kernel TUN (where the ordinary host network reaches the mesh).
func (d *Device) MeshNet() *MeshNet {
	if d.userNet == nil {
		return nil
	}
	return &MeshNet{net: d.userNet}
}

// DialContext connects to a mesh address ("ip:port") over "tcp" or "udp".
// Mesh nodes are addressed by IP; there is no name resolution in the mesh.
func (m *MeshNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("mesh address %q must be ip:port: %w", address, err)
	}
	switch network {
	case "tcp", "tcp4":
		return m.net.DialContextTCPAddrPort(ctx, ap)
	case "udp", "udp4":
		return m.net.DialUDPAddrPort(netip.AddrPort{}, ap)
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
}

// Dial is DialContext with a timeout, in the shape of net.DialTimeout.
func (m *MeshNet) Dial(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return m.DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket on a port of this node's mesh IP.
func (m *MeshNet) ListenPacket(port int) (net.PacketConn, error) {
	return m.net.ListenUDP(&net.UDPAddr{Port: port})
}

// ListenTCP listens on a TCP port of this node's mesh IP.
func (m *MeshNet) ListenTCP(port int) (net.Listener, error) {
	return m.net.ListenTCP(&net.TCPAddr{Port: port})
}

// Closer stops a running proxy or forward.
type Closer interface{ Close() error }

type stopper struct {
	once  sync.Once
	close func()
}

func (s *stopper) Close() error {
	s.once.Do(s.close)
	return nil
}

// pipe copies both ways between a and b until either side ends, then closes
// both.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// ExposeTCP forwards connections arriving on a port of this node's mesh IP to
// a local address, making a service on this host reachable from the mesh.
func (m *MeshNet) ExposeTCP(meshPort int, target string) (Closer, error) {
	ln, err := m.ListenTCP(meshPort)
	if err != nil {
		return nil, fmt.Errorf("listen on mesh port %d: %w", meshPort, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				t, err := net.DialTimeout("tcp", target, 10*time.Second)
				if err != nil {
					c.Close()
					return
				}
				pipe(c, t)
			}()
		}
	}()
	return &stopper{close: func() { ln.Close() }}, nil
}

// ExposeUDP forwards datagrams arriving on a port of this node's mesh IP to a
// local address, and replies back to whichever mesh peer sent last. That fits
// a single stream such as telemetry or video; it is not a general UDP NAT.
func (m *MeshNet) ExposeUDP(meshPort int, target string) (Closer, error) {
	in, err := m.net.ListenUDP(&net.UDPAddr{Port: meshPort})
	if err != nil {
		return nil, fmt.Errorf("listen on mesh port %d: %w", meshPort, err)
	}
	out, err := net.DialTimeout("udp", target, 10*time.Second)
	if err != nil {
		in.Close()
		return nil, fmt.Errorf("reach %s: %w", target, err)
	}
	var mu sync.Mutex
	var peer net.Addr
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := in.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			peer = from
			mu.Unlock()
			out.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := out.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			to := peer
			mu.Unlock()
			if to != nil {
				in.WriteTo(buf[:n], to)
			}
		}
	}()
	return &stopper{close: func() { in.Close(); out.Close() }}, nil
}

// ServeSOCKS5 runs a SOCKS5 proxy (RFC 1928: no authentication, CONNECT only)
// on a local address. Connections made through it are opened from this node's
// mesh IP, so a browser or tool pointed at the proxy reaches mesh services.
// Only IP-literal destinations inside the mesh subnet are accepted: the proxy
// is a door into the mesh, not a general-purpose proxy.
func (m *MeshNet) ServeSOCKS5(listenAddr string, mesh netip.Prefix) (Closer, net.Addr, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.socksConn(c, mesh)
		}
	}()
	return &stopper{close: func() { ln.Close() }}, ln.Addr(), nil
}

// SOCKS5 reply codes used below.
const (
	socksOK              = 0x00
	socksNotAllowed      = 0x02
	socksHostUnreachable = 0x04
	socksCmdUnsupported  = 0x07
	socksAddrUnsupported = 0x08
)

func socksReply(c net.Conn, code byte) {
	c.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func (m *MeshNet) socksConn(c net.Conn, mesh netip.Prefix) {
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(15 * time.Second))

	// Greeting: version, method count, methods. We offer "no authentication".
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	noAuth := false
	for _, meth := range methods {
		if meth == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		c.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: version, command, reserved, address type, address, port.
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	var dst netip.Addr
	switch req[3] {
	case 0x01: // IPv4
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			return
		}
		dst = netip.AddrFrom4(a)
	case 0x03: // domain name: accepted only if it is an IP literal
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		parsed, err := netip.ParseAddr(string(name))
		if err != nil {
			io.CopyN(io.Discard, c, 2)
			socksReply(c, socksAddrUnsupported)
			return
		}
		dst = parsed
	default:
		socksReply(c, socksAddrUnsupported)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(c, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])

	if req[1] != 0x01 { // CONNECT only
		socksReply(c, socksCmdUnsupported)
		return
	}
	if !mesh.Contains(dst.Unmap()) {
		socksReply(c, socksNotAllowed)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	target, err := m.DialContext(ctx, "tcp", net.JoinHostPort(dst.Unmap().String(), strconv.Itoa(int(port))))
	cancel()
	if err != nil {
		socksReply(c, socksHostUnreachable)
		return
	}
	socksReply(c, socksOK)
	c.SetDeadline(time.Time{})
	ok = true
	pipe(c, target)
}

// errNoMeshNet is returned when a userspace-only feature is requested on a
// device that uses a kernel TUN.
var errNoMeshNet = errors.New("not in userspace mode")

// ParseExpose parses an --expose value: "[tcp|udp:]MESHPORT[=HOST:PORT]". The
// protocol defaults to tcp and the target to the same port on 127.0.0.1.
func ParseExpose(spec string) (proto string, meshPort int, target string, err error) {
	proto = "tcp"
	rest := spec
	if len(rest) > 4 && (rest[:4] == "tcp:" || rest[:4] == "udp:") {
		proto, rest = rest[:3], rest[4:]
	}
	portStr := rest
	for i := 0; i < len(rest); i++ {
		if rest[i] == '=' {
			portStr, target = rest[:i], rest[i+1:]
			break
		}
	}
	meshPort, err = strconv.Atoi(portStr)
	if err != nil || meshPort < 1 || meshPort > 65535 {
		return "", 0, "", fmt.Errorf("invalid expose %q: want [tcp|udp:]PORT[=HOST:PORT]", spec)
	}
	if target == "" {
		target = net.JoinHostPort("127.0.0.1", portStr)
	} else if _, _, splitErr := net.SplitHostPort(target); splitErr != nil {
		return "", 0, "", fmt.Errorf("invalid expose target %q: %w", target, splitErr)
	}
	return proto, meshPort, target, nil
}

// Expose starts the forward described by an --expose value.
func (d *Device) Expose(spec string) (Closer, error) {
	mn := d.MeshNet()
	if mn == nil {
		return nil, errNoMeshNet
	}
	proto, port, target, err := ParseExpose(spec)
	if err != nil {
		return nil, err
	}
	if proto == "udp" {
		return mn.ExposeUDP(port, target)
	}
	return mn.ExposeTCP(port, target)
}
