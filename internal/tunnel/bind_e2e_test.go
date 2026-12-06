package tunnel

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/ghostwire/ghostwire/internal/transport/https"
)

func selfSignedTLS(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cover.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	}
}

type bindNode struct {
	bind *HTTPSBind
	recv conn.ReceiveFunc
	pub  []byte
}

func newBindNode(t testing.TB, secret []byte, mutate func(*BindConfig)) *bindNode {
	t.Helper()
	pub := make([]byte, 32)
	rand.Read(pub)
	cfg := &BindConfig{ServerName: "cover.example", MeshSecret: secret, LocalPublicKey: pub}
	if mutate != nil {
		mutate(cfg)
	}
	b, err := NewHTTPSBind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return &bindNode{bind: b, recv: fns[0], pub: pub}
}

// listen starts the node's transport listener on a loopback port.
func (n *bindNode) listen(t testing.TB) string {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	if err := n.bind.StartListener(addr, selfSignedTLS(t)); err != nil {
		t.Fatal(err)
	}
	return addr
}

// next returns the next packet the bind delivers to WireGuard.
func (n *bindNode) next(t *testing.T) ([]byte, conn.Endpoint) {
	t.Helper()
	type res struct {
		data []byte
		ep   conn.Endpoint
	}
	ch := make(chan res, 1)
	go func() {
		bufs := [][]byte{make([]byte, 65536)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		if c, err := n.recv(bufs, sizes, eps); err == nil && c == 1 {
			ch <- res{bufs[0][:sizes[0]], eps[0]}
		}
	}()
	select {
	case r := <-ch:
		return r.data, r.ep
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a packet")
		return nil, nil
	}
}

func testSecret() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// The live HTTPS transport end to end over real sockets: TLS, knock (WebSocket
// upgrade), framing, both directions. Run with and without the padding layer.
func TestHTTPSBindEndToEnd(t *testing.T) {
	for _, obfuscate := range []bool{false, true} {
		name := "plain"
		if obfuscate {
			name = "obfuscated"
		}
		t.Run(name, func(t *testing.T) {
			set := func(c *BindConfig) { c.Obfuscate = obfuscate }
			server := newBindNode(t, testSecret(), set)
			client := newBindNode(t, testSecret(), set)
			server.bind.transport.AddPeer(client.pub)
			addr := server.listen(t)

			ep, _ := client.bind.ParseEndpoint(addr)
			for _, size := range []int{32, 148, 1452} {
				pkt := make([]byte, size)
				rand.Read(pkt)
				if err := client.bind.Send([][]byte{pkt}, ep); err != nil {
					t.Fatalf("client send (%d bytes): %v", size, err)
				}
				got, from := server.next(t)
				if !bytes.Equal(got, pkt) {
					t.Fatalf("server received a different %d-byte packet", size)
				}

				// Reply over the endpoint the packet arrived on.
				reply := make([]byte, size)
				rand.Read(reply)
				if err := server.bind.Send([][]byte{reply}, from); err != nil {
					t.Fatalf("server send: %v", err)
				}
				back, _ := client.next(t)
				if !bytes.Equal(back, reply) {
					t.Fatalf("client received a different %d-byte reply", size)
				}
			}
		})
	}
}

// A node must be able to reconnect immediately. With the v1 knock the second
// attempt inside one 30-second window was byte-identical to the first and the
// replay cache refused it.
func TestHTTPSBindReconnectWithinWindow(t *testing.T) {
	server := newBindNode(t, testSecret(), nil)
	client := newBindNode(t, testSecret(), nil)
	server.bind.transport.AddPeer(client.pub)
	addr := server.listen(t)

	for attempt := 1; attempt <= 3; attempt++ {
		c, err := client.bind.dialRaw(t.Context(), addr)
		if err != nil {
			t.Fatalf("dial attempt %d: %v", attempt, err)
		}
		pkt := []byte{byte(attempt), 2, 3, 4}
		if _, err := c.Write(pkt); err != nil {
			t.Fatalf("write on attempt %d: %v", attempt, err)
		}
		if got, _ := server.next(t); !bytes.Equal(got, pkt) {
			t.Fatalf("attempt %d: server got %v", attempt, got)
		}
		c.Close()
	}
}

// A node without the mesh secret, or one the server has not registered, gets
// the cover page and a dial error — not a connection.
func TestHTTPSBindRejectsBadKnock(t *testing.T) {
	server := newBindNode(t, testSecret(), nil)
	addr := server.listen(t)

	wrongSecret := newBindNode(t, bytes.Repeat([]byte{0x07}, 32), nil)
	server.bind.transport.AddPeer(wrongSecret.pub)
	if _, err := wrongSecret.bind.dialRaw(t.Context(), addr); err == nil {
		t.Error("dial with the wrong mesh secret succeeded")
	}

	unknown := newBindNode(t, testSecret(), nil) // right secret, key not registered
	if _, err := unknown.bind.dialRaw(t.Context(), addr); err == nil {
		t.Error("dial from an unregistered key succeeded")
	}
}

// A captured knock replayed verbatim is refused.
func TestKnockReplayRefused(t *testing.T) {
	server := newBindNode(t, testSecret(), nil)
	client := newBindNode(t, testSecret(), nil)
	server.bind.transport.AddPeer(client.pub)

	knock := client.bind.transport.GenerateKnock()
	var raw strings.Builder
	raw.WriteString(knock.Method + " " + knock.Path + " HTTP/1.1\r\nHost: cover.example\r\n")
	for k, v := range knock.Headers {
		raw.WriteString(k + ": " + v + "\r\n")
	}
	raw.WriteString("\r\n")

	if server.bind.transport.ValidateKnockSession([]byte(raw.String())) == nil {
		t.Fatal("first presentation of a valid knock was refused")
	}
	if server.bind.transport.ValidateKnockSession([]byte(raw.String())) != nil {
		t.Fatal("a replayed knock was accepted")
	}
}

// What the client puts on the wire is a standard WebSocket opening handshake
// that Go's own HTTP parser accepts, with the SNI and Host header set
// independently (domain fronting), and the listener's reply carries the
// Sec-WebSocket-Accept a real WebSocket server would send.
func TestKnockIsWebSocketHandshakeWithFronting(t *testing.T) {
	tlsCfg := selfSignedTLS(t)
	sni := make(chan string, 1)
	alpn := make(chan []string, 1)
	tlsCfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni <- h.ServerName
		alpn <- h.SupportedProtos
		return nil, nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	reqCh := make(chan *http.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		reqCh <- req
		c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + https.WebSocketAccept(req.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n"))
		time.Sleep(200 * time.Millisecond)
	}()

	client := newBindNode(t, testSecret(), func(c *BindConfig) {
		c.ServerName = "front.example"
		c.HostHeader = "hidden.example"
	})
	c, err := client.bind.dialRaw(t.Context(), ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	if got := <-sni; got != "front.example" {
		t.Errorf("TLS SNI = %q, want front.example", got)
	}
	// An HTTP/2-capable edge must not be given the chance to pick h2: the
	// upgrade that follows is HTTP/1.1.
	if got := <-alpn; len(got) != 1 || got[0] != "http/1.1" {
		t.Errorf("ALPN offered = %v, want only http/1.1", got)
	}
	req := <-reqCh
	if req.Host != "hidden.example" {
		t.Errorf("Host header = %q, want hidden.example", req.Host)
	}
	if req.Method != "GET" || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(req.Header.Get("Connection"), "Upgrade") || req.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Errorf("not a WebSocket opening handshake: %s %v", req.Method, req.Header)
	}
	if req.ContentLength > 0 {
		t.Errorf("upgrade request carries a body (%d bytes)", req.ContentLength)
	}
}

// The client refuses a 101 whose Sec-WebSocket-Accept does not match its key.
func TestDialRejectsWrongAccept(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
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
		http.ReadRequest(bufio.NewReader(c))
		c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"))
		time.Sleep(200 * time.Millisecond)
	}()

	client := newBindNode(t, testSecret(), nil)
	if _, err := client.bind.dialRaw(t.Context(), ln.Addr().String()); err == nil {
		t.Fatal("dial accepted a response with the wrong Sec-WebSocket-Accept")
	}
}

func TestWebSocketAcceptRFCVector(t *testing.T) {
	// RFC 6455 section 1.3.
	if got := https.WebSocketAccept("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("WebSocketAccept = %q", got)
	}
}
