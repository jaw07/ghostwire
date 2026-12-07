package tunnel

import (
	"bytes"
	"crypto/rand"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

// captureBind records the datagrams handed to it.
type captureBind struct {
	conn.Bind
	sent  [][]byte
	batch int
}

func (c *captureBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, b := range bufs {
		c.sent = append(c.sent, append([]byte(nil), b...))
	}
	return nil
}
func (c *captureBind) BatchSize() int { return c.batch }

func obfsPair(fec int) (tx *ObfsBind, wire *captureBind, rx *ObfsBind) {
	secret := bytes.Repeat([]byte{7}, 32)
	wire = &captureBind{batch: 8}
	return NewObfsBind(wire, &ObfsConfig{Secret: secret, FEC: fec}), wire, NewObfsBind(&captureBind{batch: 8}, &ObfsConfig{Secret: secret})
}

func recvAll(rx *ObfsBind, datagrams [][]byte, drop map[int]bool) [][]byte {
	ep := &memEndpoint{addr: "10.0.0.1:1"}
	var got [][]byte
	for i, d := range datagrams {
		if drop[i] {
			continue
		}
		buf := make([]byte, 4096)
		copy(buf, d)
		if n := rx.open(buf, len(d), ep); n > 0 {
			got = append(got, append([]byte(nil), buf[:n]...))
		}
	}
	return got
}

func testPackets(n int) [][]byte {
	sizes := []int{32, 148, 92, 1412, 600, 1412, 1412, 33, 1000, 1412}
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, sizes[i%len(sizes)])
		rand.Read(out[i])
		out[i][0], out[i][1], out[i][2], out[i][3] = 4, 0, 0, 0 // WireGuard data header
	}
	return out
}

func TestObfsRoundTripAndAppearance(t *testing.T) {
	tx, wire, rx := obfsPair(0)
	pkts := testPackets(10)
	ep := &memEndpoint{addr: "10.0.0.2:1"}
	for _, p := range pkts {
		if err := tx.Send([][]byte{p}, ep); err != nil {
			t.Fatal(err)
		}
	}
	if len(wire.sent) != len(pkts) {
		t.Fatalf("%d datagrams on the wire for %d packets", len(wire.sent), len(pkts))
	}
	for i, d := range wire.sent {
		if bytes.Contains(d, pkts[i][:16]) {
			t.Fatalf("packet %d appears in the clear", i)
		}
		if over := len(d) - len(pkts[i]); over < obfsNonceLen+obfsHeaderLen || (len(pkts[i]) >= obfsSmallPacket && over > ObfsOverhead) {
			t.Errorf("packet %d (%d bytes) grew by %d", i, len(pkts[i]), over)
		}
	}
	got := recvAll(rx, wire.sent, nil)
	if len(got) != len(pkts) {
		t.Fatalf("received %d of %d", len(got), len(pkts))
	}
	for i := range pkts {
		if !bytes.Equal(got[i], pkts[i]) {
			t.Fatalf("packet %d corrupted", i)
		}
	}

	// The fixed sizes of WireGuard's handshake are not reproduced: the same
	// 148-byte packet goes out at many different lengths.
	sizes := map[int]bool{}
	hs := make([]byte, 148)
	for i := 0; i < 60; i++ {
		wire.sent = nil
		tx.Send([][]byte{hs}, ep)
		sizes[len(wire.sent[0])] = true
	}
	if len(sizes) < 20 {
		t.Errorf("a handshake-sized packet produced only %d distinct wire sizes", len(sizes))
	}
}

func TestObfsWrongKeyAndNoiseYieldNothingUseful(t *testing.T) {
	tx, wire, _ := obfsPair(0)
	other := NewObfsBind(&captureBind{batch: 1}, &ObfsConfig{Secret: bytes.Repeat([]byte{9}, 32)})
	pkt := testPackets(4)[3]
	tx.Send([][]byte{pkt}, &memEndpoint{addr: "10.0.0.2:1"})
	for _, got := range recvAll(other, wire.sent, nil) {
		if bytes.Equal(got, pkt) {
			t.Fatal("a node with a different mesh secret recovered the packet")
		}
	}
	// Arbitrary input must never panic.
	for size := 0; size < 80; size++ {
		buf := make([]byte, 4096)
		rand.Read(buf[:size])
		other.open(buf, size, &memEndpoint{addr: "10.0.0.1:1"})
		other.open(buf, size, nil)
	}
}

func TestFECRecoversSingleLoss(t *testing.T) {
	const k = 5
	for lost := 0; lost < k; lost++ {
		tx, wire, rx := obfsPair(k)
		pkts := testPackets(k)
		ep := &memEndpoint{addr: "10.0.0.2:1"}
		for _, p := range pkts {
			tx.Send([][]byte{p}, ep)
		}
		if len(wire.sent) != k+1 {
			t.Fatalf("want %d data + 1 parity on the wire, got %d", k, len(wire.sent))
		}
		got := recvAll(rx, wire.sent, map[int]bool{lost: true})
		if len(got) != k {
			t.Fatalf("lost #%d: delivered %d packets, want %d", lost, len(got), k)
		}
		// The repaired packet arrives last, in the parity packet's place.
		if !bytes.Equal(got[k-1], pkts[lost]) {
			t.Fatalf("lost #%d: recovered packet differs from the original", lost)
		}
	}
}

func TestFECBoundaries(t *testing.T) {
	const k = 4
	tx, wire, rx := obfsPair(k)
	pkts := testPackets(2 * k)
	ep := &memEndpoint{addr: "10.0.0.2:1"}
	tx.Send(pkts[:3], ep) // batches that straddle a group boundary
	tx.Send(pkts[3:], ep)
	if len(wire.sent) != 2*k+2 {
		t.Fatalf("wire carries %d datagrams, want %d", len(wire.sent), 2*k+2)
	}

	// Nothing lost: parity repairs nothing and delivers nothing extra.
	if got := recvAll(rx, wire.sent, nil); len(got) != 2*k {
		t.Fatalf("no loss: delivered %d, want %d", len(got), 2*k)
	}
	// Two lost in one group: beyond what one parity packet can repair, and
	// nothing wrong may be delivered in their place.
	_, _, rx2 := obfsPair(k)
	got := recvAll(rx2, wire.sent, map[int]bool{0: true, 1: true})
	if len(got) != 2*k-2 {
		t.Fatalf("double loss: delivered %d, want %d", len(got), 2*k-2)
	}
	for _, g := range got {
		ok := false
		for _, p := range pkts {
			ok = ok || bytes.Equal(g, p)
		}
		if !ok {
			t.Fatal("double loss: a packet that was never sent was delivered")
		}
	}
	// A duplicated datagram does not corrupt a later repair. (Sent one packet
	// per call, so the wire order is the four data packets, then parity.)
	tx4, wire4, rx3 := obfsPair(k)
	for _, p := range pkts[:k] {
		tx4.Send([][]byte{p}, ep)
	}
	dup := append([][]byte{wire4.sent[0]}, wire4.sent...)
	if got := recvAll(rx3, dup, map[int]bool{3: true}); !bytes.Equal(got[len(got)-1], pkts[2]) {
		t.Fatal("repair after a duplicate produced the wrong packet")
	}
}

func BenchmarkObfsSeal(b *testing.B) {
	tx, wire, _ := obfsPair(0)
	pkt := make([]byte, 1412)
	ep := &memEndpoint{addr: "10.0.0.2:1"}
	bufs := [][]byte{pkt}
	b.SetBytes(1412)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		wire.sent = wire.sent[:0]
		tx.Send(bufs, ep)
	}
}

// FEC 1 is full redundancy: every packet is followed by a repair copy, so any
// single datagram can be lost.
func TestFECOneDuplicates(t *testing.T) {
	tx, wire, _ := obfsPair(1)
	pkts := testPackets(4)
	ep := &memEndpoint{addr: "10.0.0.2:1"}
	for _, p := range pkts {
		tx.Send([][]byte{p}, ep)
	}
	if len(wire.sent) != 8 {
		t.Fatalf("%d datagrams for 4 packets, want 8", len(wire.sent))
	}
	// Lose every data packet: the copies deliver all four.
	_, _, rx := obfsPair(0)
	got := recvAll(rx, wire.sent, map[int]bool{0: true, 2: true, 4: true, 6: true})
	if len(got) != 4 {
		t.Fatalf("delivered %d, want 4", len(got))
	}
	for i := range pkts {
		if !bytes.Equal(got[i], pkts[i]) {
			t.Fatalf("packet %d differs", i)
		}
	}
	// Lose nothing: no duplicates are delivered.
	_, _, rx2 := obfsPair(0)
	if got := recvAll(rx2, wire.sent, nil); len(got) != 4 {
		t.Fatalf("no loss: delivered %d, want 4 (duplicates must be suppressed)", len(got))
	}
}
