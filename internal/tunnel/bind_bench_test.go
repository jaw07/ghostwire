package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// discardConn is a net.Conn whose writes vanish; it isolates framing cost.
type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

// BenchmarkWSConnWrite measures the per-packet cost of the HTTPS transport's
// send-side framing for a full-size tunnel packet.
func BenchmarkWSConnWrite(b *testing.B) {
	w := &wsConn{Conn: discardConn{}, isClient: true}
	pkt := make([]byte, 1452) // 1420 MTU + WireGuard transport overhead
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Write(pkt); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkWSConnRead measures the receive-side framing cost.
func BenchmarkWSConnRead(b *testing.B) {
	var mask [2]byte
	pkt := make([]byte, 1452)
	frame := encodeWSFrame(0x82, append(pkt, make([]byte, 32)...), len(pkt), mask, true)
	stream := bytes.Repeat(frame, 64)
	r := bytes.NewReader(stream)
	w := &wsConn{Conn: readerConn{r: r}, lenMask: mask}
	buf := make([]byte, wsMaxData+1)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%64 == 0 {
			r.Reset(stream)
		}
		if _, err := w.Read(buf); err != nil {
			b.Fatal(err)
		}
	}
}

type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// captureConn records what was written to it.
type captureConn struct {
	discardConn
	buf *bytes.Buffer
}

func (c captureConn) Write(b []byte) (int, error) { return c.buf.Write(b) }

// The send path builds frames itself; they must decode with decodeWSFrame for
// every header size class, masked (client) and unmasked (server).
func TestWSConnWriteDecodes(t *testing.T) {
	mask := [2]byte{0xA5, 0x3C}
	for _, isClient := range []bool{true, false} {
		for _, size := range []int{0, 1, 32, 100, 119, 120, 125, 148, 1452, 9000, 65470, wsMaxData} {
			data := make([]byte, size)
			for i := range data {
				data[i] = byte(i*7 + size)
			}
			var wire bytes.Buffer
			w := &wsConn{Conn: captureConn{buf: &wire}, lenMask: mask, isClient: isClient}
			for rep := 0; rep < 20; rep++ { // padding length is random; sample it
				wire.Reset()
				n, err := w.Write(data)
				if err != nil || n != size {
					t.Fatalf("client=%v size=%d: Write = %d, %v", isClient, size, n, err)
				}
				got, err := decodeWSFrame(&wire, mask)
				if err != nil {
					t.Fatalf("client=%v size=%d: decode: %v", isClient, size, err)
				}
				if !bytes.Equal(got, data) {
					t.Fatalf("client=%v size=%d: payload mismatch", isClient, size)
				}
				if wire.Len() != 0 {
					t.Fatalf("client=%v size=%d: %d trailing bytes after frame", isClient, size, wire.Len())
				}
			}
		}
	}
}

func TestWSConnWriteRejectsOversize(t *testing.T) {
	w := &wsConn{Conn: discardConn{}}
	if _, err := w.Write(make([]byte, wsMaxData+1)); err == nil {
		t.Fatal("expected an error for a payload that cannot be decoded once padded")
	}
}
