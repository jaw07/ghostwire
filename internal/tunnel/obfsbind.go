package tunnel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/hkdf"
	"golang.zx2c4.com/wireguard/conn"
)

// Obfuscated UDP.
//
// Plain WireGuard is trivially recognizable on the wire: a fixed message-type
// byte, three reserved zero bytes, and handshake packets of exactly 148 and 92
// bytes. This bind keeps WireGuard's UDP behaviour — one datagram in, one
// datagram out, no connection, no retransmission, no head-of-line blocking —
// but makes every datagram look like uniform random bytes of unremarkable
// length:
//
//	[12-byte random nonce][ChaCha20( kind | group | index | padLen | packet | padding )]
//
// The key is derived from the mesh secret, so a node that does not hold it
// can neither recognize the traffic nor elicit a reply. There is no MAC: a
// packet that decrypts to garbage is dropped by WireGuard's own
// authentication, silently, exactly as an invalid WireGuard packet would be.
//
// Forward error correction (optional). On a lossy radio link the choice is
// usually between retransmitting (which costs a round trip, and inside a
// tunnel stalls everything behind the lost packet) and accepting the loss.
// FEC is the third option: after every K data packets the sender adds one
// parity packet, the XOR of those K. If exactly one packet of the group is
// lost, the receiver rebuilds it from the parity packet the moment that
// arrives. Data packets are never held back — parity rides behind them — so
// FEC adds bandwidth (1/K) but no delay on the loss-free path.

const (
	obfsNonceLen  = 12
	obfsHeaderLen = 7 // kind, group(4), index, padLen
	// ObfsOverhead is the most this layer adds to a data packet.
	ObfsOverhead = obfsNonceLen + obfsHeaderLen + obfsMaxDataPad

	obfsMaxDataPad  = 15  // padding on full-size packets (keeps the MTU cost small)
	obfsMaxSmallPad = 191 // padding on small packets, to hide handshake/keepalive sizes
	obfsSmallPacket = 256

	obfsKindPlain  = 0 // data, not part of an FEC group
	obfsKindData   = 1 // data, member of an FEC group
	obfsKindParity = 2 // XOR parity over a group; index holds the group size

	obfsMaxPacket = 2048
	fecMaxGroup   = 32
	fecRxGroups   = 512 // receive-side groups remembered
)

// ObfsConfig configures the obfuscated UDP bind.
type ObfsConfig struct {
	// Secret is the mesh secret the masking key is derived from.
	Secret []byte
	// FEC is the number of data packets per parity packet (1-32). 1 sends a
	// repair copy of every packet (full redundancy, double the bandwidth).
	// 0 disables forward error correction. It is a sender-side setting: a receiver
	// handles whatever arrives.
	FEC int
}

// ObfsBind wraps a UDP conn.Bind with masking, padding and optional FEC.
type ObfsBind struct {
	inner conn.Bind
	key   [32]byte
	fecK  int

	txMu sync.Mutex
	tx   map[netip.Addr]*fecTx

	rxMu    sync.Mutex
	rx      map[fecRxKey]*fecRx
	rxOrder [fecRxGroups]fecRxKey
	rxNext  int

	pool sync.Pool
}

type fecTx struct {
	group  uint32
	n      int
	maxLen int
	acc    [2 + obfsMaxPacket]byte
}

type fecRxKey struct {
	src   netip.Addr
	group uint32
}

type fecRx struct {
	have uint64 // bitmask of data indexes received
	n    int
	done bool
	acc  [2 + obfsMaxPacket]byte
}

// NewObfsBind wraps inner (a UDP bind) with the obfuscation layer.
func NewObfsBind(inner conn.Bind, cfg *ObfsConfig) *ObfsBind {
	b := &ObfsBind{
		inner: inner,
		fecK:  cfg.FEC,
		tx:    make(map[netip.Addr]*fecTx),
		rx:    make(map[fecRxKey]*fecRx),
	}
	if b.fecK < 1 || b.fecK > fecMaxGroup {
		b.fecK = 0
	}
	io.ReadFull(hkdf.New(sha256.New, cfg.Secret, []byte("ghostwire-udp-obfs-v1"), nil), b.key[:])
	b.pool.New = func() any {
		buf := make([]byte, obfsMaxPacket+ObfsOverhead+obfsMaxSmallPad)
		return &buf
	}
	return b
}

func (b *ObfsBind) Close() error                                  { return b.inner.Close() }
func (b *ObfsBind) SetMark(mark uint32) error                     { return b.inner.SetMark(mark) }
func (b *ObfsBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }

// BatchSize must be the inner bind's own: on Linux its receive path assumes
// it is handed exactly that many buffers. Send splits what FEC adds into
// further batches instead.
func (b *ObfsBind) BatchSize() int { return b.inner.BatchSize() }

func (b *ObfsBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		wrapped[i] = func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(bufs, sizes, eps)
			for j := 0; j < n; j++ {
				sizes[j] = b.open(bufs[j], sizes[j], eps[j])
			}
			return n, err
		}
	}
	return wrapped, actual, nil
}

// seal writes one masked datagram into dst and returns its length.
func (b *ObfsBind) seal(dst []byte, kind byte, group uint32, index byte, payload []byte) int {
	var rnd [obfsNonceLen + 1]byte
	rand.Read(rnd[:])
	pad := 0
	if kind != obfsKindParity {
		if len(payload) < obfsSmallPacket {
			pad = int(rnd[obfsNonceLen]) % (obfsMaxSmallPad + 1)
		} else {
			pad = int(rnd[obfsNonceLen]) % (obfsMaxDataPad + 1)
		}
	}
	total := obfsNonceLen + obfsHeaderLen + len(payload) + pad
	copy(dst, rnd[:obfsNonceLen])
	body := dst[obfsNonceLen:total]
	body[0] = kind
	binary.BigEndian.PutUint32(body[1:5], group)
	body[5] = index
	body[6] = byte(pad)
	copy(body[obfsHeaderLen:], payload)
	// The padding is whatever the pooled buffer held; once encrypted it is
	// indistinguishable from the rest.
	if c, err := chacha20.NewUnauthenticatedCipher(b.key[:], dst[:obfsNonceLen]); err == nil {
		c.XORKeyStream(body, body)
	}
	return total
}

// Send masks each packet and, with FEC on, appends a parity packet whenever a
// group of K completes. Nothing is queued or delayed.
func (b *ObfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	// Space for len(bufs) packets plus parity. Batches are small, so slices
	// of pooled buffers are taken per packet.
	out := make([][]byte, 0, len(bufs))
	// Repair packets go out in a batch of their own. The UDP stack may hand
	// a batch to the network as a single unit (segmentation offload), and
	// anything that drops that unit — a full local queue, a driver — drops
	// every packet in it. A repair packet that shares its data packets' fate
	// repairs nothing.
	var parity [][]byte
	held := make([]*[]byte, 0, 2*len(bufs)+1)
	take := func() []byte {
		p := b.pool.Get().(*[]byte)
		held = append(held, p)
		return *p
	}
	defer func() {
		for _, p := range held {
			b.pool.Put(p)
		}
	}()

	var tx *fecTx
	if b.fecK > 0 {
		b.txMu.Lock()
		defer b.txMu.Unlock()
		dst := ep.DstIP()
		tx = b.tx[dst]
		if tx == nil {
			if len(b.tx) > 4096 {
				b.tx = make(map[netip.Addr]*fecTx)
			}
			tx = &fecTx{}
			var g [4]byte
			rand.Read(g[:])
			tx.group = binary.BigEndian.Uint32(g[:])
			b.tx[dst] = tx
		}
	}

	for _, pkt := range bufs {
		if len(pkt) > obfsMaxPacket {
			continue
		}
		buf := take()
		if tx == nil {
			out = append(out, buf[:b.seal(buf, obfsKindPlain, 0, 0, pkt)])
			continue
		}
		out = append(out, buf[:b.seal(buf, obfsKindData, tx.group, byte(tx.n), pkt)])
		fecAccumulate(tx.acc[:], pkt)
		if len(pkt) > tx.maxLen {
			tx.maxLen = len(pkt)
		}
		tx.n++
		if tx.n == b.fecK {
			pbuf := take()
			parity = append(parity, pbuf[:b.seal(pbuf, obfsKindParity, tx.group, byte(tx.n), tx.acc[:2+tx.maxLen])])
			tx.group++
			tx.n, tx.maxLen = 0, 0
			clear(tx.acc[:])
		}
	}

	// The inner bind accepts at most its own batch size per call.
	max := b.inner.BatchSize()
	for _, batch := range [][][]byte{out, parity} {
		for len(batch) > 0 {
			n := min(len(batch), max)
			if err := b.inner.Send(batch[:n], ep); err != nil {
				return err
			}
			batch = batch[n:]
		}
	}
	return nil
}

// fecAccumulate XORs a length-prefixed packet into acc.
func fecAccumulate(acc, pkt []byte) {
	acc[0] ^= byte(len(pkt) >> 8)
	acc[1] ^= byte(len(pkt))
	dst := acc[2 : 2+len(pkt)]
	for i, v := range pkt {
		dst[i] ^= v
	}
}

// open unmasks a received datagram in place and returns the length of the
// WireGuard packet now at the start of buf, or 0 if there is nothing to
// deliver (noise, a duplicate, or a parity packet with nothing to repair).
func (b *ObfsBind) open(buf []byte, size int, ep conn.Endpoint) int {
	if size < obfsNonceLen+obfsHeaderLen {
		return 0
	}
	c, err := chacha20.NewUnauthenticatedCipher(b.key[:], buf[:obfsNonceLen])
	if err != nil {
		return 0
	}
	body := buf[obfsNonceLen:size]
	c.XORKeyStream(body, body)
	kind, group, index, pad := body[0], binary.BigEndian.Uint32(body[1:5]), body[5], int(body[6])
	if pad > len(body)-obfsHeaderLen {
		return 0
	}
	payload := body[obfsHeaderLen : len(body)-pad]

	switch kind {
	case obfsKindPlain:
		return copy(buf, payload)

	case obfsKindData:
		if int(index) < fecMaxGroup && len(payload) <= obfsMaxPacket && ep != nil {
			b.rxMu.Lock()
			g := b.rxGroup(fecRxKey{ep.DstIP(), group})
			if g.have&(1<<index) == 0 && !g.done {
				g.have |= 1 << index
				g.n++
				fecAccumulate(g.acc[:], payload)
			}
			b.rxMu.Unlock()
		}
		return copy(buf, payload)

	case obfsKindParity:
		k := int(index)
		if k < 1 || k > fecMaxGroup || len(payload) < 2 || len(payload) > 2+obfsMaxPacket || ep == nil {
			return 0
		}
		b.rxMu.Lock()
		defer b.rxMu.Unlock()
		g := b.rxGroup(fecRxKey{ep.DstIP(), group})
		if g.done || g.n != k-1 {
			g.done = true // complete, or more than one lost: nothing to do
			return 0
		}
		g.done = true
		// parity XOR everything received = the one missing packet.
		for i, v := range payload {
			g.acc[i] ^= v
		}
		n := int(g.acc[0])<<8 | int(g.acc[1])
		if n == 0 || n > len(payload)-2 || n > len(buf) {
			return 0
		}
		return copy(buf, g.acc[2:2+n])
	}
	return 0
}

// rxGroup returns the receive state for a group, creating it (and evicting
// the oldest) as needed. Caller holds rxMu.
func (b *ObfsBind) rxGroup(key fecRxKey) *fecRx {
	if g, ok := b.rx[key]; ok {
		return g
	}
	old := b.rxOrder[b.rxNext]
	g := b.rx[old]
	if g != nil {
		delete(b.rx, old)
		*g = fecRx{}
	} else {
		g = &fecRx{}
	}
	b.rxOrder[b.rxNext] = key
	b.rxNext = (b.rxNext + 1) % fecRxGroups
	b.rx[key] = g
	return g
}

var _ conn.Bind = (*ObfsBind)(nil)
