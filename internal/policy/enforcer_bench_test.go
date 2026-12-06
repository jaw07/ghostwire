package policy

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// udpPacket builds a minimal IPv4/UDP packet for the enforcer.
func udpPacket(src, dst netip.Addr, dport uint16) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	p[9] = 17
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[22:24], dport)
	return p
}

func benchEnforcer(b *testing.B) (*Enforcer, []byte) {
	b.Helper()
	engine, err := NewEngine()
	if err != nil {
		b.Fatal(err)
	}
	if err := engine.LoadPolicies(DefaultPolicies()); err != nil {
		b.Fatal(err)
	}
	e := NewEnforcer(engine, "local", []string{"operator"}, "")
	for i := 0; i < 16; i++ {
		e.RegisterPeer(&PeerInfo{
			NodeID: "peer-" + string(rune('a'+i)),
			Roles:  []string{"operator"},
			MeshIP: netip.AddrFrom4([4]byte{10, 100, 0, byte(10 + i)}),
		})
	}
	return e, udpPacket(netip.MustParseAddr("10.100.0.2"), netip.MustParseAddr("10.100.0.20"), 5600)
}

// BenchmarkCheckPacket measures the per-packet policy cost for one steady flow
// (e.g. a video stream): the same 5-tuple evaluated over and over.
func BenchmarkCheckPacket(b *testing.B) {
	e, pkt := benchEnforcer(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e.CheckPacket(pkt, "egress") != VerdictAllow {
			b.Fatal("unexpected deny")
		}
	}
}
