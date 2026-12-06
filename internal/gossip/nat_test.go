package gossip

import (
	"sync/atomic"
	"testing"
)

// behindNAT makes a started node advertise an address nobody can reach, as a
// node behind NAT does: it can send out, and replies come back to the address
// it was heard from, but its advertised endpoint is useless to others.
func behindNAT(g *Gossip) {
	g.members.mu.Lock()
	g.self.Endpoints = []string{"127.0.0.1:1"}
	g.members.mu.Unlock()
}

// A public node must be able to probe, and broadcast to, a node whose
// advertised endpoint is unreachable, by answering where it heard it from.
func TestGossipReachesNodeBehindNAT(t *testing.T) {
	pub, pubRec := startNode(t, "pub", "10.0.0.1")
	nat, _ := startNode(t, "nat", "10.0.0.2")
	behindNAT(nat)

	var got atomic.Int32
	nat.SetCustomHandler(func(msgType MessageType, from string, payload []byte) {
		if msgType == MsgEndpoints && from == "pub" && string(payload) == `{"x":"1.2.3.4:5"}` {
			got.Add(1)
		}
	})

	nat.Join([]*Member{pubRec}) // only the NATed side can open the conversation

	waitFor(t, "the public node to learn of the NATed node", func() bool {
		return stateOf(pub, "nat") == StateAlive
	})
	// The public node's own probes must succeed (they would all time out if
	// sent to the advertised address), so the NATed node stays alive there.
	waitFor(t, "the public node to measure an RTT to the NATed node", func() bool {
		m := pub.members.Get("nat")
		return m != nil && m.RTT > 0
	})
	if m := pub.members.Get("nat"); m.Endpoints[0] != "127.0.0.1:1" {
		t.Fatalf("test setup: nat advertises %v", m.Endpoints)
	}

	pub.BroadcastPayload(MsgEndpoints, []byte(`{"x":"1.2.3.4:5"}`))
	waitFor(t, "a broadcast from the public node to reach the NATed node", func() bool {
		return got.Load() > 0
	})
}

// Two NATed nodes that can each only talk to a relay must still learn about,
// and (with certificate binding on) admit, each other: the certificates have
// to be fetched from the relay, since neither can reach the other to ask.
func TestCertBoundNodesBehindNATAdmitEachOther(t *testing.T) {
	bound := func(key string) func(*Config, *Member) {
		return func(cfg *Config, self *Member) {
			self.PublicKey = key
			self.Roles = []string{"operator"}
			self.Certificate = fakeCert(self, 100)
			cfg.VerifyMember = fakeVerify
		}
	}
	relay, relayRec := startNode(t, "relay", "10.0.0.1", bound("key-r"))
	a, _ := startNode(t, "a", "10.0.0.2", bound("key-a"))
	b, _ := startNode(t, "b", "10.0.0.3", bound("key-b"))
	behindNAT(a)
	behindNAT(b)

	a.Join([]*Member{relayRec})
	waitFor(t, "relay to admit a", func() bool { return relay.members.Get("a") != nil })
	// b arrives later; a has already done its start-up sync.
	b.Join([]*Member{relayRec})

	waitFor(t, "a and b to admit each other via the relay", func() bool {
		ra, rb := a.members.Get("b"), b.members.Get("a")
		return ra != nil && rb != nil && ra.PublicKey == "key-b" && rb.PublicKey == "key-a" &&
			ra.Certificate != "" && rb.Certificate != ""
	})
}
