package policy

import (
	"net/netip"
	"testing"
)

func cacheTestEnforcer(t *testing.T, localRoles []string) *Enforcer {
	t.Helper()
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.LoadPolicies(DefaultPolicies()); err != nil {
		t.Fatal(err)
	}
	return NewEnforcer(engine, "local", localRoles, "")
}

// A cached verdict must not outlive the peer registration it was based on.
func TestCheckPacketCacheInvalidatedByPeerChange(t *testing.T) {
	e := cacheTestEnforcer(t, []string{"operator"})
	src := netip.MustParseAddr("10.100.0.2")
	dst := netip.MustParseAddr("10.100.0.20")
	pkt := udpPacket(src, dst, 5600)

	// Destination unknown: the operator rule needs dest_roles, so deny.
	for i := 0; i < 3; i++ {
		if got := e.CheckPacket(pkt, "egress"); got != VerdictDrop {
			t.Fatalf("unknown destination, pass %d: got %v, want drop", i, got)
		}
	}

	e.RegisterPeer(&PeerInfo{NodeID: "peer", Roles: []string{"operator"}, MeshIP: dst})
	for i := 0; i < 3; i++ {
		if got := e.CheckPacket(pkt, "egress"); got != VerdictAllow {
			t.Fatalf("after registering peer, pass %d: got %v, want allow", i, got)
		}
	}

	e.RemovePeer("peer")
	if got := e.CheckPacket(pkt, "egress"); got != VerdictDrop {
		t.Fatalf("after removing peer: got %v, want drop", got)
	}
}

// A cached verdict must not outlive the policy set it was computed from.
func TestCheckPacketCacheInvalidatedByPolicyReload(t *testing.T) {
	e := cacheTestEnforcer(t, []string{"operator"})
	dst := netip.MustParseAddr("10.100.0.20")
	e.RegisterPeer(&PeerInfo{NodeID: "peer", Roles: []string{"operator"}, MeshIP: dst})
	pkt := udpPacket(netip.MustParseAddr("10.100.0.2"), dst, 5600)

	if got := e.CheckPacket(pkt, "egress"); got != VerdictAllow {
		t.Fatalf("default policies: got %v, want allow", got)
	}
	denyAll := &PolicySet{Rules: []*Rule{{Name: "deny-all", Effect: EffectDeny}}}
	if err := e.engine.LoadPolicies(denyAll); err != nil {
		t.Fatal(err)
	}
	if got := e.CheckPacket(pkt, "egress"); got != VerdictDrop {
		t.Fatalf("after loading deny-all: got %v, want drop", got)
	}
}

// Flows that differ in any key field get their own verdict.
func TestCheckPacketCacheKeyedByFlow(t *testing.T) {
	e := cacheTestEnforcer(t, []string{"operator"})
	known := netip.MustParseAddr("10.100.0.20")
	unknown := netip.MustParseAddr("10.100.0.99")
	local := netip.MustParseAddr("10.100.0.2")
	e.RegisterPeer(&PeerInfo{NodeID: "peer", Roles: []string{"operator"}, MeshIP: known})

	for i := 0; i < 2; i++ {
		if got := e.CheckPacket(udpPacket(local, known, 5600), "egress"); got != VerdictAllow {
			t.Fatalf("known peer: got %v, want allow", got)
		}
		if got := e.CheckPacket(udpPacket(local, unknown, 5600), "egress"); got != VerdictDrop {
			t.Fatalf("unknown peer: got %v, want drop", got)
		}
		// A different protocol to the same peer is its own flow: ICMP is
		// allowed for operators, GRE is not covered by any rule.
		icmp := udpPacket(local, known, 0)
		icmp[9] = 1
		if got := e.CheckPacket(icmp, "egress"); got != VerdictAllow {
			t.Fatalf("icmp: got %v, want allow", got)
		}
		gre := udpPacket(local, known, 0)
		gre[9] = 47
		if got := e.CheckPacket(gre, "egress"); got != VerdictDrop {
			t.Fatalf("gre: got %v, want drop", got)
		}
	}
}

// A denied flow reports through onDeny once, not once per packet.
func TestCheckPacketDenyLoggedOncePerFlow(t *testing.T) {
	e := cacheTestEnforcer(t, []string{"operator"})
	calls := 0
	e.SetOnDeny(func(*Request, *Decision) { calls++ })
	pkt := udpPacket(netip.MustParseAddr("10.100.0.2"), netip.MustParseAddr("10.100.0.99"), 5600)
	for i := 0; i < 100; i++ {
		e.CheckPacket(pkt, "egress")
	}
	if calls != 1 {
		t.Errorf("onDeny called %d times for one denied flow, want 1", calls)
	}
	if got := e.Stats().Denied; got != 100 {
		t.Errorf("Denied counter = %d, want 100", got)
	}
}

// When two node IDs claim one mesh IP the first registration keeps it.
func TestGetPeerByIPFirstClaimWins(t *testing.T) {
	e := cacheTestEnforcer(t, nil)
	ip := netip.MustParseAddr("10.100.0.1")
	e.RegisterPeer(&PeerInfo{NodeID: "admin", Roles: []string{"admin"}, MeshIP: ip})
	e.RegisterPeer(&PeerInfo{NodeID: "intruder", Roles: []string{"sensor"}, MeshIP: ip})
	for i := 0; i < 50; i++ {
		if got := e.GetPeerByIP(ip); got == nil || got.NodeID != "admin" {
			t.Fatalf("lookup %d returned %+v, want admin", i, got)
		}
	}
	e.RemovePeer("admin")
	if got := e.GetPeerByIP(ip); got != nil {
		t.Errorf("after removing the owner, lookup returned %+v, want nil", got)
	}
}

func TestSortRulesStable(t *testing.T) {
	rules := []*Rule{{Name: "a", Priority: 5}, {Name: "b", Priority: 5}, {Name: "c", Priority: 9}}
	sortRules(rules)
	if got := rules[0].Name + rules[1].Name + rules[2].Name; got != "cab" {
		t.Errorf("order = %s, want cab", got)
	}
}

// A relay decides transit traffic by the two peers involved, not by its own
// roles, and keeps that verdict separate from its own ingress/egress ones.
func TestCheckPacketForward(t *testing.T) {
	e := cacheTestEnforcer(t, []string{"admin", "relay"}) // the relay itself
	op1 := netip.MustParseAddr("10.100.0.10")
	op2 := netip.MustParseAddr("10.100.0.11")
	sensor := netip.MustParseAddr("10.100.0.12")
	e.RegisterPeer(&PeerInfo{NodeID: "op1", Roles: []string{"operator"}, MeshIP: op1})
	e.RegisterPeer(&PeerInfo{NodeID: "op2", Roles: []string{"operator"}, MeshIP: op2})
	e.RegisterPeer(&PeerInfo{NodeID: "sensor", Roles: []string{"sensor"}, MeshIP: sensor})

	for i := 0; i < 2; i++ { // second pass exercises the cache
		if got := e.CheckPacket(udpPacket(op1, op2, 5600), "forward"); got != VerdictAllow {
			t.Fatalf("operator -> operator transit: got %v, want allow", got)
		}
		// A sensor may only send to collectors/admins; relaying must not widen that.
		if got := e.CheckPacket(udpPacket(sensor, op1, 5600), "forward"); got != VerdictDrop {
			t.Fatalf("sensor -> operator transit: got %v, want drop", got)
		}
		// From an address no registered peer owns.
		if got := e.CheckPacket(udpPacket(netip.MustParseAddr("10.100.0.99"), op1, 5600), "forward"); got != VerdictDrop {
			t.Fatalf("unknown source transit: got %v, want drop", got)
		}
	}
}
