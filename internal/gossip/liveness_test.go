package gossip

import (
	"net/netip"
	"testing"
	"time"
)

// startNode starts a gossip instance on a loopback port with fast timers and
// returns it with the member record other nodes should use to reach it.
func startNode(t *testing.T, id string, ip string, setup ...func(*Config, *Member)) (*Gossip, *Member) {
	t.Helper()
	self := &Member{NodeID: id, MeshIP: netip.MustParseAddr(ip), State: StateAlive}
	cfg := &Config{
		BindAddr:         "127.0.0.1:0",
		GossipInterval:   50 * time.Millisecond,
		ProbeInterval:    40 * time.Millisecond,
		ProbeTimeout:     150 * time.Millisecond,
		SuspicionTimeout: 200 * time.Millisecond,
		IndirectChecks:   3,
		RetransmitMult:   4,
		MeshSecret:       []byte("liveness-test-secret"),
	}
	for _, fn := range setup {
		fn(cfg, self) // applied before the node starts
	}
	g, err := New(cfg, self)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Stop() })
	g.members.mu.Lock()
	self.Endpoints = []string{g.conn.LocalAddr().String()}
	g.members.mu.Unlock()
	return g, g.members.Self()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func stateOf(g *Gossip, id string) MemberState {
	if m := g.members.Get(id); m != nil {
		return m.State
	}
	return MemberState(255)
}

// A healthy node that was declared dead must come back: it learns of the
// rumor, raises its incarnation, and the node that declared it dead accepts
// the refutation. Previously Dead was permanent until the daemon restarted.
func TestDeadMemberRecoversByRefutation(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1")
	b, bRec := startNode(t, "b", "10.0.0.2")
	a.Join([]*Member{bRec})
	b.Join([]*Member{aRec})

	waitFor(t, "a to see b alive", func() bool { return stateOf(a, "b") == StateAlive })

	if !a.members.MarkDead("b") {
		t.Fatal("could not mark b dead")
	}
	waitFor(t, "b to be alive again at a", func() bool { return stateOf(a, "b") == StateAlive })

	if inc := b.members.Self().Incarnation; inc == 0 {
		t.Errorf("b did not raise its incarnation to refute (still %d)", inc)
	}
}

// Both sides holding each other dead (a partition longer than the suspicion
// timeout) must also heal once packets flow again.
func TestMutualDeathHeals(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1")
	b, bRec := startNode(t, "b", "10.0.0.2")
	a.Join([]*Member{bRec})
	b.Join([]*Member{aRec})
	waitFor(t, "initial convergence", func() bool {
		return stateOf(a, "b") == StateAlive && stateOf(b, "a") == StateAlive
	})

	a.members.MarkDead("b")
	b.members.MarkDead("a")

	waitFor(t, "both sides alive again", func() bool {
		return stateOf(a, "b") == StateAlive && stateOf(b, "a") == StateAlive
	})
}

// A successful direct probe records a round-trip time.
func TestProbeRecordsRTT(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1")
	b, bRec := startNode(t, "b", "10.0.0.2")
	a.Join([]*Member{bRec})
	b.Join([]*Member{aRec})

	waitFor(t, "a to measure an RTT to b", func() bool {
		m := a.members.Get("b")
		return m != nil && m.RTT > 0 && !m.LastSeen.IsZero()
	})
}

// With a helper available, an unreachable target must still become suspect:
// the helper's nack is not evidence the target is alive.
func TestUnreachableTargetSuspectedDespiteHelper(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1")
	h, hRec := startNode(t, "h", "10.0.0.3")
	a.Join([]*Member{hRec})
	h.Join([]*Member{aRec})
	waitFor(t, "a to see helper", func() bool { return stateOf(a, "h") == StateAlive })

	// A member whose endpoint nobody listens on.
	ghost := &Member{NodeID: "ghost", MeshIP: netip.MustParseAddr("10.0.0.9"),
		Endpoints: []string{"127.0.0.1:1"}, State: StateAlive}
	a.members.Merge(ghost)
	h.members.Merge(ghost)

	waitFor(t, "ghost to stop being alive at a", func() bool { return stateOf(a, "ghost") != StateAlive })
	if stateOf(a, "h") != StateAlive {
		t.Errorf("helper was wrongly marked non-alive")
	}
}

// Serving an indirect-probe request must not stall the receive loop: a node
// busy probing an unreachable target on someone's behalf still answers pings.
func TestPingReqDoesNotBlockReceiveLoop(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1")
	h, hRec := startNode(t, "h", "10.0.0.3")
	h.cfg.ProbeTimeout = 2 * time.Second // a slow probe on a's behalf
	a.Join([]*Member{hRec})
	h.Join([]*Member{aRec})
	waitFor(t, "convergence", func() bool { return stateOf(a, "h") == StateAlive })

	h.members.Merge(&Member{NodeID: "ghost", MeshIP: netip.MustParseAddr("10.0.0.9"),
		Endpoints: []string{"127.0.0.1:1"}, State: StateAlive})

	// Ask h to probe the ghost, then immediately ping h directly.
	addr := resolve(t, hRec.Endpoints[0])
	a.sendTo(&Message{Type: MsgPingReq, SeqNo: a.nextSeqNo(), From: "a", Target: "ghost",
		Timestamp: time.Now().UnixNano()}, addr)

	ctx, cancel := contextWithTimeout(500 * time.Millisecond)
	defer cancel()
	if !a.probe(ctx, hRec) {
		t.Fatal("helper did not answer a ping while serving a ping-req")
	}
}

func TestMergeRejectsUnrefutableIncarnation(t *testing.T) {
	ml := NewMemberList(&Member{NodeID: "self", State: StateAlive})
	ml.Merge(&Member{NodeID: "x", State: StateAlive, PublicKey: "good"})
	if ml.Merge(&Member{NodeID: "x", State: StateAlive, PublicKey: "evil", Incarnation: ^uint64(0)}) {
		t.Fatal("accepted a record with an incarnation that can never be superseded")
	}
	if got := ml.Get("x").PublicKey; got != "good" {
		t.Errorf("record was replaced: PublicKey = %q", got)
	}
}

func TestStopIsIdempotent(t *testing.T) {
	g, _ := startNode(t, "a", "10.0.0.1")
	g.Stop()
	g.Stop()
}
