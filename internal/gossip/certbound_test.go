package gossip

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// fakeCert builds a stand-in certificate string the test verifier understands:
// it names the identity it vouches for and when it was issued.
func fakeCert(m *Member, issued int64) string {
	return fmt.Sprintf("cert|%s|%s|%s|%s|%d", m.NodeID, m.PublicKey, m.MeshIP, strings.Join(m.Roles, ","), issued)
}

// fakeVerify accepts a record only if its certificate names exactly the
// record's identity, as the real verifier does against the CA.
func fakeVerify(m *Member) (time.Time, error) {
	var issued int64
	want := fmt.Sprintf("cert|%s|%s|%s|%s|", m.NodeID, m.PublicKey, m.MeshIP, strings.Join(m.Roles, ","))
	if !strings.HasPrefix(m.Certificate, want) {
		return time.Time{}, errors.New("certificate does not match record")
	}
	if _, err := fmt.Sscanf(strings.TrimPrefix(m.Certificate, want), "%d", &issued); err != nil {
		return time.Time{}, err
	}
	return time.Unix(issued, 0), nil
}

func ident(id, key, ip string, roles ...string) *Member {
	return &Member{NodeID: id, PublicKey: key, MeshIP: netip.MustParseAddr(ip), Roles: roles, State: StateAlive}
}

func boundList() *MemberList {
	ml := NewMemberList(&Member{NodeID: "self", State: StateAlive})
	ml.verify = fakeVerify
	return ml
}

func TestCertBoundRejectsUnknownMemberWithoutCertificate(t *testing.T) {
	ml := boundList()
	if ml.Merge(ident("intruder", "evil-key", "10.0.0.66", "admin")) {
		t.Fatal("a member with no certificate was admitted")
	}
	if ml.Get("intruder") != nil {
		t.Fatal("uncertified member is in the list")
	}
}

func TestCertBoundRejectsCertificateForDifferentIdentity(t *testing.T) {
	ml := boundList()
	real := ident("node", "real-key", "10.0.0.2", "operator")

	// A genuine certificate, attached to a record that claims more.
	for _, forged := range []*Member{
		ident("node", "evil-key", "10.0.0.2", "operator"),  // different WireGuard key
		ident("node", "real-key", "10.0.0.1", "operator"),  // someone else's mesh IP
		ident("node", "real-key", "10.0.0.2", "admin"),     // escalated role
		ident("other", "real-key", "10.0.0.2", "operator"), // different node ID
	} {
		forged.Certificate = fakeCert(real, 100)
		if ml.Merge(forged) {
			t.Errorf("accepted %+v backed by a certificate for a different identity", forged)
		}
	}
}

func TestCertBoundAcceptsCertifiedMemberAndItsStateChanges(t *testing.T) {
	ml := boundList()
	node := ident("node", "key", "10.0.0.2", "operator")
	node.Certificate = fakeCert(node, 100)
	if !ml.Merge(node) {
		t.Fatal("certified member rejected")
	}

	// A later record without a certificate (a ping or piggybacked update) may
	// change state and endpoints for the established identity.
	update := ident("node", "key", "10.0.0.2", "operator")
	update.Incarnation = 1
	update.Endpoints = []string{"192.0.2.1:7947"}
	if !ml.Merge(update) {
		t.Fatal("state update for a certified member rejected")
	}
	got := ml.Get("node")
	if got.Incarnation != 1 || len(got.Endpoints) != 1 {
		t.Errorf("update not applied: %+v", got)
	}
	if got.Certificate == "" {
		t.Error("certificate was dropped by an update that did not carry one")
	}
}

// The attack the binding exists to stop: a mesh-secret holder rewriting a
// known node's key, IP or roles with a high incarnation.
func TestCertBoundRejectsIdentityRewriteWithoutCertificate(t *testing.T) {
	ml := boundList()
	node := ident("node", "key", "10.0.0.2", "operator")
	node.Certificate = fakeCert(node, 100)
	ml.Merge(node)

	for _, forged := range []*Member{
		ident("node", "evil-key", "10.0.0.2", "operator"),
		ident("node", "key", "10.0.0.2", "admin"),
		ident("node", "key", "10.0.0.1", "operator"),
	} {
		forged.Incarnation = 1_000_000
		if ml.Merge(forged) {
			t.Errorf("identity rewrite accepted: %+v", forged)
		}
	}
	if got := ml.Get("node"); got.PublicKey != "key" || got.Roles[0] != "operator" {
		t.Errorf("record was altered: %+v", got)
	}
}

func TestCertBoundReEnrollment(t *testing.T) {
	ml := boundList()
	old := ident("node", "old-key", "10.0.0.2", "operator")
	old.Certificate = fakeCert(old, 100)
	old.Incarnation = 5
	ml.Merge(old)

	// The node re-enrolled: new key, newer certificate, incarnation back at 0.
	fresh := ident("node", "new-key", "10.0.0.2", "operator")
	fresh.Certificate = fakeCert(fresh, 200)
	if !ml.Merge(fresh) {
		t.Fatal("re-enrolled identity with a newer certificate rejected")
	}
	if got := ml.Get("node").PublicKey; got != "new-key" {
		t.Fatalf("PublicKey = %q, want new-key", got)
	}

	// The superseded certificate is still validly signed, but must not be
	// able to switch the node back to the old key.
	replay := ident("node", "old-key", "10.0.0.2", "operator")
	replay.Certificate = fakeCert(replay, 100)
	replay.Incarnation = 99
	if ml.Merge(replay) {
		t.Fatal("an older certificate reverted the node's identity")
	}
	if got := ml.Get("node").PublicKey; got != "new-key" {
		t.Fatalf("PublicKey = %q after replay, want new-key", got)
	}
}

// Peers from this node's own configuration are trusted without a certificate,
// and a certificate presented later takes over.
func TestCertBoundConfigPeers(t *testing.T) {
	ml := boundList()
	admin := ident("admin", "admin-key", "10.0.0.1", "admin", "relay")
	if !ml.MergeTrusted(admin) {
		t.Fatal("configured peer rejected")
	}
	// Its uncertified pings are fine while the identity matches…
	ping := ident("admin", "admin-key", "10.0.0.1", "admin", "relay")
	ping.Incarnation = 1
	if !ml.Merge(ping) {
		t.Fatal("update for a configured peer rejected")
	}
	// …but not a rewrite.
	forged := ident("admin", "evil-key", "10.0.0.1", "admin", "relay")
	forged.Incarnation = 2
	if ml.Merge(forged) {
		t.Fatal("rewrite of a configured peer accepted")
	}
	// The real certificate attaches.
	certified := ident("admin", "admin-key", "10.0.0.1", "admin", "relay")
	certified.Certificate = fakeCert(certified, 100)
	ml.Merge(certified)
	if ml.Get("admin").Certificate == "" {
		t.Error("certificate was not attached to the configured peer")
	}
}

// Two live nodes that know nothing about each other but an address: with
// certificate binding on they must still find each other, by exchanging
// certificates in a sync, while pings stay certificate-free.
func TestCertBoundNodesConverge(t *testing.T) {
	mk := func(id, ip, key string) (*Gossip, *Member) {
		return startNode(t, id, ip, func(cfg *Config, self *Member) {
			self.PublicKey = key
			self.Roles = []string{"operator"}
			self.Certificate = fakeCert(self, 100)
			cfg.VerifyMember = fakeVerify
		})
	}
	a, _ := mk("a", "10.0.0.1", "key-a")
	b, bRec := mk("b", "10.0.0.2", "key-b")

	// a only knows where b is; it has no record of b at all.
	a.syncWith(bRec.Endpoints[0])

	waitFor(t, "a and b to admit each other", func() bool {
		ra, rb := a.members.Get("b"), b.members.Get("a")
		return ra != nil && rb != nil && ra.PublicKey == "key-b" && rb.PublicKey == "key-a"
	})
	waitFor(t, "liveness to keep working under binding", func() bool {
		m := a.members.Get("b")
		return m != nil && m.State == StateAlive && m.RTT > 0
	})
}

// A node presenting a certificate that does not verify never gets in, however
// often it talks.
func TestCertBoundLiveIntruderStaysOut(t *testing.T) {
	a, aRec := startNode(t, "a", "10.0.0.1", func(cfg *Config, self *Member) {
		self.PublicKey, self.Roles = "key-a", []string{"operator"}
		self.Certificate = fakeCert(self, 100)
		cfg.VerifyMember = fakeVerify
	})

	// The intruder holds the mesh secret but no certificate for what it claims.
	evil, _ := startNode(t, "evil", "10.0.0.66", func(cfg *Config, self *Member) {
		self.PublicKey, self.Roles = "evil-key", []string{"admin"}
		self.Certificate = "cert|someone-else|k|10.0.0.9|operator|100"
	})
	evil.Join([]*Member{aRec})

	time.Sleep(600 * time.Millisecond) // many probe and sync rounds
	if got := a.members.Get("evil"); got != nil {
		t.Fatalf("intruder was admitted: %+v", got)
	}
}
