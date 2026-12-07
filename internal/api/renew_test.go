package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/pki"
)

// renewNode is an enrolled node as the renewal tests need it.
type renewNode struct {
	cert *x509.Certificate
	priv ed25519.PrivateKey
	wg   [32]byte
}

// enrollForRenew issues a certificate for name and records the node as a peer,
// the way a completed enrollment leaves things.
func enrollForRenew(t *testing.T, ts *testSetup, name string, validity time.Duration) *renewNode {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wg [32]byte
	rand.Read(wg[:])
	cert, _, err := ts.ca.IssueCertificate(&pki.NodeCertRequest{
		NodeID: name, Roles: []string{"operator"}, PublicKey: pub,
		WireGuardPubKey: wg, MeshIP: net.ParseIP("10.100.0.7"), Validity: validity,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.adminConfig.Peers = append(ts.adminConfig.Peers, config.PeerConfig{
		NodeID: name, PublicKey: base64.StdEncoding.EncodeToString(wg[:]), MeshIP: "10.100.0.7",
		Roles: []string{"operator"},
	})
	return &renewNode{cert: cert, priv: priv, wg: wg}
}

func renewRequest(n *renewNode, nonce string, ts time.Time) *pki.RenewalRequest {
	ext, _ := pki.ParseExtensions(n.cert.Extensions)
	req := &pki.RenewalRequest{
		NodeID:          ext.NodeID,
		CurrentCertHash: pki.CertFingerprint(n.cert),
		Certificate:     string(pki.CertificateToPEM(n.cert)),
		Nonce:           nonce,
		Timestamp:       ts.Unix(),
	}
	req.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(n.priv, pki.RenewalSigningInput(req)))
	return req
}

func postRenew(t *testing.T, srv *EnrollmentServer, req *pki.RenewalRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(req)
	rec := httptest.NewRecorder()
	srv.handleRenew(rec, httptest.NewRequest(http.MethodPost, "/renew", bytes.NewReader(body)))
	return rec
}

func TestRenewIssuesFreshCertificate(t *testing.T) {
	ts := newTestSetup(t, 1)
	node := enrollForRenew(t, ts, "node-a", time.Hour)

	rec := postRenew(t, ts.server, renewRequest(node, "n1", time.Now()))
	if rec.Code != http.StatusOK {
		t.Fatalf("renew: got %d; body: %s", rec.Code, rec.Body.String())
	}
	var resp pki.RenewalResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(resp.Certificate))
	newCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := pki.NewVerifier(ts.ca.RootCert, ts.ca.MeshID).VerifyCertificate(newCert)
	if err != nil {
		t.Fatalf("renewed certificate does not verify: %v", err)
	}
	if peer.NodeID != "node-a" || peer.WireGuardPubKey != node.wg || len(peer.Roles) != 1 || peer.Roles[0] != "operator" {
		t.Errorf("renewed certificate changed identity: %+v", peer)
	}
	if !newCert.PublicKey.(ed25519.PublicKey).Equal(node.priv.Public()) {
		t.Error("renewed certificate is for a different key")
	}
	if !newCert.NotAfter.After(node.cert.NotAfter) {
		t.Errorf("renewed certificate does not outlive the old one: %s vs %s", newCert.NotAfter, node.cert.NotAfter)
	}
	if len(newCert.IPAddresses) != 1 || !newCert.IPAddresses[0].Equal(net.ParseIP("10.100.0.7")) {
		t.Errorf("mesh IP not preserved: %v", newCert.IPAddresses)
	}
}

func TestRenewAcceptsRecentlyExpiredCertificate(t *testing.T) {
	ts := newTestSetup(t, 1)
	node := enrollForRenew(t, ts, "node-a", time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	if time.Now().Before(node.cert.NotAfter) {
		t.Fatal("test certificate has not expired")
	}
	if rec := postRenew(t, ts.server, renewRequest(node, "n1", time.Now())); rec.Code != http.StatusOK {
		t.Fatalf("a certificate expired within the grace period was refused: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRenewRefusals(t *testing.T) {
	ts := newTestSetup(t, 1)
	node := enrollForRenew(t, ts, "node-a", time.Hour)

	t.Run("replay", func(t *testing.T) {
		req := renewRequest(node, "once", time.Now())
		if rec := postRenew(t, ts.server, req); rec.Code != http.StatusOK {
			t.Fatalf("first use: %d", rec.Code)
		}
		if rec := postRenew(t, ts.server, req); rec.Code != http.StatusForbidden {
			t.Errorf("replayed request: got %d, want 403", rec.Code)
		}
	})

	t.Run("stale timestamp", func(t *testing.T) {
		if rec := postRenew(t, ts.server, renewRequest(node, "old", time.Now().Add(-time.Hour))); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403", rec.Code)
		}
	})

	t.Run("signed by another key", func(t *testing.T) {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		forged := *node
		forged.priv = other
		if rec := postRenew(t, ts.server, renewRequest(&forged, "forged", time.Now())); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403", rec.Code)
		}
	})

	t.Run("tampered after signing", func(t *testing.T) {
		req := renewRequest(node, "tamper", time.Now())
		req.Nonce = "different"
		if rec := postRenew(t, ts.server, req); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403", rec.Code)
		}
	})

	t.Run("certificate from another CA", func(t *testing.T) {
		other := newTestSetup(t, 1)
		foreign := enrollForRenew(t, other, "node-a", time.Hour)
		if rec := postRenew(t, ts.server, renewRequest(foreign, "foreign", time.Now())); rec.Code != http.StatusForbidden {
			t.Errorf("got %d, want 403", rec.Code)
		}
	})

	t.Run("removed from the mesh", func(t *testing.T) {
		ts.adminConfig.Peers = nil
		if rec := postRenew(t, ts.server, renewRequest(node, "gone", time.Now())); rec.Code != http.StatusForbidden {
			t.Errorf("a node removed from the peer list renewed its certificate: %d", rec.Code)
		}
	})

	t.Run("re-enrolled under a new key", func(t *testing.T) {
		ts.adminConfig.Peers = []config.PeerConfig{{NodeID: "node-a", PublicKey: "bmV3LWtleQ=="}}
		if rec := postRenew(t, ts.server, renewRequest(node, "superseded", time.Now())); rec.Code != http.StatusForbidden {
			t.Errorf("the superseded certificate was renewed: %d", rec.Code)
		}
	})
}

// The real renewal client against the real handler.
func TestRenewalServiceEndToEnd(t *testing.T) {
	ts := newTestSetup(t, 1)
	node := enrollForRenew(t, ts, "node-a", time.Hour)

	mux := http.NewServeMux()
	mux.HandleFunc("/renew", ts.server.handleRenew)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	verifier := pki.NewVerifier(ts.ca.RootCert, ts.ca.MeshID)
	cfg := pki.DefaultRenewalConfig()
	cfg.AdminEndpoint = srv.URL
	cfg.RenewalThreshold = 2 * time.Hour // the 1h certificate is already inside it
	cfg.Verify = func(c *x509.Certificate) error {
		_, err := verifier.VerifyCertificate(c)
		return err
	}

	rs := pki.NewRenewalService(cfg, node.cert, node.priv, string(pki.CertificateToPEM(node.cert)))
	renewed := make(chan *x509.Certificate, 1)
	failed := make(chan error, 1)
	rs.SetCallbacks(func(c *x509.Certificate, _ string) { renewed <- c }, func(err error) { failed <- err })
	rs.Start()
	defer rs.Stop()

	select {
	case c := <-renewed:
		if !c.NotAfter.After(node.cert.NotAfter) {
			t.Error("client installed a certificate that does not outlive the old one")
		}
	case err := <-failed:
		t.Fatalf("renewal failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("renewal did not complete")
	}
}

// Removing a node takes it off the peer list, frees its address, produces a
// revocation the CA signed, tells the daemon, and stops it renewing.
func TestRemovePeer(t *testing.T) {
	ts := newTestSetup(t, 1)
	node := enrollForRenew(t, ts, "node-a", time.Hour)
	ts.adminConfig.IPAllocator.Allocated["node-a"] = "10.100.0.7"
	wg := base64.StdEncoding.EncodeToString(node.wg[:])

	var gotPeer config.PeerConfig
	var gotRev config.Revocation
	ts.server.onRemove = func(p config.PeerConfig, r config.Revocation) { gotPeer, gotRev = p, r }

	if !ts.server.IsMember("node-a", wg) {
		t.Fatal("node-a should be a member before removal")
	}
	if err := ts.server.RemovePeer("node-a"); err != nil {
		t.Fatal(err)
	}
	if ts.server.IsMember("node-a", wg) || len(ts.server.Peers()) != 0 {
		t.Error("node-a is still on the peer list")
	}
	if _, ok := ts.adminConfig.IPAllocator.Allocated["node-a"]; ok {
		t.Error("node-a's mesh IP was not released")
	}
	if gotPeer.NodeID != "node-a" || gotRev.NodeID != "node-a" {
		t.Fatalf("OnRemove got %+v / %+v", gotPeer, gotRev)
	}
	sig, _ := base64.StdEncoding.DecodeString(gotRev.Signature)
	caPub := ts.ca.RootCert.PublicKey.(ed25519.PublicKey)
	if !pki.VerifyRevocation(caPub, ts.ca.MeshID, "node-a", gotRev.Before, sig) {
		t.Error("revocation is not signed by the CA")
	}
	if pki.VerifyRevocation(caPub, ts.ca.MeshID, "node-b", gotRev.Before, sig) ||
		pki.VerifyRevocation(caPub, ts.ca.MeshID, "node-a", gotRev.Before+3600, sig) {
		t.Error("revocation signature also verifies for a different node or time")
	}
	// Its own certificate, issued before the removal, is covered.
	if pki.IssuedAt(node.cert).After(time.Unix(gotRev.Before, 0)) {
		t.Error("the removed node's certificate postdates the revocation")
	}
	if revs := ts.server.Revocations(); len(revs) != 1 {
		t.Errorf("Revocations() = %d entries, want 1", len(revs))
	}

	if rec := postRenew(t, ts.server, renewRequest(node, "after-removal", time.Now())); rec.Code != http.StatusForbidden {
		t.Errorf("removed node renewed its certificate: %d", rec.Code)
	}
	if err := ts.server.RemovePeer("node-a"); err == nil {
		t.Error("removing a node twice succeeded")
	}
}

func TestRemovePeerSaveFailureChangesNothing(t *testing.T) {
	ts := newTestSetup(t, 1)
	enrollForRenew(t, ts, "node-a", time.Hour)
	ts.server.saveConfig = func(*config.AdminConfig) error { return errors.New("disk full") }
	called := false
	ts.server.onRemove = func(config.PeerConfig, config.Revocation) { called = true }

	if err := ts.server.RemovePeer("node-a"); err == nil {
		t.Fatal("expected an error when the removal cannot be saved")
	}
	if len(ts.server.Peers()) != 1 || len(ts.adminConfig.Revocations) != 0 || called {
		t.Errorf("failed removal left state changed: peers=%d revocations=%d notified=%v",
			len(ts.server.Peers()), len(ts.adminConfig.Revocations), called)
	}
}
