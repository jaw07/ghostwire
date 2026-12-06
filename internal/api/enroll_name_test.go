package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/token"
)

// enrollAs posts an enrollment request for nodeName and returns the recorder
// plus the WireGuard key that was submitted.
func enrollAs(t *testing.T, srv *EnrollmentServer, tokenStr, nodeName string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgKey [32]byte
	if _, err := rand.Read(wgKey[:]); err != nil {
		t.Fatal(err)
	}
	wg := base64.StdEncoding.EncodeToString(wgKey[:])
	body, err := json.Marshal(EnrollmentRequest{
		Token:     tokenStr,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		NodeName:  nodeName,
		WGPubKey:  wg,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.handleEnroll(rec, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body)))
	return rec, wg
}

// addToken mints a token (optionally bound to a suggested name) and records it
// in the admin config so the server will honor it.
func addToken(t *testing.T, ts *testSetup, name string, maxUses int) string {
	t.Helper()
	gen := token.NewGenerator(ts.ca.RootKey(), ts.ca.MeshID)
	tokenStr, tok, err := gen.Generate(&token.GeneratorOptions{
		Roles:         []string{"operator"},
		Expiry:        10 * time.Minute,
		MaxUses:       maxUses,
		SuggestedName: name,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts.adminConfig.EnrollmentTokens = append(ts.adminConfig.EnrollmentTokens, config.StoredToken{
		TokenID:   hex.EncodeToString(tok.ID[:]),
		ExpiresAt: tok.NotAfter,
		MaxUses:   maxUses,
	})
	return tokenStr
}

func usedCount(ts *testSetup) int {
	return ts.adminConfig.EnrollmentTokens[0].UsedCount
}

func TestHandleEnroll_RejectsAdminNodeName(t *testing.T) {
	ts := newTestSetup(t, 5)
	rec, _ := enrollAs(t, ts.server, ts.tokenStr, "admin-node")
	if rec.Code != http.StatusConflict {
		t.Fatalf("enrolling as the admin node: got %d, want 409; body: %s", rec.Code, rec.Body.String())
	}
	if n := usedCount(ts); n != 0 {
		t.Errorf("rejected enrollment consumed a token use (UsedCount=%d)", n)
	}
	if len(ts.adminConfig.Peers) != 0 {
		t.Errorf("rejected enrollment added a peer: %+v", ts.adminConfig.Peers)
	}

	// Even a token minted for the admin's name must not re-issue it.
	rec, _ = enrollAs(t, ts.server, addToken(t, ts, "admin-node", 1), "admin-node")
	if rec.Code != http.StatusConflict {
		t.Fatalf("named token for the admin node: got %d, want 409", rec.Code)
	}
}

func TestHandleEnroll_RejectsExistingPeerName(t *testing.T) {
	ts := newTestSetup(t, 5)
	rec, firstWG := enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("first enrollment: got %d; body: %s", rec.Code, rec.Body.String())
	}

	rec, _ = enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("second enrollment under the same name: got %d, want 409; body: %s", rec.Code, rec.Body.String())
	}
	if n := usedCount(ts); n != 1 {
		t.Errorf("UsedCount = %d, want 1", n)
	}
	if len(ts.adminConfig.Peers) != 1 || ts.adminConfig.Peers[0].PublicKey != firstWG {
		t.Errorf("existing peer was altered: %+v", ts.adminConfig.Peers)
	}
}

func TestHandleEnroll_NamedTokenReenrollsPeer(t *testing.T) {
	ts := newTestSetup(t, 5)
	rec, _ := enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("first enrollment: got %d", rec.Code)
	}
	var first EnrollmentResponse
	if err := json.NewDecoder(rec.Body).Decode(&first); err != nil {
		t.Fatal(err)
	}

	rec, newWG := enrollAs(t, ts.server, addToken(t, ts, "node-a", 1), "node-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("re-enrollment with a token issued for the name: got %d; body: %s", rec.Code, rec.Body.String())
	}
	var second EnrollmentResponse
	if err := json.NewDecoder(rec.Body).Decode(&second); err != nil {
		t.Fatal(err)
	}
	if second.AssignedIP != first.AssignedIP {
		t.Errorf("re-enrolled node changed IP: %s -> %s", first.AssignedIP, second.AssignedIP)
	}
	if len(ts.adminConfig.Peers) != 1 {
		t.Fatalf("want exactly one peer entry for node-a, got %d", len(ts.adminConfig.Peers))
	}
	if ts.adminConfig.Peers[0].PublicKey != newWG {
		t.Errorf("peer entry was not updated to the new WireGuard key")
	}
}

func TestHandleEnroll_RejectsInvalidNodeName(t *testing.T) {
	ts := newTestSetup(t, 5)
	for _, name := range []string{
		"has space", "new\nline", "esc\x1b[31m", "slash/name", "<script>",
		"0123456789012345678901234567890123456789012345678901234567890123", // 64 chars
	} {
		rec, _ := enrollAs(t, ts.server, ts.tokenStr, name)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("name %q: got %d, want 400", name, rec.Code)
		}
	}
	if n := usedCount(ts); n != 0 {
		t.Errorf("invalid names consumed token uses (UsedCount=%d)", n)
	}
}

func TestHandleEnroll_SaveFailureRollsBack(t *testing.T) {
	ts := newTestSetup(t, 1)
	fail := true
	ts.server.saveConfig = func(*config.AdminConfig) error {
		if fail {
			return errors.New("disk full")
		}
		return nil
	}

	rec, _ := enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d, want 500", rec.Code)
	}
	if n := usedCount(ts); n != 0 {
		t.Errorf("failed enrollment consumed the token (UsedCount=%d)", n)
	}
	if len(ts.adminConfig.Peers) != 0 {
		t.Errorf("failed enrollment left a peer behind: %+v", ts.adminConfig.Peers)
	}
	if _, ok := ts.adminConfig.IPAllocator.Allocated["node-a"]; ok {
		t.Errorf("failed enrollment left an IP allocation behind")
	}
	if got := ts.adminConfig.IPAllocator.NextIP; got != "10.100.0.2" {
		t.Errorf("NextIP = %s, want 10.100.0.2", got)
	}

	// The single-use token must still work once persistence recovers.
	fail = false
	rec, _ = enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("retry after save recovered: got %d; body: %s", rec.Code, rec.Body.String())
	}
}

// In direct mode the admin advertises the mesh-wide WireGuard UDP port (with
// an empty host for the joiner to fill in), not the HTTPS transport listener.
func TestAdminEndpointsDirectTransport(t *testing.T) {
	ts := newTestSetup(t, 1)
	ts.adminConfig.Transport.Active = "direct"
	ts.adminConfig.Transport.Direct.ListenPort = 51999
	if got := ts.server.getAdminEndpoints(); len(got) != 1 || got[0] != ":51999" {
		t.Errorf("direct: endpoints = %v, want [:51999]", got)
	}
	ts.adminConfig.Transport.Active = "https-mimic"
	if got := ts.server.getAdminEndpoints(); len(got) != 1 || got[0] != "0.0.0.0:8444" {
		t.Errorf("https-mimic: endpoints = %v, want [0.0.0.0:8444]", got)
	}
}

// The daemon is told about a node the moment it enrolls (so it can admit the
// node to the tunnel without waiting for gossip), and only when enrollment
// actually succeeded.
func TestOnEnrollCalledForSuccessfulEnrollmentOnly(t *testing.T) {
	ts := newTestSetup(t, 5)
	var got []config.PeerConfig
	ts.server.onEnroll = func(p config.PeerConfig) { got = append(got, p) }

	rec, wg := enrollAs(t, ts.server, ts.tokenStr, "node-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll: %d", rec.Code)
	}
	if len(got) != 1 || got[0].NodeID != "node-a" || got[0].PublicKey != wg || got[0].MeshIP == "" {
		t.Fatalf("OnEnroll got %+v", got)
	}

	// Refused (name taken) and invalid attempts must not announce anything.
	enrollAs(t, ts.server, ts.tokenStr, "node-a")
	enrollAs(t, ts.server, ts.tokenStr, "bad name")
	enrollAs(t, ts.server, "not-a-token", "node-b")
	if len(got) != 1 {
		t.Fatalf("OnEnroll was called for a failed enrollment: %+v", got[1:])
	}
}
