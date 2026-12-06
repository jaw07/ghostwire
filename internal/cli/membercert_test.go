package cli

import (
	"encoding/base64"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ghostwire/ghostwire/internal/api"
	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/gossip"
	"github.com/ghostwire/ghostwire/internal/keys"
	"github.com/ghostwire/ghostwire/internal/pki"
)

func TestMemberVerifier(t *testing.T) {
	ca, _, err := pki.NewCertificateAuthority(pki.DefaultCAConfig("m"))
	if err != nil {
		t.Fatal(err)
	}
	kp, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := ca.IssueCertificate(&pki.NodeCertRequest{
		NodeID: "node-a", Roles: []string{pki.RoleOperator}, PublicKey: kp.Ed25519PublicKey,
		WireGuardPubKey: kp.X25519PublicKey, MeshIP: net.ParseIP("10.100.0.5"),
	})
	if err != nil {
		t.Fatal(err)
	}
	certB64 := base64.StdEncoding.EncodeToString(cert.Raw)
	wg := base64.StdEncoding.EncodeToString(kp.X25519PublicKey[:])
	verify := memberVerifier(pki.NewVerifier(ca.RootCert, ca.MeshID))

	good := func() *gossip.Member {
		return &gossip.Member{NodeID: "node-a", PublicKey: wg, MeshIP: netip.MustParseAddr("10.100.0.5"),
			Roles: []string{pki.RoleOperator}, Certificate: certB64}
	}
	issued, err := verify(good())
	if err != nil {
		t.Fatalf("matching record rejected: %v", err)
	}
	if !issued.Equal(cert.NotBefore) {
		t.Errorf("issued = %s, want the certificate's NotBefore %s", issued, cert.NotBefore)
	}

	otherKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := map[string]func(*gossip.Member){
		"different node ID":       func(m *gossip.Member) { m.NodeID = "node-b" },
		"different WireGuard key": func(m *gossip.Member) { m.PublicKey = otherKey },
		"different mesh IP":       func(m *gossip.Member) { m.MeshIP = netip.MustParseAddr("10.100.0.1") },
		"escalated role":          func(m *gossip.Member) { m.Roles = []string{pki.RoleAdmin} },
		"extra role":              func(m *gossip.Member) { m.Roles = []string{pki.RoleOperator, pki.RoleAdmin} },
		"garbage certificate":     func(m *gossip.Member) { m.Certificate = "bm90IGEgY2VydA==" },
		"no certificate":          func(m *gossip.Member) { m.Certificate = "" },
	}
	for name, mutate := range cases {
		m := good()
		mutate(m)
		if _, err := verify(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// A certificate from a different mesh's CA.
	otherCA, _, _ := pki.NewCertificateAuthority(pki.DefaultCAConfig("other"))
	foreign, _, _ := otherCA.IssueCertificate(&pki.NodeCertRequest{
		NodeID: "node-a", Roles: []string{pki.RoleOperator}, PublicKey: kp.Ed25519PublicKey,
		WireGuardPubKey: kp.X25519PublicKey, MeshIP: net.ParseIP("10.100.0.5"),
	})
	m := good()
	m.Certificate = base64.StdEncoding.EncodeToString(foreign.Raw)
	if _, err := verify(m); err == nil {
		t.Error("certificate from another CA accepted")
	}
}

// The admin's certificate lives 24 hours and only the admin can renew it.
func TestReissueAdminCert(t *testing.T) {
	dir := t.TempDir()
	const pass = "correct horse battery staple"
	if err := initializeMesh("m", dir, "10.42.0.0/16", "admin-1", "", ":8443", "", "direct", 51820, pass); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewLoader(dir).LoadAdminConfig(pass)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.LoadCertificateAuthority([]byte(cfg.CACertChain), []byte(cfg.CAPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	before := cfg.NodeCertificate

	// Plenty of life left: nothing to do.
	if changed, err := api.ReissueAdminCert(ca, cfg, time.Hour); err != nil || changed {
		t.Fatalf("fresh certificate: changed=%v err=%v", changed, err)
	}
	// Inside the threshold: reissued, same identity, verifies against the CA.
	changed, err := api.ReissueAdminCert(ca, cfg, 48*time.Hour)
	if err != nil || !changed || cfg.NodeCertificate == before {
		t.Fatalf("expiring certificate: changed=%v err=%v", changed, err)
	}
	verifier, _, err := meshVerifier(&cfg.MeshConfig)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, newCert := parseCertPEM(t, before), parseCertPEM(t, cfg.NodeCertificate)
	oldPeer, err := verifier.VerifyCertificate(oldCert)
	if err != nil {
		t.Fatal(err)
	}
	newPeer, err := verifier.VerifyCertificate(newCert)
	if err != nil {
		t.Fatalf("reissued certificate does not verify: %v", err)
	}
	if newPeer.NodeID != oldPeer.NodeID || newPeer.WireGuardPubKey != oldPeer.WireGuardPubKey ||
		!sameRoleSet(newPeer.Roles, oldPeer.Roles) || !newCert.IPAddresses[0].Equal(oldCert.IPAddresses[0]) {
		t.Errorf("reissued certificate changed identity: %+v vs %+v", newPeer, oldPeer)
	}
}
