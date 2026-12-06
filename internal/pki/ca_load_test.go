package pki

import (
	"testing"
	"time"
)

func TestLoadCertificateAuthorityRejectsMismatchedKey(t *testing.T) {
	ca1, kp1, err := NewCertificateAuthority(DefaultCAConfig("one"))
	if err != nil {
		t.Fatal(err)
	}
	_, kp2, err := NewCertificateAuthority(DefaultCAConfig("two"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM := CertificateToPEM(ca1.RootCert)
	goodKey, _ := PrivateKeyToPEM(kp1.Ed25519PrivateKey)
	otherKey, _ := PrivateKeyToPEM(kp2.Ed25519PrivateKey)

	if _, err := LoadCertificateAuthority(certPEM, goodKey); err != nil {
		t.Fatalf("matching key rejected: %v", err)
	}
	if _, err := LoadCertificateAuthority(certPEM, otherKey); err == nil {
		t.Fatal("a private key from a different CA was accepted")
	}
}

func TestNodeCertificateIsBackdated(t *testing.T) {
	ca, _, err := NewCertificateAuthority(DefaultCAConfig("m"))
	if err != nil {
		t.Fatal(err)
	}
	_, kp, err := NewCertificateAuthority(DefaultCAConfig("n")) // just for a keypair
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := ca.IssueCertificate(&NodeCertRequest{
		NodeID: "node", Roles: []string{RoleOperator}, PublicKey: kp.Ed25519PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if skew := time.Since(cert.NotBefore); skew < 4*time.Minute {
		t.Errorf("NotBefore is only %s in the past; a slightly slow clock would reject the certificate", skew)
	}
}
