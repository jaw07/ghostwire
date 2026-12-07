package pki

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/binary"
	"time"
)

// Revocation.
//
// Removing a node from the admin's peer list stops it renewing, but its last
// certificate would otherwise keep working as proof of identity until it aged
// out. A revocation is a statement signed by the mesh CA: "certificates for
// this node issued at or before this time are void". The admin gossips its
// revocations; every node checks them when deciding whether to admit a member.
// Re-enrolling the node later issues a newer certificate, which is not
// covered.

// revocationInput is the byte string a revocation's signature covers.
func revocationInput(meshID [32]byte, nodeID string, before int64) []byte {
	b := make([]byte, 0, 64+len(nodeID))
	b = append(b, "ghostwire-revoke-v1"...)
	b = append(b, meshID[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(nodeID)))
	b = append(b, nodeID...)
	b = binary.BigEndian.AppendUint64(b, uint64(before))
	return b
}

// SignRevocation signs a revocation of nodeID's certificates issued at or
// before the given Unix time.
func SignRevocation(caKey ed25519.PrivateKey, meshID [32]byte, nodeID string, before int64) []byte {
	return ed25519.Sign(caKey, revocationInput(meshID, nodeID, before))
}

// VerifyRevocation checks a revocation's signature against the mesh CA.
func VerifyRevocation(caPub ed25519.PublicKey, meshID [32]byte, nodeID string, before int64, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(caPub, revocationInput(meshID, nodeID, before), sig)
}

// IssuedAt returns when a node certificate was actually issued. NotBefore is
// backdated to tolerate clock skew, so it is earlier than the issue time.
func IssuedAt(cert *x509.Certificate) time.Time {
	return cert.NotBefore.Add(clockSkewAllowance)
}
