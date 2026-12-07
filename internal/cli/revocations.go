package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"sync"
	"time"

	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/pki"
)

// revocationStore holds the CA-signed revocations this node has accepted.
type revocationStore struct {
	caPub  ed25519.PublicKey
	meshID [32]byte

	mu     sync.RWMutex
	before map[string]int64 // node ID -> certificates issued at or before this are void
}

func newRevocationStore(caPub ed25519.PublicKey, meshID [32]byte) *revocationStore {
	return &revocationStore{caPub: caPub, meshID: meshID, before: make(map[string]int64)}
}

// add records a revocation if its signature is the mesh CA's. It reports
// whether the revocation was valid and new (or extends an earlier one).
func (s *revocationStore) add(r config.Revocation) bool {
	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil || r.NodeID == "" || !pki.VerifyRevocation(s.caPub, s.meshID, r.NodeID, r.Before, sig) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.before[r.NodeID]; ok && cur >= r.Before {
		return false
	}
	s.before[r.NodeID] = r.Before
	return true
}

// revoked reports whether a certificate for nodeID issued at the given time
// has been revoked.
func (s *revocationStore) revoked(nodeID string, issued time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	before, ok := s.before[nodeID]
	return ok && !issued.After(time.Unix(before, 0))
}
