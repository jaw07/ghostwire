// Package api provides the GHOSTWIRE enrollment and management API.
package api

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/pki"
	"github.com/ghostwire/ghostwire/internal/token"
)

// CertValidity is the lifetime of the node certificates this server issues at
// enrollment and renewal, and of the admin's own. See GHOSTWIRE_CERT_VALIDITY.
var CertValidity = 24 * time.Hour

// maxEnrollBodyBytes caps the enrollment request body to bound memory use from
// a malicious or buggy client.
const maxEnrollBodyBytes = 64 * 1024

// EnrollmentServer handles node enrollment requests
type EnrollmentServer struct {
	ca          *pki.CertificateAuthority
	adminConfig *config.AdminConfig
	configMu    sync.RWMutex
	meshSecret  []byte
	saveConfig  func(*config.AdminConfig) error
	onEnroll    func(config.PeerConfig)
	onRemove    func(config.PeerConfig, config.Revocation)

	limiter *enrollLimiter

	// Renewal replay cache: nonces of accepted renewal requests.
	renewMu     sync.Mutex
	renewNonces map[string]time.Time

	server   *http.Server
	listener net.Listener
}

// enrollLimiter is a small fixed-window per-source-IP rate limiter that throttles
// enrollment attempts (token brute-force / Ed25519-verify CPU DoS / peer-table
// growth) without an external dependency.
type enrollLimiter struct {
	mu     sync.Mutex
	counts map[string]*ipWindow
	max    int
	window time.Duration
}

type ipWindow struct {
	count int
	start time.Time
}

func newEnrollLimiter(max int, window time.Duration) *enrollLimiter {
	return &enrollLimiter{counts: make(map[string]*ipWindow), max: max, window: window}
}

// allow reports whether a request from ip is permitted at time now.
func (l *enrollLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Bound memory: if the table grows pathologically (many distinct source
	// IPs), drop it and start fresh rather than leak.
	if len(l.counts) > 10000 {
		l.counts = make(map[string]*ipWindow)
	}

	w := l.counts[ip]
	if w == nil || now.Sub(w.start) > l.window {
		l.counts[ip] = &ipWindow{count: 1, start: now}
		return true
	}
	if w.count >= l.max {
		return false
	}
	w.count++
	return true
}

// EnrollmentRequest is sent by joining nodes
type EnrollmentRequest struct {
	Token     string `json:"token"`      // Enrollment token
	PublicKey string `json:"public_key"` // Base64 Ed25519 public key
	NodeName  string `json:"node_name"`  // Requested node name
	WGPubKey  string `json:"wg_pub_key"` // Base64 X25519 WireGuard public key
}

// EnrollmentResponse is returned to joining nodes
type EnrollmentResponse struct {
	NodeID          string                 `json:"node_id"`
	Certificate     string                 `json:"certificate"`    // PEM-encoded node certificate
	CACertificate   string                 `json:"ca_certificate"` // PEM-encoded CA certificate
	MeshName        string                 `json:"mesh_name"`
	MeshID          string                 `json:"mesh_id"`
	MeshSubnet      string                 `json:"mesh_subnet"`
	AssignedIP      string                 `json:"assigned_ip"`
	MeshSecret      string                 `json:"mesh_secret"` // Base64 mesh secret for knock auth
	Roles           []string               `json:"roles"`
	Peers           []config.PeerConfig    `json:"peers"`
	TransportConfig config.TransportConfig `json:"transport"`
}

// ErrorResponse is returned on errors
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// ServerConfig holds configuration for the enrollment server
type ServerConfig struct {
	ListenAddr  string
	TLSCert     tls.Certificate
	AdminConfig *config.AdminConfig
	CA          *pki.CertificateAuthority
	MeshSecret  []byte
	SaveConfig  func(*config.AdminConfig) error

	// OnEnroll is called after a node has been enrolled (or re-enrolled) and
	// the config saved. The daemon uses it to admit the node to the tunnel
	// immediately, rather than waiting to hear about it through gossip —
	// which the node cannot reach us with until it has a tunnel if this
	// admin is only reachable over the HTTPS transport.
	OnEnroll func(config.PeerConfig)

	// OnRemove is called after a node has been removed from the mesh, with
	// the revocation of its certificates, so the daemon can drop it from the
	// tunnel at once and tell the rest of the mesh.
	OnRemove func(config.PeerConfig, config.Revocation)
}

// NewEnrollmentServer creates a new enrollment server
func NewEnrollmentServer(cfg *ServerConfig) (*EnrollmentServer, error) {
	s := &EnrollmentServer{
		ca:          cfg.CA,
		adminConfig: cfg.AdminConfig,
		meshSecret:  cfg.MeshSecret,
		saveConfig:  cfg.SaveConfig,
		onEnroll:    cfg.OnEnroll,
		onRemove:    cfg.OnRemove,
		// Allow up to 10 enrollment attempts per minute from a single source IP.
		limiter: newEnrollLimiter(10, time.Minute),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/enroll", s.handleEnroll)
	mux.HandleFunc("/renew", s.handleRenew)
	mux.HandleFunc("/health", s.handleHealth)

	// TLS 1.3 required. Client certificates are not required for enrollment
	// since new nodes don't have certificates yet (enrollment is how they get one).
	// The enrollment token serves as the authorization gate. The mesh_secret is
	// transmitted over this TLS channel — this is acceptable because:
	// 1. Tokens are one-time use and time-limited
	// 2. TLS 1.3 provides forward secrecy
	// 3. The enrollment endpoint should only be exposed during node provisioning
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cfg.TLSCert},
		MinVersion:   tls.VersionTLS13,
	}

	s.server = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return s, nil
}

// Start starts the enrollment server
func (s *EnrollmentServer) Start() error {
	ln, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	s.listener = ln

	tlsListener := tls.NewListener(ln, s.server.TLSConfig)
	return s.server.Serve(tlsListener)
}

// ServeOn serves the enrollment API on an additional listener, with the same
// TLS configuration. A daemon in userspace mode uses it to make the API
// reachable on its mesh address, which the host listener is not part of.
func (s *EnrollmentServer) ServeOn(ln net.Listener) error {
	return s.server.Serve(tls.NewListener(ln, s.server.TLSConfig))
}

// Stop gracefully stops the enrollment server
func (s *EnrollmentServer) Stop() error {
	if s.server != nil {
		return s.server.Close()
	}
	return nil
}

// Addr returns the server's listen address
func (s *EnrollmentServer) Addr() string {
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.server.Addr
}

func (s *EnrollmentServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *EnrollmentServer) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}

	// Per-source-IP rate limit to blunt token brute-force and CPU/peer-table DoS.
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}
	if s.limiter != nil && !s.limiter.allow(clientIP, time.Now()) {
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many enrollment attempts")
		return
	}

	// Bound the request body before decoding.
	r.Body = http.MaxBytesReader(w, r.Body, maxEnrollBodyBytes)

	var req EnrollmentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON")
		return
	}

	// Validate token
	s.configMu.RLock()
	meshID := s.ca.MeshID
	s.configMu.RUnlock()

	validator := token.NewValidator(s.getCAPublicKey(), meshID)
	tok, err := validator.Validate(req.Token)
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "invalid_token", err.Error())
		return
	}

	// Decode public keys before taking the lock
	pubKeyBytes, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
		s.writeError(w, http.StatusBadRequest, "invalid_public_key", "Invalid Ed25519 public key")
		return
	}

	wgPubKeyBytes, err := base64.StdEncoding.DecodeString(req.WGPubKey)
	if err != nil || len(wgPubKeyBytes) != 32 {
		s.writeError(w, http.StatusBadRequest, "invalid_wg_key", "Invalid WireGuard public key")
		return
	}

	// Determine and validate the node name before touching any state. The name
	// is client-controlled and ends up in the certificate, the admin config,
	// peer lists and terminal output.
	nodeName := req.NodeName
	if nodeName == "" && tok.SuggestedName != "" {
		nodeName = tok.SuggestedName
	}
	if nodeName == "" {
		nodeName = fmt.Sprintf("node-%s", hex.EncodeToString(tok.ID[:4]))
	}
	if !validNodeName(nodeName) {
		s.writeError(w, http.StatusBadRequest, "invalid_node_name",
			"Node name must be 1-63 characters of letters, digits, '.', '_' or '-'")
		return
	}

	// Check and update token usage under lock
	s.configMu.Lock()

	var stored *config.StoredToken
	for i := range s.adminConfig.EnrollmentTokens {
		if s.adminConfig.EnrollmentTokens[i].TokenID == hex.EncodeToString(tok.ID[:]) {
			stored = &s.adminConfig.EnrollmentTokens[i]
			break
		}
	}
	if stored == nil {
		s.configMu.Unlock()
		s.writeError(w, http.StatusUnauthorized, "token_not_found", "Token not found in admin config")
		return
	}
	if stored.MaxUses > 0 && stored.UsedCount >= stored.MaxUses {
		s.configMu.Unlock()
		s.writeError(w, http.StatusUnauthorized, "token_exhausted", "Token usage limit reached")
		return
	}

	// A node name identifies a mesh identity: allocateIP hands an existing name
	// its existing address back. Without this check any token holder could
	// request another node's name (including the admin's) and be issued a
	// certificate for that node's ID and mesh IP. The admin's own name is never
	// re-issuable; an existing peer's name is re-issuable only with a token the
	// admin minted for exactly that name (the re-enrollment path after a
	// certificate has expired).
	existingPeer := -1
	for i := range s.adminConfig.Peers {
		if s.adminConfig.Peers[i].NodeID == nodeName {
			existingPeer = i
			break
		}
	}
	_, nameAllocated := s.adminConfig.IPAllocator.Allocated[nodeName]
	if nodeName == s.adminConfig.NodeID ||
		((existingPeer >= 0 || nameAllocated) && tok.SuggestedName != nodeName) {
		s.configMu.Unlock()
		s.writeError(w, http.StatusConflict, "node_name_taken",
			"Node name is already in use; choose another name or ask the admin for a token issued for this name")
		return
	}

	stored.UsedCount++

	// Everything below mutates the in-memory admin config. If a later step
	// fails the enrollment is refused, so undo those mutations: otherwise a
	// failed attempt would burn a token use and leave a peer/IP behind for a
	// node that never received a certificate.
	prevPeers := append([]config.PeerConfig(nil), s.adminConfig.Peers...)
	prevNextIP := s.adminConfig.IPAllocator.NextIP
	rollback := func() {
		stored.UsedCount--
		s.adminConfig.Peers = prevPeers
		s.adminConfig.IPAllocator.NextIP = prevNextIP
		if !nameAllocated {
			delete(s.adminConfig.IPAllocator.Allocated, nodeName)
		}
	}

	// Allocate IP address
	assignedIP, err := s.allocateIP(nodeName)
	if err != nil {
		rollback()
		s.configMu.Unlock()
		s.writeError(w, http.StatusInternalServerError, "ip_allocation_failed", err.Error())
		return
	}

	// Issue certificate
	var wgPubKey [32]byte
	copy(wgPubKey[:], wgPubKeyBytes)

	meshIP := net.ParseIP(assignedIP)
	certReq := &pki.NodeCertRequest{
		NodeID:          nodeName,
		Roles:           tok.AllowedRoles,
		Compartment:     tok.Compartment,
		PublicKey:       ed25519.PublicKey(pubKeyBytes),
		WireGuardPubKey: wgPubKey,
		MeshIP:          meshIP,
		Validity:        CertValidity,
	}

	cert, _, err := s.ca.IssueCertificate(certReq)
	if err != nil {
		rollback()
		s.configMu.Unlock()
		s.writeError(w, http.StatusInternalServerError, "cert_issue_failed", err.Error())
		return
	}

	// Add new node as a peer in admin config
	newPeer := config.PeerConfig{
		NodeID:    nodeName,
		PublicKey: req.WGPubKey,
		MeshIP:    assignedIP,
		Endpoints: []string{}, // New node doesn't have known endpoints yet
		Roles:     tok.AllowedRoles,
	}
	if existingPeer >= 0 {
		// Re-enrollment: replace the old entry (new WireGuard key) rather than
		// leaving two peers claiming the same node ID and mesh IP.
		s.adminConfig.Peers[existingPeer] = newPeer
	} else {
		s.adminConfig.Peers = append(s.adminConfig.Peers, newPeer)
	}

	// Build peer list for the new node (include admin and other peers)
	peers := s.buildPeerList(nodeName)

	// Build the response while still holding the lock so the admin-config reads
	// are consistent with the peer/IP we just allocated. Reading these fields
	// after unlocking (the old behavior) raced with concurrent enrollments
	// mutating the same struct.
	resp := &EnrollmentResponse{
		NodeID:          nodeName,
		Certificate:     string(pki.CertificateToPEM(cert)),
		CACertificate:   s.adminConfig.CACertChain,
		MeshName:        s.adminConfig.MeshName,
		MeshID:          s.adminConfig.MeshID,
		MeshSubnet:      s.adminConfig.MeshSubnet,
		AssignedIP:      assignedIP,
		MeshSecret:      s.adminConfig.MeshSecret,
		Roles:           tok.AllowedRoles,
		Peers:           peers,
		TransportConfig: s.adminConfig.Transport,
	}

	// Persist the updated admin config (including the incremented token
	// UsedCount) while still holding the lock. Enrollment is infrequent, so
	// serializing the save under the lock is an acceptable trade for
	// eliminating the pointer-copy race. We fail closed: if the token-use
	// increment cannot be persisted, the token would be reusable after a
	// restart, so we refuse the enrollment rather than issue silently.
	var saveErr error
	if s.saveConfig != nil {
		saveErr = s.saveConfig(s.adminConfig)
	}
	if saveErr != nil {
		rollback()
	}
	s.configMu.Unlock()

	if saveErr != nil {
		s.writeError(w, http.StatusInternalServerError, "persist_failed",
			fmt.Sprintf("could not persist enrollment state: %v", saveErr))
		return
	}

	if s.onEnroll != nil {
		s.onEnroll(newPeer)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// validNodeName reports whether name is acceptable as a node ID: 1-63
// characters drawn from letters, digits, '.', '_' and '-'.
func validNodeName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// Peers returns the nodes enrolled in the mesh.
func (s *EnrollmentServer) Peers() []config.PeerConfig {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return append([]config.PeerConfig(nil), s.adminConfig.Peers...)
}

// IsMember reports whether a node is currently enrolled under the given
// WireGuard key (base64).
func (s *EnrollmentServer) IsMember(nodeID, wgKey string) bool {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	for _, p := range s.adminConfig.Peers {
		if p.NodeID == nodeID && p.PublicKey == wgKey {
			return true
		}
	}
	return false
}

// Revocations returns the current revocations, dropping any old enough that
// the certificates they cover can no longer be accepted anywhere.
func (s *EnrollmentServer) Revocations() []config.Revocation {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	cutoff := time.Now().Add(-(CertValidity + pki.ExpiryGrace + time.Hour)).Unix()
	kept := s.adminConfig.Revocations[:0:0]
	for _, r := range s.adminConfig.Revocations {
		if r.Before >= cutoff {
			kept = append(kept, r)
		}
	}
	s.adminConfig.Revocations = kept
	return append([]config.Revocation(nil), kept...)
}

// RemovePeer removes a node from the mesh: it is deleted from the peer list,
// its mesh IP is released, and its certificates are revoked. From then on the
// node cannot renew, this admin stops accepting it, and every node that hears
// the revocation (the admin gossips it) drops it too.
func (s *EnrollmentServer) RemovePeer(nodeID string) error {
	s.configMu.Lock()
	idx := -1
	for i := range s.adminConfig.Peers {
		if s.adminConfig.Peers[i].NodeID == nodeID {
			idx = i
			break
		}
	}
	if idx < 0 {
		s.configMu.Unlock()
		return fmt.Errorf("no enrolled node named %q", nodeID)
	}
	removed := s.adminConfig.Peers[idx]
	prevPeers := append([]config.PeerConfig(nil), s.adminConfig.Peers...)
	prevIP, hadIP := s.adminConfig.IPAllocator.Allocated[nodeID]

	s.adminConfig.Peers = append(s.adminConfig.Peers[:idx:idx], s.adminConfig.Peers[idx+1:]...)
	delete(s.adminConfig.IPAllocator.Allocated, nodeID)

	before := time.Now().Unix()
	rev := config.Revocation{
		NodeID:    nodeID,
		Before:    before,
		Signature: base64.StdEncoding.EncodeToString(pki.SignRevocation(s.ca.RootKey(), s.ca.MeshID, nodeID, before)),
	}
	prevRevs := append([]config.Revocation(nil), s.adminConfig.Revocations...)
	s.adminConfig.Revocations = append(s.adminConfig.Revocations, rev)

	var saveErr error
	if s.saveConfig != nil {
		saveErr = s.saveConfig(s.adminConfig)
	}
	if saveErr != nil {
		s.adminConfig.Peers = prevPeers
		s.adminConfig.Revocations = prevRevs
		if hadIP {
			s.adminConfig.IPAllocator.Allocated[nodeID] = prevIP
		}
	}
	s.configMu.Unlock()

	if saveErr != nil {
		return fmt.Errorf("persist removal: %w", saveErr)
	}
	if s.onRemove != nil {
		s.onRemove(removed, rev)
	}
	return nil
}

// ReissueAdminCert gives the admin node a fresh certificate when its current
// one is missing, expired, or within threshold of expiring. The admin holds
// the CA, so it renews itself; nothing else does, and without this an admin
// node could not start a day after `init`. It reports whether adminConfig was
// changed (the caller persists it).
func ReissueAdminCert(ca *pki.CertificateAuthority, adminConfig *config.AdminConfig, threshold time.Duration) (bool, error) {
	block, _ := pem.Decode([]byte(adminConfig.NodeCertificate))
	if block == nil {
		return false, fmt.Errorf("admin config has no node certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, fmt.Errorf("parse admin certificate: %w", err)
	}
	if time.Until(cert.NotAfter) > threshold {
		return false, nil
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return false, fmt.Errorf("admin certificate does not use an Ed25519 key")
	}
	ext, err := pki.ParseExtensions(cert.Extensions)
	if err != nil {
		return false, fmt.Errorf("parse admin certificate extensions: %w", err)
	}
	var meshIP net.IP
	if len(cert.IPAddresses) > 0 {
		meshIP = cert.IPAddresses[0]
	}
	newCert, _, err := ca.IssueCertificate(&pki.NodeCertRequest{
		NodeID:          ext.NodeID,
		Roles:           ext.Roles,
		AllowedNetworks: ext.AllowedNetworks,
		Compartment:     ext.Compartment,
		PublicKey:       pub,
		WireGuardPubKey: ext.WireGuardPubKey,
		MeshIP:          meshIP,
		Validity:        CertValidity,
	})
	if err != nil {
		return false, fmt.Errorf("reissue admin certificate: %w", err)
	}
	adminConfig.NodeCertificate = string(pki.CertificateToPEM(newCert))
	return true, nil
}

// RenewAdminCert reissues the running admin's certificate if it is within
// threshold of expiry and persists the config. It returns the new certificate
// PEM, or "" if nothing changed.
func (s *EnrollmentServer) RenewAdminCert(threshold time.Duration) (string, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	changed, err := ReissueAdminCert(s.ca, s.adminConfig, threshold)
	if err != nil || !changed {
		return "", err
	}
	if s.saveConfig != nil {
		if err := s.saveConfig(s.adminConfig); err != nil {
			return "", fmt.Errorf("persist renewed admin certificate: %w", err)
		}
	}
	return s.adminConfig.NodeCertificate, nil
}

// renewalSkew is how far a renewal request's timestamp may be from ours.
const renewalSkew = 5 * time.Minute

// handleRenew re-issues a node's certificate. The request carries the
// certificate being renewed and is signed with its key, so the server needs no
// per-node state: it checks that the certificate was issued by this CA
// (expired by no more than pki.ExpiryGrace), that the signature is fresh and
// unreplayed, and that the node is still a member of the mesh with the same
// WireGuard key. That last check is what makes removal stick: a node dropped
// from the admin's peer list, or re-enrolled under a new key, cannot renew its
// old certificate.
func (s *EnrollmentServer) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}
	if s.limiter != nil && !s.limiter.allow(clientIP, time.Now()) {
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxEnrollBodyBytes)
	var req pki.RenewalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "Invalid JSON")
		return
	}

	block, _ := pem.Decode([]byte(req.Certificate))
	if block == nil {
		s.writeError(w, http.StatusBadRequest, "invalid_certificate", "Missing or invalid certificate")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_certificate", "Missing or invalid certificate")
		return
	}

	// Issued by this CA, for this mesh, and not expired beyond the grace.
	peer, err := pki.NewVerifier(s.ca.RootCert, s.ca.MeshID).VerifyIdentity(cert)
	if err != nil {
		s.writeError(w, http.StatusForbidden, "certificate_rejected", "Certificate is not valid for renewal")
		return
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		s.writeError(w, http.StatusForbidden, "certificate_rejected", "Certificate is not valid for renewal")
		return
	}

	// Fresh and signed by the certificate's own key.
	now := time.Now()
	if d := now.Sub(time.Unix(req.Timestamp, 0)); d > renewalSkew || d < -renewalSkew {
		s.writeError(w, http.StatusForbidden, "stale_request", "Request timestamp is outside the allowed window")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || req.Nonce == "" || len(req.Nonce) > 64 ||
		req.NodeID != peer.NodeID || req.CurrentCertHash != pki.CertFingerprint(cert) ||
		!ed25519.Verify(pub, pki.RenewalSigningInput(&req), sig) {
		s.writeError(w, http.StatusForbidden, "bad_signature", "Request signature is not valid")
		return
	}

	// Replay: recorded only after the signature checks out, so an
	// unauthenticated caller cannot fill the cache.
	s.renewMu.Lock()
	if s.renewNonces == nil {
		s.renewNonces = make(map[string]time.Time)
	}
	for n, exp := range s.renewNonces {
		if now.After(exp) {
			delete(s.renewNonces, n)
		}
	}
	nonceKey := peer.NodeID + "\x00" + req.Nonce
	_, replayed := s.renewNonces[nonceKey]
	if !replayed {
		s.renewNonces[nonceKey] = now.Add(2 * renewalSkew)
	}
	s.renewMu.Unlock()
	if replayed {
		s.writeError(w, http.StatusForbidden, "replayed_request", "Request was already used")
		return
	}

	// Still a member, under the same WireGuard key.
	wgKey := base64.StdEncoding.EncodeToString(peer.WireGuardPubKey[:])
	s.configMu.RLock()
	member := false
	for _, p := range s.adminConfig.Peers {
		if p.NodeID == peer.NodeID && p.PublicKey == wgKey {
			member = true
			break
		}
	}
	s.configMu.RUnlock()
	if !member {
		s.writeError(w, http.StatusForbidden, "not_a_member", "Node is not a current member of this mesh")
		return
	}

	var meshIP net.IP
	if len(cert.IPAddresses) > 0 {
		meshIP = cert.IPAddresses[0]
	}
	newCert, _, err := s.ca.IssueCertificate(&pki.NodeCertRequest{
		NodeID:          peer.NodeID,
		Roles:           peer.Roles,
		AllowedNetworks: peer.AllowedNetworks,
		Compartment:     peer.Compartment,
		PublicKey:       pub,
		WireGuardPubKey: peer.WireGuardPubKey,
		MeshIP:          meshIP,
		Validity:        CertValidity,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "cert_issue_failed", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(&pki.RenewalResponse{
		Certificate: string(pki.CertificateToPEM(newCert)),
		ExpiresAt:   newCert.NotAfter.Unix(),
	})
}

// CreateToken generates a new enrollment token against the live, in-memory
// admin config. Because the running enrollment server shares this same config,
// the token is honored immediately — no daemon restart and no second scrypt
// decrypt of the on-disk config (the prior out-of-band `enroll create` flow
// required both). The updated config is persisted via saveConfig.
func (s *EnrollmentServer) CreateToken(roles []string, expires time.Duration, maxUses int, nodeName string) (string, error) {
	if len(roles) == 0 {
		roles = []string{"operator"}
	}

	generator := token.NewGenerator(s.ca.RootKey(), s.ca.MeshID)
	tokenStr, tok, err := generator.Generate(&token.GeneratorOptions{
		Roles:         roles,
		Expiry:        expires,
		MaxUses:       maxUses,
		SuggestedName: nodeName,
	})
	if err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}

	s.configMu.Lock()
	s.adminConfig.EnrollmentTokens = append(s.adminConfig.EnrollmentTokens, config.StoredToken{
		TokenID:   hex.EncodeToString(tok.ID[:]),
		CreatedAt: time.Now(),
		ExpiresAt: tok.NotAfter,
		Roles:     roles,
		MaxUses:   maxUses,
		UsedCount: 0,
	})
	var saveErr error
	if s.saveConfig != nil {
		saveErr = s.saveConfig(s.adminConfig)
	}
	s.configMu.Unlock()

	if saveErr != nil {
		return "", fmt.Errorf("persist token: %w", saveErr)
	}
	return tokenStr, nil
}

func (s *EnrollmentServer) getCAPublicKey() ed25519.PublicKey {
	// Extract public key from CA certificate
	return s.ca.RootCert.PublicKey.(ed25519.PublicKey)
}

func (s *EnrollmentServer) allocateIP(nodeID string) (string, error) {
	alloc := &s.adminConfig.IPAllocator

	// Check if already allocated
	if ip, exists := alloc.Allocated[nodeID]; exists {
		return ip, nil
	}
	if alloc.Allocated == nil {
		alloc.Allocated = make(map[string]string)
	}

	// Bound allocation to the mesh subnet so we never hand out an address
	// outside the overlay (the old code only ever incremented the low octets
	// with no boundary check, eventually bleeding past the subnet).
	_, subnet, err := net.ParseCIDR(s.adminConfig.MeshSubnet)
	if err != nil {
		return "", fmt.Errorf("invalid mesh subnet %q: %w", s.adminConfig.MeshSubnet, err)
	}

	// Set of addresses already in use, to avoid collisions.
	used := make(map[string]bool, len(alloc.Allocated)+1)
	for _, ip := range alloc.Allocated {
		used[ip] = true
	}
	if s.adminConfig.AssignedIP != "" {
		used[s.adminConfig.AssignedIP] = true
	}

	candidate := net.ParseIP(alloc.NextIP).To4()
	if candidate == nil {
		return "", fmt.Errorf("invalid next IP: %s", alloc.NextIP)
	}
	candidate = append(net.IP(nil), candidate...) // work on a copy

	// Scan forward for the next free, in-subnet, non-reserved address. On
	// reaching the end of the subnet, wrap to its start once: addresses
	// released by removed nodes sit behind NextIP and would otherwise never
	// be handed out again.
	wrapped := false
	start := append(net.IP(nil), candidate...)
	for {
		if !subnet.Contains(candidate) {
			if wrapped {
				return "", fmt.Errorf("IP pool exhausted for subnet %s", subnet.String())
			}
			wrapped = true
			candidate = append(net.IP(nil), subnet.IP.Mask(subnet.Mask).To4()...)
		}
		if wrapped && candidate.Equal(start) {
			return "", fmt.Errorf("IP pool exhausted for subnet %s", subnet.String())
		}
		ipStr := candidate.String()
		if !isReservedIP(candidate, subnet) && !used[ipStr] {
			alloc.Allocated[nodeID] = ipStr
			next := append(net.IP(nil), candidate...)
			incIP(next)
			alloc.NextIP = next.String()
			return ipStr, nil
		}
		incIP(candidate)
	}
}

// isReservedIP reports whether ip is the subnet's network or broadcast address.
func isReservedIP(ip net.IP, subnet *net.IPNet) bool {
	ip4 := ip.To4()
	network := subnet.IP.Mask(subnet.Mask).To4()
	if ip4 == nil || network == nil {
		return false
	}
	if ip4.Equal(network) {
		return true // network address
	}
	broadcast := make(net.IP, len(network))
	for i := range network {
		broadcast[i] = network[i] | ^subnet.Mask[i]
	}
	return ip4.Equal(broadcast)
}

// incIP increments an IP address in place with carry across all octets.
func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func (s *EnrollmentServer) buildPeerList(excludeNodeID string) []config.PeerConfig {
	var peers []config.PeerConfig

	// Add admin node as a peer
	adminPeer := config.PeerConfig{
		NodeID:    s.adminConfig.NodeID,
		PublicKey: s.getAdminWGPubKey(),
		MeshIP:    s.adminConfig.AssignedIP,
		Endpoints: s.getAdminEndpoints(),
		Roles:     s.adminConfig.Roles,
	}
	peers = append(peers, adminPeer)

	// Add other peers
	for _, p := range s.adminConfig.Peers {
		if p.NodeID != excludeNodeID {
			peers = append(peers, p)
		}
	}

	return peers
}

func (s *EnrollmentServer) getAdminWGPubKey() string {
	// Extract WG public key from admin's certificate
	if s.adminConfig.NodeCertificate != "" {
		block, _ := pem.Decode([]byte(s.adminConfig.NodeCertificate))
		if block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				ext, err := pki.ParseExtensions(cert.Extensions)
				if err == nil {
					return base64.StdEncoding.EncodeToString(ext.WireGuardPubKey[:])
				}
			}
		}
	}
	return ""
}

func (s *EnrollmentServer) getAdminEndpoints() []string {
	// A configured advertise endpoint (e.g. a Cloudflare tunnel hostname) wins:
	// it is the address enrolling nodes can actually reach, which may differ
	// from the local listen address.
	if s.adminConfig.Transport.HTTPS.AdvertiseEndpoint != "" {
		return []string{s.adminConfig.Transport.HTTPS.AdvertiseEndpoint}
	}
	// udp-obfs/direct: peers reach the admin on the mesh-wide WireGuard UDP
	// port. The host is left empty; the joining node fills in the address it
	// enrolled through.
	if s.adminConfig.Transport.UsesDirectUDP() {
		return []string{":" + s.adminConfig.Transport.PeerPort()}
	}
	// Return the transport listener address (for WireGuard tunnel connections),
	// not the enrollment server address
	if s.adminConfig.Transport.HTTPS.TransportListenAddr != "" {
		return []string{s.adminConfig.Transport.HTTPS.TransportListenAddr}
	}
	// Fall back to enrollment listen addr if transport addr not configured
	if s.adminConfig.Transport.HTTPS.ListenAddr != "" {
		return []string{s.adminConfig.Transport.HTTPS.ListenAddr}
	}
	return []string{}
}

func (s *EnrollmentServer) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(&ErrorResponse{
		Error: message,
		Code:  code,
	})
}
