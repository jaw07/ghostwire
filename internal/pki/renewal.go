package pki

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// RenewalConfig configures the certificate renewal service
type RenewalConfig struct {
	// RenewalThreshold is how long before expiry to renew
	RenewalThreshold time.Duration

	// CheckInterval is how often to check certificate status
	CheckInterval time.Duration

	// AdminEndpoint is the admin node URL for renewal requests
	AdminEndpoint string

	// MaxRetries is the maximum renewal attempts before giving up
	MaxRetries int

	// RetryBackoff is the initial backoff between retries
	RetryBackoff time.Duration

	// HTTPClient sends the renewal request. The admin's TLS certificate is
	// issued by the mesh CA, not a public one, so the caller supplies a
	// client that pins that CA. Nil falls back to the default client.
	HTTPClient *http.Client

	// Verify checks a certificate the admin returned before it is installed
	// (issued by the mesh CA, for this node, for this key). Nil skips the
	// check.
	Verify func(newCert *x509.Certificate) error
}

// DefaultRenewalConfig returns default renewal configuration
func DefaultRenewalConfig() *RenewalConfig {
	return &RenewalConfig{
		RenewalThreshold: 6 * time.Hour, // Renew when 6 hours left
		CheckInterval:    1 * time.Hour,
		MaxRetries:       5,
		RetryBackoff:     1 * time.Minute,
	}
}

// RenewalRequest is sent to request certificate renewal
type RenewalRequest struct {
	NodeID          string `json:"node_id"`
	CurrentCertHash string `json:"current_cert_hash"` // SHA-256 of current cert
	PublicKey       string `json:"public_key"`        // Base64 Ed25519 public key
	CSR             string `json:"csr,omitempty"`     // Optional CSR
	Certificate     string `json:"certificate"`       // PEM of the certificate being renewed
	Nonce           string `json:"nonce"`             // Random nonce for replay prevention
	Timestamp       int64  `json:"timestamp"`
	Signature       string `json:"signature"` // Signed with current key
}

// RenewalResponse is returned after successful renewal
type RenewalResponse struct {
	Certificate string `json:"certificate"` // New PEM-encoded certificate
	ExpiresAt   int64  `json:"expires_at"`
	CACertChain string `json:"ca_cert_chain,omitempty"` // If CA rotated
}

// RenewalService handles automatic certificate renewal
type RenewalService struct {
	cfg *RenewalConfig

	// Current certificate and key
	cert       *x509.Certificate
	privateKey ed25519.PrivateKey
	certPEM    string
	mu         sync.RWMutex

	// Callbacks
	onRenewal func(newCert *x509.Certificate, certPEM string)
	onFailure func(error)

	// Control
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewRenewalService creates a new renewal service
func NewRenewalService(cfg *RenewalConfig, cert *x509.Certificate, privateKey ed25519.PrivateKey, certPEM string) *RenewalService {
	if cfg == nil {
		cfg = DefaultRenewalConfig()
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &RenewalService{
		cfg:        cfg,
		cert:       cert,
		privateKey: privateKey,
		certPEM:    certPEM,
		ctx:        ctx,
		cancel:     cancel,
	}
}

// SetCallbacks sets the renewal callbacks
func (rs *RenewalService) SetCallbacks(onRenewal func(*x509.Certificate, string), onFailure func(error)) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.onRenewal = onRenewal
	rs.onFailure = onFailure
}

// Start begins the renewal service
func (rs *RenewalService) Start() {
	rs.wg.Add(1)
	go rs.renewalLoop()
}

// Stop halts the renewal service
func (rs *RenewalService) Stop() {
	rs.cancel()
	rs.wg.Wait()
}

// GetCertificate returns the current certificate
func (rs *RenewalService) GetCertificate() (*x509.Certificate, string) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.cert, rs.certPEM
}

// UpdateCertificate updates the current certificate (e.g., after initial enrollment)
func (rs *RenewalService) UpdateCertificate(cert *x509.Certificate, certPEM string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.cert = cert
	rs.certPEM = certPEM
}

// TimeUntilExpiry returns the time until certificate expiry
func (rs *RenewalService) TimeUntilExpiry() time.Duration {
	rs.mu.RLock()
	defer rs.mu.RUnlock()

	if rs.cert == nil {
		return 0
	}
	return time.Until(rs.cert.NotAfter)
}

// NeedsRenewal checks if the certificate needs renewal
func (rs *RenewalService) NeedsRenewal() bool {
	return rs.TimeUntilExpiry() < rs.cfg.RenewalThreshold
}

func (rs *RenewalService) renewalLoop() {
	defer rs.wg.Done()

	ticker := time.NewTicker(rs.cfg.CheckInterval)
	defer ticker.Stop()

	// Check immediately on start
	rs.checkAndRenew()

	for {
		select {
		case <-rs.ctx.Done():
			return
		case <-ticker.C:
			rs.checkAndRenew()
		}
	}
}

func (rs *RenewalService) checkAndRenew() {
	if !rs.NeedsRenewal() {
		return
	}

	// Attempt renewal with retries
	var lastErr error
	backoff := rs.cfg.RetryBackoff

	for attempt := 0; attempt < rs.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-rs.ctx.Done():
				return
			case <-time.After(backoff):
				backoff *= 2 // Exponential backoff
			}
		}

		err := rs.doRenewal()
		if err == nil {
			return // Success
		}
		lastErr = err
	}

	// All retries failed
	rs.mu.RLock()
	onFailure := rs.onFailure
	rs.mu.RUnlock()

	if onFailure != nil {
		onFailure(fmt.Errorf("renewal failed after %d attempts: %w", rs.cfg.MaxRetries, lastErr))
	}
}

func (rs *RenewalService) doRenewal() error {
	rs.mu.RLock()
	endpoint := rs.cfg.AdminEndpoint
	cert := rs.cert
	privateKey := rs.privateKey
	rs.mu.RUnlock()

	if endpoint == "" {
		return fmt.Errorf("no admin endpoint configured")
	}

	if cert == nil {
		return fmt.Errorf("no current certificate")
	}

	// Generate random nonce for replay prevention
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceBytes[:])

	// Build renewal request
	req := &RenewalRequest{
		NodeID:          extractNodeID(cert),
		CurrentCertHash: certFingerprint(cert),
		PublicKey:       base64.StdEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
		Certificate:     string(CertificateToPEM(cert)),
		Nonce:           nonce,
		Timestamp:       time.Now().Unix(),
	}

	// Sign the request (includes nonce)
	signature := ed25519.Sign(privateKey, RenewalSigningInput(req))
	req.Signature = base64.StdEncoding.EncodeToString(signature)

	// Send request
	reqBody, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}

	ctx, cancel := context.WithTimeout(rs.ctx, 30*time.Second)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/renew", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	client := rs.cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("renewal failed: status %d", resp.StatusCode)
	}

	// Parse response
	var renewResp RenewalResponse
	if err := json.NewDecoder(resp.Body).Decode(&renewResp); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	// Parse the new certificate
	block, _ := pem.Decode([]byte(renewResp.Certificate))
	if block == nil {
		return fmt.Errorf("invalid certificate PEM")
	}

	newCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}

	// Never install a certificate we cannot vouch for.
	if newPub, ok := newCert.PublicKey.(ed25519.PublicKey); !ok || !newPub.Equal(privateKey.Public()) {
		return fmt.Errorf("renewed certificate is for a different key")
	}
	if rs.cfg.Verify != nil {
		if err := rs.cfg.Verify(newCert); err != nil {
			return fmt.Errorf("renewed certificate rejected: %w", err)
		}
	}

	// Update certificate
	rs.mu.Lock()
	rs.cert = newCert
	rs.certPEM = renewResp.Certificate
	onRenewal := rs.onRenewal
	rs.mu.Unlock()

	// Notify callback
	if onRenewal != nil {
		onRenewal(newCert, renewResp.Certificate)
	}

	return nil
}

// RenewalSigningInput is the byte string a renewal request's signature
// covers. Client and server both build it from the request.
func RenewalSigningInput(req *RenewalRequest) []byte {
	return []byte(fmt.Sprintf("ghostwire-renew-v1:%s:%s:%s:%d", req.NodeID, req.CurrentCertHash, req.Nonce, req.Timestamp))
}

// CertFingerprint returns the hex SHA-256 of a certificate's DER encoding.
func CertFingerprint(cert *x509.Certificate) string {
	return certFingerprint(cert)
}

func extractNodeID(cert *x509.Certificate) string {
	// Extract node ID from certificate subject
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	return ""
}

func certFingerprint(cert *x509.Certificate) string {
	hash := sha256.Sum256(cert.Raw)
	return base64.StdEncoding.EncodeToString(hash[:])
}
