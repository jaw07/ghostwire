// Package https holds the knock that authenticates an HTTPS-mimic transport
// connection: the client builds it, the server checks it. The connection
// itself (TLS, the WebSocket upgrade, framing) lives in internal/tunnel.
package https

import (
	"fmt"
	"net/http"
	"net/url"
)

// Transport pairs a knock generator (for outgoing connections) with a
// validator (for incoming ones).
type Transport struct {
	cfg            *Config
	knockGenerator *KnockGenerator
	knockValidator *KnockValidator
}

// New creates the knock generator and validator for a node.
func New(cfg *Config) (*Transport, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Transport{
		cfg:            cfg,
		knockGenerator: NewKnockGenerator(cfg.MeshSecret, cfg.KnockWindow),
		knockValidator: NewKnockValidator(cfg.MeshSecret, cfg.KnockWindow),
	}, nil
}

// ServerName returns the configured server name (SNI)
func (t *Transport) ServerName() string {
	return t.cfg.ServerName
}

// GenerateKnock creates a knock sequence using the local public key
func (t *Transport) GenerateKnock() *KnockSequence {
	return t.knockGenerator.Generate(t.cfg.LocalPublicKey)
}

// ValidateKnock validates a raw HTTP request as a knock sequence.
// Returns the peer's public key if valid, nil otherwise.
func (t *Transport) ValidateKnock(data []byte) []byte {
	if session := t.ValidateKnockSession(data); session != nil {
		return session.PeerKey
	}
	return nil
}

// ValidateKnockSession validates a raw HTTP request as a knock and returns the
// session it establishes (peer key, frame length mask, WebSocket key), or nil.
func (t *Transport) ValidateKnockSession(data []byte) *KnockSession {
	req, err := parseHTTPRequest(data)
	if err != nil {
		return nil
	}
	return t.knockValidator.ValidateSession(req)
}

// AddPeer adds a peer's public key for knock validation
func (t *Transport) AddPeer(pubKey []byte) {
	t.knockValidator.AddKnownClient(pubKey)
}

// RemovePeer removes a peer's public key
func (t *Transport) RemovePeer(pubKey []byte) {
	t.knockValidator.RemoveKnownClient(pubKey)
}

// parseHTTPRequest is a simplified HTTP request parser
func parseHTTPRequest(data []byte) (*http.Request, error) {
	// This is a simplified parser - a full implementation would use bufio.Reader
	// For now, create a minimal request object
	req := &http.Request{
		Header: make(http.Header),
	}

	// Parse first line
	lines := splitLines(data)
	if len(lines) < 1 {
		return nil, fmt.Errorf("invalid request")
	}

	// Parse request line
	parts := splitSpaces(lines[0])
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid request line")
	}
	req.Method = string(parts[0])

	// Parse URL. A malformed request target (e.g. "%" or an invalid escape)
	// makes url.Parse return an error and a nil URL; rejecting here prevents a
	// nil-pointer deref of req.URL.Path downstream in knock validation, which
	// an attacker could otherwise trigger to crash the daemon.
	urlStr := string(parts[1])
	parsedURL, err := url.Parse(urlStr)
	if err != nil || parsedURL == nil {
		return nil, fmt.Errorf("invalid request target")
	}
	req.URL = parsedURL

	// Parse headers
	for i := 1; i < len(lines); i++ {
		if len(lines[i]) == 0 {
			break
		}
		colonIdx := -1
		for j, b := range lines[i] {
			if b == ':' {
				colonIdx = j
				break
			}
		}
		if colonIdx > 0 {
			key := string(lines[i][:colonIdx])
			value := string(lines[i][colonIdx+1:])
			// Trim leading space from value
			if len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
			req.Header.Set(key, value)
		}
	}

	return req, nil
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			end := i
			if end > start && data[end-1] == '\r' {
				end--
			}
			lines = append(lines, data[start:end])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

func splitSpaces(data []byte) [][]byte {
	var parts [][]byte
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == ' ' {
			if i > start {
				parts = append(parts, data[start:i])
			}
			start = i + 1
		}
	}
	if start < len(data) {
		parts = append(parts, data[start:])
	}
	return parts
}
