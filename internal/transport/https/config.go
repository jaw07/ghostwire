package https

import (
	"errors"
	"time"
)

const (
	// DefaultKnockWindow is the time window for knock validation
	DefaultKnockWindow = 30 * time.Second

	// DefaultTimeout is the connection timeout
	DefaultTimeout = 10 * time.Second
)

var (
	// ErrMissingServerName indicates no TLS server name was configured.
	ErrMissingServerName = errors.New("server name is required")
	// ErrInvalidMeshSecret indicates the mesh secret is not 32 bytes.
	ErrInvalidMeshSecret = errors.New("mesh secret must be 32 bytes")
)

// Config holds what the knock needs.
type Config struct {
	// Server name for TLS SNI (the cover domain)
	ServerName string

	// Mesh secret for knock authentication (32 bytes)
	MeshSecret []byte

	// Local node's WireGuard public key
	LocalPublicKey []byte

	// Knock authentication window
	KnockWindow time.Duration

	// Connection timeout
	Timeout time.Duration
}

// DefaultConfig returns a configuration with sensible defaults
func DefaultConfig() *Config {
	return &Config{
		KnockWindow: DefaultKnockWindow,
		Timeout:     DefaultTimeout,
	}
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if c.ServerName == "" {
		return ErrMissingServerName
	}
	if len(c.MeshSecret) != 32 {
		return ErrInvalidMeshSecret
	}
	return nil
}
