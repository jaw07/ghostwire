// Package config manages GHOSTWIRE configuration including encrypted storage.
package config

import (
	"net"
	"strconv"
	"time"
)

// MeshConfig is the main configuration structure for a GHOSTWIRE node
type MeshConfig struct {
	// Version of the config format
	Version int `yaml:"version"`

	// Mesh identification
	MeshName string `yaml:"mesh_name"`
	MeshID   string `yaml:"mesh_id"` // Hex-encoded SHA-256 of root CA public key

	// Node identity
	NodeID      string   `yaml:"node_id"`
	Roles       []string `yaml:"roles"`
	Compartment string   `yaml:"compartment,omitempty"`

	// PKI material (PEM-encoded)
	NodePrivateKey  string `yaml:"node_private_key"` // Ed25519 seed in PEM
	NodeCertificate string `yaml:"node_certificate"` // X.509 certificate
	CACertChain     string `yaml:"ca_cert_chain"`    // CA certificate chain

	// Network configuration
	MeshSubnet string `yaml:"mesh_subnet"` // e.g., "10.gw.0.0/16"
	AssignedIP string `yaml:"assigned_ip"` // e.g., "10.gw.0.5"

	// Bootstrap peers
	Peers []PeerConfig `yaml:"peers"`

	// Obfuscation settings
	Transport TransportConfig `yaml:"transport"`

	// Certificate renewal settings
	CertRenewalThreshold time.Duration `yaml:"cert_renewal_threshold"`

	// Operational security
	Canary CanaryConfig `yaml:"canary,omitempty"`

	// Mesh secret for knock authentication (base64-encoded)
	MeshSecret string `yaml:"mesh_secret"`
}

// PeerConfig describes a known peer in the mesh
type PeerConfig struct {
	NodeID    string   `yaml:"node_id"`
	PublicKey string   `yaml:"public_key"` // Base64 X25519 WireGuard key
	MeshIP    string   `yaml:"mesh_ip"`    // Peer's mesh IP address
	Endpoints []string `yaml:"endpoints"`  // host:port addresses
	Roles     []string `yaml:"roles"`
}

// TransportConfig configures the obfuscation transport
type TransportConfig struct {
	// Active transport type: "https-mimic", "quic", "direct"
	Active string `yaml:"active"`

	// HTTPS mimic transport settings
	HTTPS HTTPSTransportConfig `yaml:"https,omitempty"`

	// QUIC transport settings
	QUIC QUICTransportConfig `yaml:"quic,omitempty"`

	// Direct (no obfuscation) settings
	Direct DirectTransportConfig `yaml:"direct,omitempty"`
}

// HTTPSTransportConfig configures the HTTPS mimic transport
type HTTPSTransportConfig struct {
	// Domain to use for TLS SNI
	ServerName string `yaml:"server_name"`

	// Path to cover site files (for serving to probes)
	CoverSitePath string `yaml:"cover_site_path,omitempty"`

	// TLS certificate and key paths (optional, uses embedded if not set)
	CertFile string `yaml:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty"`

	// Browser fingerprint profile: "chrome", "firefox", "safari", "auto"
	Fingerprint string `yaml:"fingerprint"`

	// Listen address for enrollment/API server mode
	ListenAddr string `yaml:"listen_addr,omitempty"`

	// Listen address for WireGuard transport connections (separate from enrollment)
	TransportListenAddr string `yaml:"transport_listen_addr,omitempty"`

	// AdvertiseEndpoint is the host:port that enrolling nodes should dial to
	// reach this node's WireGuard transport. Set this when the transport is
	// reached via a different address than the local listen address — e.g.
	// behind a Cloudflare tunnel ("gwt.example.com:443") or a NAT. When empty,
	// peers fall back to the admin host + transport port.
	AdvertiseEndpoint string `yaml:"advertise_endpoint,omitempty"`

	// HostHeader is the HTTP Host sent in the transport's WebSocket upgrade.
	// It defaults to ServerName. Setting it to something different from
	// ServerName is domain fronting: the TLS SNI (ServerName) names the front
	// domain the network sees, while the Host header names the real service
	// the CDN routes to.
	HostHeader string `yaml:"host_header,omitempty"`

	// Obfuscate enables an additional padding-mimicry layer on the transport
	// (frames are padded to common HTTPS sizes). It is OFF by default and must
	// be set identically on ALL nodes in the mesh — a mismatch breaks the
	// tunnel framing between peers. Only size-mimicry is applied; timing jitter
	// and decoy traffic are intentionally not used here, as they add latency
	// and waste bandwidth on a live tunnel.
	Obfuscate bool `yaml:"obfuscate,omitempty"`
}

// QUICTransportConfig configures the QUIC transport
type QUICTransportConfig struct {
	Enabled bool `yaml:"enabled"`
}

// DirectTransportConfig configures direct UDP transport (no obfuscation)
type DirectTransportConfig struct {
	Enabled    bool `yaml:"enabled"`
	ListenPort int  `yaml:"listen_port,omitempty"`
	// FEC, for the udp-obfs transport: send one parity packet after every
	// FEC data packets (1-32), so a single lost packet per group is repaired
	// without retransmission. 1 sends every packet twice; 0 disables it.
	FEC        int    `yaml:"fec,omitempty"`
	ListenAddr string `yaml:"listen_addr,omitempty"`
}

// Default ports. Every node in a mesh shares one transport config, so peers
// can derive each other's tunnel endpoint from an underlay address plus the
// mesh-wide port.
const (
	// DefaultDirectPort is the WireGuard UDP port used by the direct
	// (peer-to-peer) transport when none is configured.
	DefaultDirectPort = 51820
	// DefaultHTTPSTransportPort is the TCP port of the HTTPS transport
	// listener when TransportListenAddr is unset.
	DefaultHTTPSTransportPort = 8444
)

// UsesDirectUDP reports whether peers are reached over plain WireGuard UDP
// (peer-to-peer, lowest latency) rather than the HTTPS-mimic TCP transport.
func (t TransportConfig) UsesDirectUDP() bool {
	switch t.Active {
	case "https-mimic", "https", "quic":
		return false
	default: // "direct", "hybrid", "" and anything the tunnel treats as direct
		return true
	}
}

// DirectPort returns the mesh-wide WireGuard UDP port.
func (t TransportConfig) DirectPort() int {
	if t.Direct.ListenPort > 0 {
		return t.Direct.ListenPort
	}
	return DefaultDirectPort
}

// PeerPort returns the port on which a peer's tunnel endpoint is reached for
// the active transport: the WireGuard UDP port for direct/hybrid, otherwise
// the HTTPS transport listener port.
func (t TransportConfig) PeerPort() string {
	if t.UsesDirectUDP() {
		return strconv.Itoa(t.DirectPort())
	}
	if addr := t.HTTPS.TransportListenAddr; addr != "" {
		if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
			return p
		}
	}
	return strconv.Itoa(DefaultHTTPSTransportPort)
}

// CanaryConfig configures the dead man's switch feature
type CanaryConfig struct {
	Enabled         bool          `yaml:"enabled"`
	CheckInInterval time.Duration `yaml:"check_in_interval"`
	MissedThreshold int           `yaml:"missed_threshold"`
}

// DefaultConfig returns a configuration with sensible defaults
func DefaultConfig() *MeshConfig {
	return &MeshConfig{
		Version:              1,
		CertRenewalThreshold: 6 * time.Hour,
		Transport: TransportConfig{
			Active: "https-mimic",
			HTTPS: HTTPSTransportConfig{
				Fingerprint: "auto",
			},
			Direct: DirectTransportConfig{
				Enabled: true,
			},
		},
		Canary: CanaryConfig{
			Enabled:         false,
			CheckInInterval: 6 * time.Hour,
			MissedThreshold: 3,
		},
	}
}

// AdminConfig holds configuration specific to admin nodes (for mesh initialization)
type AdminConfig struct {
	MeshConfig `yaml:",inline"`

	// CA private key (only on admin nodes)
	CAPrivateKey string `yaml:"ca_private_key,omitempty"`

	// IP allocation state
	IPAllocator IPAllocatorState `yaml:"ip_allocator"`

	// Active enrollment tokens
	EnrollmentTokens []StoredToken `yaml:"enrollment_tokens,omitempty"`

	// Revocations of removed nodes' certificates, signed by the CA.
	Revocations []Revocation `yaml:"revocations,omitempty"`
}

// Revocation voids every certificate issued to NodeID at or before Before
// (Unix seconds). Signature is the mesh CA's, base64.
type Revocation struct {
	NodeID    string `yaml:"node_id" json:"node_id"`
	Before    int64  `yaml:"before" json:"before"`
	Signature string `yaml:"signature" json:"signature"`
}

// IPAllocatorState tracks IP address allocation within the mesh
type IPAllocatorState struct {
	Subnet    string            `yaml:"subnet"`    // e.g., "10.100.0.0/16"
	Allocated map[string]string `yaml:"allocated"` // node_id -> IP
	NextIP    string            `yaml:"next_ip"`   // Next IP to allocate
}

// StoredToken represents an enrollment token stored in admin config
type StoredToken struct {
	TokenID   string    `yaml:"token_id"`
	CreatedAt time.Time `yaml:"created_at"`
	ExpiresAt time.Time `yaml:"expires_at"`
	Roles     []string  `yaml:"roles"`
	MaxUses   int       `yaml:"max_uses"`
	UsedCount int       `yaml:"used_count"`
}
