package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"time"

	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/gossip"
	"github.com/ghostwire/ghostwire/internal/pki"
)

// meshVerifier builds a certificate verifier from the mesh CA in the config.
func meshVerifier(cfg *config.MeshConfig) (*pki.Verifier, *x509.Certificate, error) {
	block, _ := pem.Decode([]byte(cfg.CACertChain))
	if block == nil {
		return nil, nil, fmt.Errorf("config has no CA certificate")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	idBytes, err := hex.DecodeString(cfg.MeshID)
	if err != nil || len(idBytes) != 32 {
		return nil, nil, fmt.Errorf("config has an invalid mesh ID")
	}
	var meshID [32]byte
	copy(meshID[:], idBytes)
	return pki.NewVerifier(caCert, meshID), caCert, nil
}

// certForGossip converts a PEM certificate to the base64 DER form carried in
// gossip member records. It returns "" if the PEM cannot be decoded.
func certForGossip(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}

// memberVerifier returns the gossip.Config.VerifyMember callback: a member
// record is accepted only if its certificate was issued by the mesh CA and
// names exactly the node ID, WireGuard key, mesh IP and roles the record
// claims.
func memberVerifier(v *pki.Verifier, revs *revocationStore, isMember func(nodeID, wgKey string) bool) func(*gossip.Member) (time.Time, error) {
	return func(m *gossip.Member) (time.Time, error) {
		der, err := base64.StdEncoding.DecodeString(m.Certificate)
		if err != nil {
			return time.Time{}, fmt.Errorf("decode certificate: %w", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse certificate: %w", err)
		}
		peer, err := v.VerifyIdentity(cert)
		if err != nil {
			return time.Time{}, err
		}

		if peer.NodeID != m.NodeID {
			return time.Time{}, fmt.Errorf("certificate is for node %q, record claims %q", peer.NodeID, m.NodeID)
		}
		var zero [32]byte
		if peer.WireGuardPubKey == zero ||
			base64.StdEncoding.EncodeToString(peer.WireGuardPubKey[:]) != m.PublicKey {
			return time.Time{}, fmt.Errorf("certificate does not bind the record's WireGuard key")
		}
		if len(cert.IPAddresses) != 1 {
			return time.Time{}, fmt.Errorf("certificate does not name exactly one mesh IP")
		}
		certIP, ok := netip.AddrFromSlice(cert.IPAddresses[0])
		if !ok || certIP.Unmap() != m.MeshIP.Unmap() {
			return time.Time{}, fmt.Errorf("certificate does not bind the record's mesh IP")
		}
		if !sameRoleSet(peer.Roles, m.Roles) {
			return time.Time{}, fmt.Errorf("certificate roles %v do not match the record's %v", peer.Roles, m.Roles)
		}
		// Removed from the mesh: the CA has voided certificates this old.
		if revs != nil && revs.revoked(m.NodeID, pki.IssuedAt(cert)) {
			return time.Time{}, fmt.Errorf("certificate for %q has been revoked", m.NodeID)
		}
		// The admin has the authoritative list: a valid certificate is not
		// enough if the node is no longer on it.
		if isMember != nil && !isMember(m.NodeID, m.PublicKey) {
			return time.Time{}, fmt.Errorf("%q is not an enrolled node", m.NodeID)
		}
		return cert.NotBefore, nil
	}
}

func sameRoleSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// meshPinnedClient returns an HTTP client for talking to the admin's
// enrollment server: its TLS certificate must chain to the mesh CA. The name
// is not checked, because the server is reached by mesh IP while its
// certificate names the host's underlay address.
func meshPinnedClient(caCert *x509.Certificate, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			// nil uses the host network; a userspace-mode daemon passes its
			// in-process mesh dialer.
			DialContext: dial,
			TLSClientConfig: &tls.Config{
				MinVersion:             tls.VersionTLS13,
				InsecureSkipVerify:     true, // chain is verified by VerifyConnection below
				SessionTicketsDisabled: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return fmt.Errorf("server presented no certificate")
					}
					inter := x509.NewCertPool()
					for _, c := range cs.PeerCertificates[1:] {
						inter.AddCert(c)
					}
					_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
						Roots:         roots,
						Intermediates: inter,
						KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					})
					return err
				},
			},
		},
	}
}

// adminRenewalURL returns the URL of the admin's enrollment server as reached
// through the tunnel: the admin peer's mesh IP and the mesh-wide enrollment
// port. It returns "" if the config names no admin peer.
func adminRenewalURL(cfg *config.MeshConfig) string {
	port := "443"
	if _, p, err := net.SplitHostPort(cfg.Transport.HTTPS.ListenAddr); err == nil && p != "" {
		port = p
	}
	for _, peer := range cfg.Peers {
		for _, role := range peer.Roles {
			if role == "admin" && peer.MeshIP != "" {
				return "https://" + net.JoinHostPort(peer.MeshIP, port)
			}
		}
	}
	return ""
}
