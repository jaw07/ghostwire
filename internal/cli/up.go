package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/ghostwire/ghostwire/internal/api"
	"github.com/ghostwire/ghostwire/internal/chat"
	"github.com/ghostwire/ghostwire/internal/config"
	"github.com/ghostwire/ghostwire/internal/daemon"
	"github.com/ghostwire/ghostwire/internal/forward"
	"github.com/ghostwire/ghostwire/internal/gossip"
	"github.com/ghostwire/ghostwire/internal/gui"
	"github.com/ghostwire/ghostwire/internal/keys"
	"github.com/ghostwire/ghostwire/internal/pki"
	"github.com/ghostwire/ghostwire/internal/policy"
	"github.com/ghostwire/ghostwire/internal/tunnel"
)

func newUpCmd() *cobra.Command {
	var (
		foreground  bool
		configDir   string
		advertiseIP string
		userspace   bool
		socksAddr   string
		exposes     []string
	)

	cmd := &cobra.Command{
		Use:   "up",
		Short: "Activate mesh interface and connect to peers",
		Long: `Start the GHOSTWIRE daemon, activate the mesh interface,
and establish connections to configured peers.

By default, the daemon runs in the background. Use --foreground
to run in the foreground (useful for systemd or containers).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if advertiseIP == "" {
				advertiseIP = os.Getenv("GHOSTWIRE_ADVERTISE_IP")
			}
			if advertiseIP != "" {
				if net.ParseIP(advertiseIP) == nil {
					return fmt.Errorf("invalid --advertise-ip %q: must be an IP address", advertiseIP)
				}
				advertiseIPOverride = advertiseIP
			}
			if os.Getenv("GHOSTWIRE_USERSPACE") == "1" {
				userspace = true
			}
			if !userspace && len(exposes) > 0 {
				return fmt.Errorf("--expose applies to --userspace mode (with a kernel TUN, mesh peers reach local services directly)")
			}
			for _, spec := range exposes {
				if _, _, _, err := tunnel.ParseExpose(spec); err != nil {
					return err
				}
			}
			upUserspace = userspaceOptions{enabled: userspace, socks: socksAddr, exposes: exposes}
			return startDaemon(configDir, foreground)
		},
	}

	cmd.Flags().BoolVarP(&foreground, "foreground", "f", false,
		"run in foreground (don't daemonize)")
	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	cmd.Flags().StringVar(&advertiseIP, "advertise-ip", "",
		"underlay IP other nodes should use to reach this node (default: auto-detect; env GHOSTWIRE_ADVERTISE_IP). "+
			"Set it on a VPS behind 1:1 NAT (public IP) or when the mesh runs over an overlay such as Cloudflare Mesh or a VPN (that overlay's IP)")

	cmd.Flags().BoolVar(&userspace, "userspace", false,
		"run the tunnel as an in-process network stack instead of a kernel TUN: needs no root, NET_ADMIN or /dev/net/tun (env GHOSTWIRE_USERSPACE=1). "+
			"The mesh is then reached through --socks and --expose rather than host routing")
	cmd.Flags().StringVar(&socksAddr, "socks", "127.0.0.1:1080",
		"with --userspace: local address of a SOCKS5 proxy into the mesh (empty to disable)")
	cmd.Flags().StringArrayVar(&exposes, "expose", nil,
		"with --userspace: make a local service reachable on this node's mesh IP, as [tcp|udp:]PORT[=HOST:PORT] (repeatable; target defaults to 127.0.0.1:PORT)")

	return cmd
}

// renewCheckInterval is how often to look at a certificate's remaining life:
// a quarter of the renewal threshold, between five seconds and an hour.
func renewCheckInterval(threshold time.Duration) time.Duration {
	d := threshold / 4
	if d > time.Hour {
		d = time.Hour
	}
	if d < 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

// userspaceOptions carries the --userspace flags into startDaemon.
type userspaceOptions struct {
	enabled bool
	socks   string
	exposes []string
}

var upUserspace userspaceOptions

// advertiseIPOverride, when set, replaces the auto-detected underlay address
// that this node advertises to peers.
var advertiseIPOverride string

func startDaemon(configDir string, foreground bool) error {
	// Set default config directory
	if configDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("get home dir: %w", err)
		}
		configDir = filepath.Join(home, ".config", "gw")
	}

	// Certificate lifetime (what an admin issues) and how long past expiry a
	// certificate is still honored. The defaults are 24 hours and 7 days;
	// shortening them tightens how quickly a lapsed node is locked out, and
	// is how the lifecycle is exercised in tests.
	if v := os.Getenv("GHOSTWIRE_CERT_VALIDITY"); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d > 0 {
			api.CertValidity = d
		} else {
			fmt.Printf("Warning: ignoring invalid GHOSTWIRE_CERT_VALIDITY %q\n", v)
		}
	}
	if v := os.Getenv("GHOSTWIRE_CERT_GRACE"); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d >= 0 {
			pki.ExpiryGrace = d
		} else {
			fmt.Printf("Warning: ignoring invalid GHOSTWIRE_CERT_GRACE %q\n", v)
		}
	}

	loader := config.NewLoader(configDir)
	daemonMgr := daemon.NewManager(configDir)

	// Check if daemon is already running
	if running, pid := daemonMgr.IsRunning(); running {
		return fmt.Errorf("daemon is already running (PID %d)\nUse 'ghostwire down' to stop it first", pid)
	}

	// Check for config
	hasAdminConfig := loader.AdminConfigExists()
	hasNodeConfig := loader.ConfigExists()

	if !hasAdminConfig && !hasNodeConfig {
		return fmt.Errorf("no configuration found at %s\nRun 'ghostwire init' or 'ghostwire join' first", configDir)
	}

	// Resolve passphrase: non-interactive (GHOSTWIRE_PASSPHRASE[_FILE]) for
	// headless/k8s daemons, otherwise prompt.
	passphrase, err := resolvePassphrase("Enter passphrase: ")
	if err != nil {
		return fmt.Errorf("read passphrase: %w", err)
	}

	fmt.Println()
	fmt.Println("Starting GHOSTWIRE daemon...")
	fmt.Println()

	// Load config
	var meshConfig *config.MeshConfig
	var adminConfig *config.AdminConfig
	var isAdmin bool

	if hasAdminConfig {
		fmt.Println("Loading admin configuration...")
		adminConfig, err = loader.LoadAdminConfig(passphrase)
		if err != nil {
			if strings.Contains(err.Error(), "passphrase") || strings.Contains(err.Error(), "identity") || strings.Contains(err.Error(), "decrypt") {
				return fmt.Errorf("incorrect passphrase for admin config at %s", loader.AdminConfigPath())
			}
			return fmt.Errorf("load admin config: %w", err)
		}
		meshConfig = &adminConfig.MeshConfig
		isAdmin = true
	} else {
		fmt.Println("Loading node configuration...")
		meshConfig, err = loader.LoadConfig(passphrase)
		if err != nil {
			if strings.Contains(err.Error(), "passphrase") || strings.Contains(err.Error(), "identity") || strings.Contains(err.Error(), "decrypt") {
				return fmt.Errorf("incorrect passphrase for config at %s\nIf the config is from a previous mesh, run 'ghostwire panic --wipe-config --force' first", loader.ConfigPath())
			}
			return fmt.Errorf("load config: %w", err)
		}
	}

	renewThreshold := meshConfig.CertRenewalThreshold
	if renewThreshold <= 0 {
		renewThreshold = 6 * time.Hour
	}
	// GHOSTWIRE_CERT_RENEW_THRESHOLD overrides the configured threshold. A
	// value longer than the certificate lifetime forces a renewal at startup,
	// which is how the renewal path is exercised in tests without waiting a
	// day.
	if v := os.Getenv("GHOSTWIRE_CERT_RENEW_THRESHOLD"); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d > 0 {
			renewThreshold = d
			meshConfig.CertRenewalThreshold = d
		} else {
			fmt.Printf("Warning: ignoring invalid GHOSTWIRE_CERT_RENEW_THRESHOLD %q\n", v)
		}
	}

	// The admin holds the CA and renews its own certificate. Do it before the
	// validity check below: admin certificates live 24 hours like any other.
	if isAdmin {
		ca, err := pki.LoadCertificateAuthority([]byte(adminConfig.CACertChain), []byte(adminConfig.CAPrivateKey))
		if err != nil {
			return fmt.Errorf("load CA: %w", err)
		}
		changed, err := api.ReissueAdminCert(ca, adminConfig, renewThreshold)
		if err != nil {
			fmt.Printf("Warning: could not renew admin certificate: %v\n", err)
		} else if changed {
			if err := loader.SaveAdminConfig(adminConfig, passphrase); err != nil {
				return fmt.Errorf("save renewed admin certificate: %w", err)
			}
			fmt.Println("Admin certificate renewed")
		}
	}

	// Display config summary
	fmt.Printf("  Mesh:       %s\n", meshConfig.MeshName)
	fmt.Printf("  Node ID:    %s\n", meshConfig.NodeID)
	fmt.Printf("  Roles:      %v\n", meshConfig.Roles)
	if isAdmin {
		fmt.Printf("  Admin:      yes\n")
	}
	fmt.Printf("  IP:         %s\n", meshConfig.AssignedIP)
	fmt.Printf("  Transport:  %s\n", meshConfig.Transport.Active)
	fmt.Println()

	// Verify certificate validity
	if meshConfig.NodeCertificate != "" {
		block, _ := pem.Decode([]byte(meshConfig.NodeCertificate))
		if block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				now := time.Now()
				if now.After(cert.NotAfter) {
					// Within the grace period the certificate still identifies
					// this node to the mesh and can be renewed once the tunnel
					// is up; past it, only re-enrollment helps.
					if isAdmin || now.Sub(cert.NotAfter) > pki.ExpiryGrace {
						return fmt.Errorf("node certificate has expired (expired %s)\nAsk the admin for a token created for this node's name and rejoin", cert.NotAfter.Format(time.RFC3339))
					}
					fmt.Printf("WARNING: Certificate expired %s ago; renewing once the mesh is reachable\n", now.Sub(cert.NotAfter).Round(time.Minute))
				}
				if now.Before(cert.NotBefore) {
					return fmt.Errorf("node certificate is not yet valid (valid from %s)", cert.NotBefore.Format(time.RFC3339))
				}

				remaining := time.Until(cert.NotAfter)
				if remaining <= 0 {
					// already reported above
				} else if remaining < meshConfig.CertRenewalThreshold {
					fmt.Printf("WARNING: Certificate expires in %s, renewal recommended\n", remaining.Round(time.Minute))
				} else {
					fmt.Printf("Certificate valid for %s\n", remaining.Round(time.Hour))
				}
			}
		}
	}
	fmt.Println()

	// Parse private key from config
	fmt.Println("Parsing node private key...")
	privateKey, err := parsePrivateKey(meshConfig.NodePrivateKey)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	defer keys.WipeBytes(privateKey)

	// Convert Ed25519 seed to X25519 for WireGuard (proper SHA-512 + clamping)
	wgPrivateKey, _, err := keys.Ed25519SeedToX25519(privateKey[:32])
	if err != nil {
		return fmt.Errorf("convert Ed25519 to X25519: %w", err)
	}
	defer keys.WipeBytes(wgPrivateKey[:])

	// Decode mesh secret for transport authentication
	var meshSecret []byte
	if meshConfig.MeshSecret != "" {
		meshSecret, err = hex.DecodeString(meshConfig.MeshSecret)
		if err != nil {
			return fmt.Errorf("decode mesh secret: %w", err)
		}
	}

	// Create tunnel device
	fmt.Println("Creating WireGuard tunnel...")
	dev, err := tunnel.NewFromConfig(meshConfig, wgPrivateKey, meshSecret, tunnel.Options{Userspace: upUserspace.enabled})
	if err != nil {
		return fmt.Errorf("create tunnel: %w", err)
	}
	defer dev.Close()

	// Bring up the tunnel
	fmt.Println("Bringing up interface...")
	if err := dev.Up(); err != nil {
		return fmt.Errorf("bring up tunnel: %w", err)
	}

	ifname, _ := dev.InterfaceName()
	pubKey := dev.PublicKey()
	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKey[:])

	fmt.Println()
	fmt.Println("Tunnel active!")
	fmt.Printf("  Interface:   %s\n", ifname)
	fmt.Printf("  Mesh IP:     %s\n", meshConfig.AssignedIP)
	fmt.Printf("  Public Key:  %s\n", pubKeyB64)
	fmt.Printf("  Subnet:      %s\n", meshConfig.MeshSubnet)
	fmt.Println()

	// Userspace mode: the host cannot route to the mesh, so open the doors
	// into and out of it.
	meshNet := dev.MeshNet()
	if meshNet != nil {
		fmt.Println("Userspace mode: no kernel interface; the mesh is reached through this process")
		if upUserspace.socks != "" {
			if prefix, perr := netip.ParsePrefix(meshConfig.MeshSubnet); perr != nil {
				fmt.Printf("  Warning: SOCKS proxy not started: %v\n", perr)
			} else if proxy, addr, serr := meshNet.ServeSOCKS5(upUserspace.socks, prefix); serr != nil {
				fmt.Printf("  Warning: SOCKS proxy not started: %v\n", serr)
			} else {
				defer proxy.Close()
				fmt.Printf("  SOCKS5 proxy into the mesh: %s\n", addr)
			}
		}
		for _, spec := range upUserspace.exposes {
			fwd, eerr := dev.Expose(spec)
			if eerr != nil {
				return fmt.Errorf("expose %s: %w", spec, eerr)
			}
			defer fwd.Close()
			fmt.Printf("  Exposed on %s: %s\n", meshConfig.AssignedIP, spec)
		}
		fmt.Println()
	}

	// Start HTTPS transport listener for incoming tunnel connections.
	// Uses a separate port from the enrollment server to avoid conflicts.
	if meshConfig.Transport.Active == "https-mimic" || meshConfig.Transport.Active == "https" {
		transportListenAddr := meshConfig.Transport.HTTPS.TransportListenAddr
		if transportListenAddr == "" {
			// Default: enrollment server port + 1, or :8444
			transportListenAddr = ":8444"
		}

		transportTLSCert, err := generateTLSCert(meshConfig.Transport.HTTPS.ServerName)
		if err != nil {
			fmt.Printf("Warning: could not generate transport TLS cert: %v\n", err)
		} else {
			transportTLS := &tls.Config{
				Certificates: []tls.Certificate{transportTLSCert},
				MinVersion:   tls.VersionTLS13,
			}
			if err := dev.StartTransportListener(transportListenAddr, transportTLS); err != nil {
				fmt.Printf("Warning: could not start transport listener: %v\n", err)
			} else {
				fmt.Printf("  Transport listener started on %s\n", transportListenAddr)
			}
		}
	}

	// Add configured peers that have valid endpoints.
	// Peers without endpoints will be discovered and added via gossip.
	if len(meshConfig.Peers) > 0 {
		added := 0
		for _, peerCfg := range meshConfig.Peers {
			if len(peerCfg.Endpoints) == 0 {
				// No known address yet: admit it anyway, so it can reach us.
				// Its endpoint is learned when it connects, or from gossip.
				if err := addPeerFromConfig(dev, &peerCfg); err != nil {
					fmt.Printf("  Warning: failed to add peer %s: %v\n", peerCfg.NodeID, err)
				}
				continue
			}
			if err := addPeerFromConfig(dev, &peerCfg); err != nil {
				fmt.Printf("  Warning: failed to add peer %s: %v\n", peerCfg.NodeID, err)
			} else {
				fmt.Printf("  Added peer: %s (%s)\n", peerCfg.NodeID, peerCfg.Endpoints[0])
				added++
			}
		}
		if added > 0 {
			fmt.Printf("Added %d peer(s) from config, remaining peers via gossip\n", added)
		}
		fmt.Println()
	}

	// Initialize Phase 2 components: Gossip, Routing, Policy
	fmt.Println("Initializing mesh services...")

	// Parse mesh IP for gossip
	meshIP, _ := netip.ParseAddr(meshConfig.AssignedIP)

	// Determine the host's reachable IP for gossip.
	// Gossip probes must use an IP that's routable on the underlay network
	// (not the mesh overlay IP, which requires a working tunnel).
	gossipPort := "7947"
	gossipAdvertiseIP := detectOutboundIP()
	selfGossipAddr := gossipAdvertiseIP + ":" + gossipPort

	selfMember := &gossip.Member{
		NodeID:    meshConfig.NodeID,
		MeshIP:    meshIP,
		Endpoints: []string{selfGossipAddr},
		Roles:     meshConfig.Roles,
		PublicKey: pubKeyB64,
		State:     gossip.StateAlive,
		Transport: meshConfig.Transport.Active,
	}

	// Initialize gossip protocol
	// Certificate-bound membership: a peer's node ID, WireGuard key, mesh IP
	// and roles are accepted from gossip only when backed by a certificate
	// from the mesh CA. Without it, anyone holding the shared mesh secret
	// could introduce a peer or claim another node's identity or roles.
	// GHOSTWIRE_GOSSIP_CERTS=0 turns it off (only for a mesh that still has
	// nodes on a build that does not send certificates).
	var verifyMember func(*gossip.Member) (time.Time, error)
	var revocations *revocationStore
	// On the admin, set once the enrollment server exists: only nodes still
	// on its peer list are members, whatever certificate they hold.
	var adminIsMember func(nodeID, wgKey string) bool
	verifier, caCert, verr := meshVerifier(meshConfig)
	selfMember.Certificate = certForGossip(meshConfig.NodeCertificate)
	switch {
	case os.Getenv("GHOSTWIRE_GOSSIP_CERTS") == "0":
		fmt.Println("  Gossip membership: mesh secret only (GHOSTWIRE_GOSSIP_CERTS=0)")
	case verr != nil || selfMember.Certificate == "":
		fmt.Printf("  Warning: gossip membership is not certificate-bound: %v\n", verr)
	default:
		revocations = newRevocationStore(caCert.PublicKey.(ed25519.PublicKey), verifier.MeshID())
		if isAdmin {
			for _, r := range adminConfig.Revocations {
				revocations.add(r)
			}
		}
		verifyMember = memberVerifier(verifier, revocations, func(nodeID, wgKey string) bool {
			return adminIsMember == nil || adminIsMember(nodeID, wgKey)
		})
		fmt.Println("  Gossip membership: certificate-bound")
	}

	// Gossip also travels through the tunnel, addressed by mesh IP. With a
	// kernel TUN the gossip socket reaches mesh addresses by itself; in
	// userspace mode it needs a socket on the in-process stack.
	var gossipMeshConn net.PacketConn
	gossipMeshPrefix, _ := netip.ParsePrefix(meshConfig.MeshSubnet)
	if meshNet != nil {
		if pc, lerr := meshNet.ListenPacket(7947); lerr == nil {
			gossipMeshConn = pc
		} else {
			fmt.Printf("  Warning: gossip is not available through the tunnel: %v\n", lerr)
		}
	}

	gossipCfg := &gossip.Config{
		MeshConn:         gossipMeshConn,
		MeshPrefix:       gossipMeshPrefix,
		VerifyMember:     verifyMember,
		BindAddr:         ":" + gossipPort,
		GossipInterval:   1 * time.Second,
		ProbeInterval:    2 * time.Second,
		ProbeTimeout:     3 * time.Second,
		SuspicionTimeout: 15 * time.Second,
		IndirectChecks:   3,
		MeshSecret:       meshSecret,
	}

	fmt.Printf("  Self gossip endpoint: %s\n", selfGossipAddr)

	gossipService, err := gossip.New(gossipCfg, selfMember)
	if err != nil {
		return fmt.Errorf("init gossip: %w", err)
	}

	// Start gossip protocol
	if err := gossipService.Start(); err != nil {
		fmt.Printf("Warning: could not start gossip: %v\n", err)
	} else {
		fmt.Println("  Gossip protocol started")
	}
	defer gossipService.Stop()

	// Root shutdown context. Cancelling it (Ctrl+C, SIGTERM, or a GUI-initiated
	// /disconnect) drops through to the graceful teardown at the end of Run.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create GUI server early so gossip callbacks can reference it
	fmt.Println("Starting GUI server...")
	guiCfg := &gui.Config{
		// Bind the management API to loopback only. It exposes peer/chat/forwarding
		// control with token auth but no transport encryption; 0.0.0.0 would
		// expose it to the entire underlay network.
		ListenAddr: "127.0.0.1:9999",
		AutoOpen:   false,
		AuthFile:   filepath.Join(configDir, gui.AuthFileName),
	}
	guiServer, guiErr := gui.New(guiCfg)
	if guiErr != nil {
		fmt.Printf("Warning: could not create GUI server: %v\n", guiErr)
	}

	// Helper to push current gossip member list to GUI
	updateGUIPeers := func() {
		if guiServer == nil {
			return
		}
		members := gossipService.Members().AliveMembers()
		var guiPeers []*gui.Peer
		for _, m := range members {
			ep := ""
			if len(m.Endpoints) > 0 {
				ep = m.Endpoints[0]
			}
			guiPeers = append(guiPeers, &gui.Peer{
				NodeID:    m.NodeID,
				MeshIP:    m.MeshIP.String(),
				Endpoint:  ep,
				Roles:     m.Roles,
				Connected: m.State == gossip.StateAlive,
				Latency:   m.RTT.Milliseconds(),
			})
		}
		guiServer.SetPeers(guiPeers)
	}

	// Initialize chat service
	chatService := chat.New(meshConfig.NodeID, 200)
	chatService.OnSend = func(msg chat.ChatMessage) {
		data, _ := json.Marshal(msg)
		gossipService.BroadcastPayload(gossip.MsgChat, data)
		if guiServer != nil {
			guiServer.BroadcastChat(msg.Sender, msg.Text, msg.Timestamp)
		}
	}
	chatService.OnReceive = func(msg chat.ChatMessage) {
		if guiServer != nil {
			guiServer.BroadcastChat(msg.Sender, msg.Text, msg.Timestamp)
		}
	}
	// Path selection: reach each peer directly when possible, through a relay
	// when not, and keep trying for a direct path (see tunnel.RouteMonitor).
	// Only members holding a relay or admin role — which their certificate
	// vouches for — are used as relays.
	selfIsRelay := false
	for _, role := range meshConfig.Roles {
		if role == "relay" || role == "admin" {
			selfIsRelay = true
		}
	}
	directUDP := meshConfig.Transport.UsesDirectUDP()
	routeMonitor := tunnel.NewRouteMonitor(dev, selfIsRelay, func() map[string]bool {
		relays := make(map[string]bool)
		for _, m := range gossipService.Members().AliveMembers() {
			if m.IsRelay() {
				relays[m.NodeID] = true
			}
		}
		return relays
	}, directUDP)
	routeMonitor.OnChange = func(nodeID, via string) {
		if via == "" {
			fmt.Printf("  Route: %s direct\n", nodeID)
		} else {
			fmt.Printf("  Route: %s via relay %s\n", nodeID, via)
		}
	}

	// dropPeer removes a node from everything local. It is assigned below,
	// once the policy enforcer exists.
	var dropPeer func(nodeID string)

	gossipService.SetCustomHandler(func(msgType gossip.MessageType, from string, payload []byte) {
		if msgType == gossip.MsgEndpoints {
			// A relay telling us where it sees each peer. Those are candidate
			// addresses for a direct link (hole punching): if the peer aims at
			// our observed address while we aim at its, most NATs let the
			// WireGuard handshake through.
			sender := gossipService.Members().Get(from)
			if !directUDP || sender == nil || !sender.IsRelay() {
				return
			}
			var observed map[string]string
			if json.Unmarshal(payload, &observed) != nil || len(observed) > 1024 {
				return
			}
			for nodeID, addr := range observed {
				if nodeID == meshConfig.NodeID {
					continue
				}
				if _, err := netip.ParseAddrPort(addr); err == nil {
					routeMonitor.AddCandidate(nodeID, addr)
				}
			}
			return
		}
		if msgType == gossip.MsgRevocations {
			// CA-signed, so it does not matter who relayed it.
			var revs []config.Revocation
			if revocations == nil || dropPeer == nil || json.Unmarshal(payload, &revs) != nil || len(revs) > 4096 {
				return
			}
			for _, r := range revs {
				if r.NodeID == meshConfig.NodeID || !revocations.add(r) {
					continue
				}
				dropPeer(r.NodeID)
				fmt.Printf("  Node removed from the mesh by the admin: %s\n", r.NodeID)
			}
			return
		}
		if msgType == gossip.MsgChat {
			var msg chat.ChatMessage
			if json.Unmarshal(payload, &msg) == nil {
				// The sender is the gossip-level origin, not whatever name
				// the payload claims.
				msg.Sender = from
				chatService.Receive(msg)
			}
		}
	})
	if guiServer != nil {
		guiServer.SetChatHandler(func(text string) {
			chatService.Send(text)
		})
	}
	fmt.Println("  Chat service initialized")

	// Port forwarder: named TCP/UDP forwards from a local port to any host:port
	forwarder := forward.NewForwarder()
	if meshNet != nil {
		// The mesh exists only inside this process, so targets on it are
		// dialed through the mesh stack. Any other target (a device on the
		// local network, say) is dialed from the host as usual.
		forwarder.Dial = func(network, address string, timeout time.Duration) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip, perr := netip.ParseAddr(host); perr == nil && !inMeshSubnet(meshConfig.MeshSubnet, ip) {
					return net.DialTimeout(network, address, timeout)
				}
			}
			return meshNet.Dial(network, address, timeout)
		}
	}
	forwardsJSON := func(links []forward.LinkInfo) []map[string]interface{} {
		out := make([]map[string]interface{}, 0, len(links))
		for _, l := range links {
			out = append(out, map[string]interface{}{
				"name": l.Name, "protocol": l.Protocol,
				"listen_addr": l.ListenAddr, "target_addr": l.TargetAddr,
				"status": l.Status, "bytes_sent": l.BytesSent,
				"bytes_recv": l.BytesRecv, "active_conns": l.ActiveConns,
			})
		}
		return out
	}
	forwarder.OnChange = func(links []forward.LinkInfo) {
		if guiServer != nil {
			guiServer.BroadcastForwards(forwardsJSON(links))
		}
	}
	defer forwarder.StopAll()

	if guiServer != nil {
		guiServer.SetForwardHandlers(
			func(name, protocol, listen, target string) error {
				return forwarder.CreateLink(forward.LinkConfig{
					Name: name, Protocol: protocol,
					ListenAddr: listen, TargetAddr: target,
				})
			},
			func(name string) error {
				return forwarder.RemoveLink(name)
			},
			// Listed live, so the byte counters are current.
			func() []map[string]interface{} { return forwardsJSON(forwarder.List()) },
		)
	}
	fmt.Println("  Port forwarder initialized")

	// Transport port used when rewriting gossip-advertised endpoints (which
	// carry the gossip port) into WireGuard tunnel endpoints: the mesh-wide
	// WireGuard UDP port for udp-obfs/direct, the HTTPS transport listener port
	// otherwise.
	transportPort := meshConfig.Transport.PeerPort()

	// Initialize policy engine + enforcer before wiring gossip callbacks, so
	// gossip-discovered peers can be registered with the enforcer as they join.
	policyEngine, err := policy.NewEngine()
	if err != nil {
		return fmt.Errorf("init policy engine: %w", err)
	}
	defaultPolicies := policy.DefaultPolicies()
	if err := policyEngine.LoadPolicies(defaultPolicies); err != nil {
		return fmt.Errorf("load policies: %w", err)
	}
	fmt.Println("  Policy engine initialized")

	enforcer := policy.NewEnforcer(policyEngine, meshConfig.NodeID, meshConfig.Roles, meshConfig.Compartment)
	enforcer.SetOnDeny(func(req *policy.Request, dec *policy.Decision) {
		fmt.Printf("  DENIED: %s -> %s:%d (%s)\n",
			req.SourceNodeID, req.DestNodeID, req.DestPort, dec.Reason)
	})

	// Remove a node from everything local: gossip, the tunnel, the transport's
	// knock list and policy.
	dropPeer = func(nodeID string) {
		gossipService.Members().Remove(nodeID)
		if p, ok := dev.GetPeer(nodeID); ok {
			dev.UnregisterKnockPeer(p.PublicKey[:])
			dev.RemovePeer(nodeID)
		}
		enforcer.RemovePeer(nodeID)
		updateGUIPeers()
	}

	// Register peers known from config with the enforcer.
	for _, peerCfg := range meshConfig.Peers {
		peerIP, _ := netip.ParseAddr(peerCfg.MeshIP)
		enforcer.RegisterPeer(&policy.PeerInfo{
			NodeID: peerCfg.NodeID,
			Roles:  peerCfg.Roles,
			MeshIP: peerIP,
		})
	}
	fmt.Println("  Policy enforcer initialized")

	// Set up gossip callbacks to update routing + GUI + knock validator + WG peers
	gossipService.Members().SetCallbacks(
		func(m *gossip.Member) {
			fmt.Printf("  Peer joined: %s (%s)\n", m.NodeID, m.MeshIP)
			updateGUIPeers()
			// Register the peer with the policy enforcer so its role/IP are known
			// when evaluating data-path packets.
			if peerIP, perr := netip.ParseAddr(m.MeshIP.String()); perr == nil {
				enforcer.RegisterPeer(&policy.PeerInfo{
					NodeID: m.NodeID,
					Roles:  m.Roles,
					MeshIP: peerIP,
				})
			}
			// Register the new peer's WG public key for knock auth + WireGuard
			if m.PublicKey != "" && m.NodeID != meshConfig.NodeID {
				// A WireGuard key is exactly 32 bytes; anything else from gossip
				// would be silently truncated or zero-padded into a different key.
				if keyBytes, err := base64.StdEncoding.DecodeString(m.PublicKey); err == nil && len(keyBytes) == 32 {
					dev.RegisterKnockPeer(keyBytes)
					// Also add as a WireGuard peer if not already known
					if existing, exists := dev.GetPeer(m.NodeID); exists {
						// Known from config or enrollment but possibly without
						// an address: gossip now tells us where it is.
						if existing.Endpoint == nil && len(m.Endpoints) > 0 {
							if h, _, splitErr := net.SplitHostPort(m.Endpoints[0]); splitErr == nil {
								cand := net.JoinHostPort(h, transportPort)
								routeMonitor.AddCandidate(m.NodeID, cand)
								if !routeMonitor.DirectAlive(m.NodeID) {
									dev.SetPeerEndpoint(m.NodeID, cand)
								}
							}
						}
					} else {
						var pubKey [32]byte
						copy(pubKey[:], keyBytes)
						ep := ""
						if len(m.Endpoints) > 0 {
							ep = m.Endpoints[0]
							// Use transport port, not gossip port
							h, _, splitErr := net.SplitHostPort(ep)
							if splitErr == nil {
								ep = net.JoinHostPort(h, transportPort)
							}
						}
						peer := tunnel.NewPeer(&tunnel.PeerConfig{
							NodeID:              m.NodeID,
							PublicKey:           pubKey,
							MeshIP:              m.MeshIP,
							Endpoints:           []string{ep},
							PersistentKeepalive: tunnel.PeerKeepalive,
							Roles:               m.Roles,
						})
						if err := dev.AddPeer(peer); err != nil {
							fmt.Printf("  Warning: could not add peer %s to WireGuard: %v\n", m.NodeID, err)
						} else {
							fmt.Printf("  Added WireGuard peer: %s (%s)\n", m.NodeID, m.MeshIP)
							// The advertised address stays a candidate for a
							// direct link (it is the right one on a shared LAN).
							routeMonitor.AddCandidate(m.NodeID, ep)
						}
					}
				}
			}
		},
		func(m *gossip.Member) {
			fmt.Printf("  Peer left: %s\n", m.NodeID)
			updateGUIPeers()
		},
		func(m *gossip.Member) {
			updateGUIPeers()

			// A node that re-enrolled comes back with a new WireGuard key
			// (and possibly new roles). Follow it: otherwise the tunnel keeps
			// the old key and the node is unreachable until a restart.
			if m.NodeID == meshConfig.NodeID {
				return
			}
			keyBytes, err := base64.StdEncoding.DecodeString(m.PublicKey)
			if err != nil || len(keyBytes) != 32 {
				return
			}
			var pubKey [32]byte
			copy(pubKey[:], keyBytes)
			existing, known := dev.GetPeer(m.NodeID)
			if !known || existing.PublicKey == pubKey {
				return
			}
			if err := dev.RemovePeer(m.NodeID); err != nil {
				return
			}
			ep := ""
			if len(m.Endpoints) > 0 {
				if h, _, splitErr := net.SplitHostPort(m.Endpoints[0]); splitErr == nil {
					ep = net.JoinHostPort(h, transportPort)
				}
			}
			dev.RegisterKnockPeer(keyBytes)
			if err := dev.AddPeer(tunnel.NewPeer(&tunnel.PeerConfig{
				NodeID: m.NodeID, PublicKey: pubKey, MeshIP: m.MeshIP,
				Endpoints: []string{ep}, PersistentKeepalive: tunnel.PeerKeepalive, Roles: m.Roles,
			})); err != nil {
				fmt.Printf("  Warning: could not re-add peer %s with its new key: %v\n", m.NodeID, err)
				return
			}
			enforcer.RegisterPeer(&policy.PeerInfo{NodeID: m.NodeID, Roles: m.Roles, MeshIP: m.MeshIP})
			fmt.Printf("  Peer re-keyed: %s\n", m.NodeID)
		},
	)

	// Attach the enforcer to the WireGuard data path. Every packet is now
	// evaluated against policy. Enforcement defaults to observe-only so wiring
	// the filter cannot black-hole a mesh whose peers are still being
	// discovered (default-deny + unregistered peers would drop all traffic);
	// set GHOSTWIRE_POLICY_ENFORCE=1 to actually drop denied packets.
	enforce := os.Getenv("GHOSTWIRE_POLICY_ENFORCE") == "1"
	dev.SetPacketFilter(policyFilter{enforcer: enforcer, enforce: enforce})
	if enforce {
		fmt.Println("  Policy enforcement: ENFORCING (denied packets dropped)")
	} else {
		fmt.Println("  Policy enforcement: observe-only (set GHOSTWIRE_POLICY_ENFORCE=1 to drop denied packets)")
	}

	// Initialize certificate renewal service (for non-admin nodes)
	var renewalService *pki.RenewalService
	if !isAdmin && meshConfig.NodeCertificate != "" {
		block, _ := pem.Decode([]byte(meshConfig.NodeCertificate))
		if block != nil {
			cert, _ := x509.ParseCertificate(block.Bytes)
			if cert != nil {
				// Get Ed25519 private key for signing renewal requests
				keyBlock, _ := pem.Decode([]byte(meshConfig.NodePrivateKey))
				if keyBlock != nil {
					pkcsKey, _ := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
					if edKey, ok := pkcsKey.(ed25519.PrivateKey); ok {
						renewalCfg := pki.DefaultRenewalConfig()
						renewalCfg.RenewalThreshold = renewThreshold
						// Check often enough to act inside the threshold: a
						// quarter of it, at most hourly.
						renewalCfg.CheckInterval = renewCheckInterval(renewThreshold)
						if renewalCfg.RetryBackoff > renewalCfg.CheckInterval {
							renewalCfg.RetryBackoff = renewalCfg.CheckInterval
						}
						// Renewal goes to the admin's enrollment server through
						// the tunnel, over TLS pinned to the mesh CA.
						renewalCfg.AdminEndpoint = adminRenewalURL(meshConfig)
						if caCert != nil {
							var dial func(context.Context, string, string) (net.Conn, error)
							if meshNet != nil {
								dial = meshNet.DialContext
							}
							renewalCfg.HTTPClient = meshPinnedClient(caCert, dial)
						}
						if verifier != nil {
							nodeID := meshConfig.NodeID
							renewalCfg.Verify = func(c *x509.Certificate) error {
								p, err := verifier.VerifyCertificate(c)
								if err != nil {
									return err
								}
								if p.NodeID != nodeID {
									return fmt.Errorf("certificate is for node %q", p.NodeID)
								}
								return nil
							}
						}

						renewalService = pki.NewRenewalService(renewalCfg, cert, edKey, meshConfig.NodeCertificate)
						renewalService.SetCallbacks(
							func(newCert *x509.Certificate, certPEM string) {
								fmt.Println("  Certificate renewed successfully")
								// Update config with new certificate
								meshConfig.NodeCertificate = certPEM
								if err := loader.SaveConfig(meshConfig, passphrase); err != nil {
									fmt.Printf("  Warning: could not save renewed certificate: %v\n", err)
								}
								// Announce it: peers verify membership against it.
								gossipService.Members().UpdateSelf(func(self *gossip.Member) {
									self.Certificate = certForGossip(certPEM)
								})
							},
							func(err error) {
								fmt.Printf("  Certificate renewal failed: %v\n", err)
							},
						)
						renewalService.Start()
						fmt.Println("  Certificate renewal service started")
						defer renewalService.Stop()
					}
				}
			}
		}
	}

	// Join gossip with configured peers.
	// Gossip endpoints use the peer's underlay IP (from their transport endpoint)
	// with the gossip port, since the mesh overlay isn't up yet.
	if len(meshConfig.Peers) > 0 {
		var gossipPeers []*gossip.Member
		for _, peerCfg := range meshConfig.Peers {
			peerIP, _ := netip.ParseAddr(peerCfg.MeshIP)

			// Extract the peer's reachable underlay IP from their transport endpoints
			var gossipEndpoints []string
			for _, ep := range peerCfg.Endpoints {
				host, _, err := net.SplitHostPort(ep)
				if err != nil {
					host = ep
				}
				if host != "" && host != "0.0.0.0" && host != "::" {
					gossipEndpoints = append(gossipEndpoints, net.JoinHostPort(host, gossipPort))
				}
			}
			// Skip peers with no reachable underlay endpoints — they'll be
			// discovered via gossip sync from other nodes
			if len(gossipEndpoints) == 0 {
				continue
			}

			gossipPeers = append(gossipPeers, &gossip.Member{
				NodeID:    peerCfg.NodeID,
				MeshIP:    peerIP,
				Endpoints: gossipEndpoints,
				Roles:     peerCfg.Roles,
				PublicKey: peerCfg.PublicKey,
				State:     gossip.StateAlive,
			})
		}
		gossipService.Join(gossipPeers)
		for _, gp := range gossipPeers {
			fmt.Printf("  Gossip peer: %s endpoints=%v\n", gp.NodeID, gp.Endpoints)
		}
		fmt.Printf("  Joined gossip with %d peers\n", len(gossipPeers))
	}

	// On the admin, set once the enrollment server exists: gossips its
	// revocations so every node, including ones that were offline, hears them.
	var publishRevocations func()

	// Run path selection, and on a relay publish observed peer addresses.
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		tick := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			routeMonitor.Tick()
			tick++
			if publishRevocations != nil && tick%2 == 0 {
				publishRevocations()
			}
			if selfIsRelay && directUDP && tick%2 == 0 {
				if observed := routeMonitor.ObservedEndpoints(); len(observed) > 0 {
					if data, err := json.Marshal(observed); err == nil {
						gossipService.BroadcastPayload(gossip.MsgEndpoints, data)
					}
				}
			}
		}
	}()
	if selfIsRelay {
		fmt.Println("  Relay: forwarding between peers that cannot reach each other")
	}

	fmt.Println("  Mesh services initialized")
	fmt.Println()

	// Start enrollment server for admin nodes
	var enrollServer *api.EnrollmentServer
	if isAdmin && adminConfig != nil {
		fmt.Println("Starting enrollment server...")

		// Load CA
		ca, err := pki.LoadCertificateAuthority(
			[]byte(adminConfig.CACertChain),
			[]byte(adminConfig.CAPrivateKey),
		)
		if err != nil {
			return fmt.Errorf("load CA: %w", err)
		}

		// Decode mesh secret
		meshSecret, err := hex.DecodeString(adminConfig.MeshSecret)
		if err != nil {
			return fmt.Errorf("decode mesh secret: %w", err)
		}

		// The enrollment server's TLS certificate is signed by the mesh CA and
		// the CA cert is sent in the chain, so joining nodes can pin the session
		// to the mesh ID in their token before transmitting it (see join.go).
		if !ca.CanSign() {
			return fmt.Errorf("enrollment server requires the mesh CA private key")
		}
		tlsCert, err := generateTLSCertWithCA(meshConfig.Transport.HTTPS.ServerName, ca.RootCert, ca.RootKey())
		if err != nil {
			return fmt.Errorf("generate TLS cert: %w", err)
		}

		// Enrollment server binds to ListenAddr; the WireGuard tunnel listener
		// uses TransportListenAddr (handled above), so the two never collide.
		enrollAddr := meshConfig.Transport.HTTPS.ListenAddr
		if enrollAddr == "" {
			enrollAddr = ":443"
		}

		// Create save function
		saveFunc := func(cfg *config.AdminConfig) error {
			return loader.SaveAdminConfig(cfg, passphrase)
		}

		serverCfg := &api.ServerConfig{
			ListenAddr:  enrollAddr,
			TLSCert:     tlsCert,
			AdminConfig: adminConfig,
			CA:          ca,
			MeshSecret:  meshSecret,
			SaveConfig:  saveFunc,
			// Admit a node to the tunnel the moment it enrolls. Waiting for
			// gossip would deadlock when the node can only reach this admin
			// through the HTTPS transport (behind a CDN): no tunnel without
			// being a known peer, and no gossip without a tunnel.
			OnRemove: func(p config.PeerConfig, rev config.Revocation) {
				if revocations != nil {
					revocations.add(rev)
				}
				dropPeer(p.NodeID)
				if publishRevocations != nil {
					publishRevocations()
				}
				fmt.Printf("  Node removed: %s (%s)\n", p.NodeID, p.MeshIP)
			},
			OnEnroll: func(p config.PeerConfig) {
				keyBytes, kerr := base64.StdEncoding.DecodeString(p.PublicKey)
				if kerr != nil || len(keyBytes) != 32 {
					return
				}
				if existing, ok := dev.GetPeer(p.NodeID); ok {
					var k [32]byte
					copy(k[:], keyBytes)
					if existing.PublicKey == k {
						return
					}
					dev.RemovePeer(p.NodeID) // re-enrolled under a new key
				}
				if err := addPeerFromConfig(dev, &p); err != nil {
					fmt.Printf("  Warning: could not admit enrolled node %s: %v\n", p.NodeID, err)
					return
				}
				if ip, perr := netip.ParseAddr(p.MeshIP); perr == nil {
					enforcer.RegisterPeer(&policy.PeerInfo{NodeID: p.NodeID, Roles: p.Roles, MeshIP: ip})
				}
				fmt.Printf("  Enrolled node admitted: %s (%s)\n", p.NodeID, p.MeshIP)
			},
		}

		enrollServer, err = api.NewEnrollmentServer(serverCfg)
		if err != nil {
			return fmt.Errorf("create enrollment server: %w", err)
		}

		// Start server in goroutine
		go func() {
			if err := enrollServer.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Printf("Enrollment server error: %v\n", err)
			}
		}()

		adminIsMember = enrollServer.IsMember
		publishRevocations = func() {
			revs := enrollServer.Revocations()
			if len(revs) == 0 {
				return
			}
			if data, merr := json.Marshal(revs); merr == nil {
				gossipService.BroadcastPayload(gossip.MsgRevocations, data)
			}
		}

		// In userspace mode the host listener is not on the mesh address, so
		// serve the API (enrollment, and renewal for nodes) there as well.
		if meshNet != nil {
			if _, port, perr := net.SplitHostPort(enrollAddr); perr == nil {
				if p, cerr := net.LookupPort("tcp", port); cerr == nil {
					if ln, lerr := meshNet.ListenTCP(p); lerr == nil {
						go enrollServer.ServeOn(ln)
					} else {
						fmt.Printf("  Warning: enrollment API not available on the mesh address: %v\n", lerr)
					}
				}
			}
		}

		// Keep the admin's own certificate fresh while the daemon runs.
		go func() {
			ticker := time.NewTicker(renewCheckInterval(renewThreshold))
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				certPEM, err := enrollServer.RenewAdminCert(renewThreshold)
				if err != nil {
					fmt.Printf("  Admin certificate renewal failed: %v\n", err)
				} else if certPEM != "" {
					fmt.Println("  Admin certificate renewed")
					gossipService.Members().UpdateSelf(func(self *gossip.Member) {
						self.Certificate = certForGossip(certPEM)
					})
				}
			}
		}()

		fmt.Printf("  Enrollment server listening on %s\n", enrollAddr)
		fmt.Println()
	}

	// Start GUI server (created earlier, before gossip callbacks)
	if guiServer != nil {
		startTime := time.Now()

		// Set initial status
		guiServer.SetStatus(&gui.Status{
			Connected: true,
			NodeID:    meshConfig.NodeID,
			MeshName:  meshConfig.MeshName,
			MeshIP:    meshConfig.AssignedIP,
			Transport: meshConfig.Transport.Active,
			PeerCount: len(meshConfig.Peers),
		})

		// Set initial peers from config
		updateGUIPeers()

		// Expose enrollment-token creation through the loopback API so tokens can
		// be minted against the running daemon (in-memory, no restart/scrypt).
		if enrollServer != nil {
			guiServer.SetEnrollHandler(func(roles []string, expires time.Duration, maxUses int, name string) (string, error) {
				return enrollServer.CreateToken(roles, expires, maxUses, name)
			})
			guiServer.SetPeerAdminHandlers(
				func() []gui.EnrolledPeer {
					var out []gui.EnrolledPeer
					for _, p := range enrollServer.Peers() {
						out = append(out, gui.EnrolledPeer{NodeID: p.NodeID, MeshIP: p.MeshIP, Roles: p.Roles})
					}
					return out
				},
				enrollServer.RemovePeer,
			)
		}

		// Persist the loopback API endpoint + token so the CLI (`token create`,
		// `peer`) and scripts can reach the daemon without the config
		// passphrase. Written on every node: the browser signs in with a
		// username and password, so this file is the only place the API
		// token appears.
		apiInfo := fmt.Sprintf("http://%s\n%s\n", guiCfg.ListenAddr, guiServer.AuthToken())
		daemonAPIPath := filepath.Join(configDir, "daemon-api")
		if err := os.WriteFile(daemonAPIPath, []byte(apiInfo), 0600); err != nil {
			fmt.Printf("Warning: could not write daemon-api file: %v\n", err)
		}
		// Don't leave the API token on disk after the daemon exits — the
		// token is regenerated each run, so a stale file is both a dangling
		// credential and a confusing source of auth failures.
		defer os.Remove(daemonAPIPath)

		// The daemon already owns the mesh lifecycle in this process, so there is
		// no separate daemon to dial: /connect just reports state (onConnect nil),
		// while /disconnect requests a graceful shutdown of this daemon.
		guiServer.SetConnectionHandlers(nil, func() error {
			fmt.Println("Disconnect requested via GUI, shutting down...")
			cancel()
			return nil
		})

		go func() {
			if err := guiServer.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Printf("GUI server error: %v\n", err)
			}
		}()

		// Periodic status + peer refresh
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				members := gossipService.Members().AliveMembers()
				guiServer.SetStatus(&gui.Status{
					Connected: true,
					NodeID:    meshConfig.NodeID,
					MeshName:  meshConfig.MeshName,
					MeshIP:    meshConfig.AssignedIP,
					Transport: meshConfig.Transport.Active,
					PeerCount: len(members),
					Uptime:    int64(time.Since(startTime).Seconds()),
				})
				updateGUIPeers()
			}
		}()

		fmt.Printf("  GUI available at: %s\n", guiServer.URL())
		if !guiServer.LoginConfigured() {
			fmt.Println("  No GUI login is set. Create one with: ghostwire gui passwd")
		}
		fmt.Println()
		defer guiServer.Stop(context.Background())
	}

	// Write PID file
	if err := daemonMgr.WritePID(); err != nil {
		fmt.Printf("Warning: could not write PID file: %v\n", err)
	}
	defer daemonMgr.RemovePID()

	if !foreground {
		fmt.Println("Background mode not yet implemented, running in foreground")
	}

	fmt.Println("GHOSTWIRE is running. Press Ctrl+C to stop.")
	fmt.Println()

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		fmt.Printf("\nReceived %s, shutting down...\n", sig)
	case <-ctx.Done():
	}

	// Graceful shutdown
	if enrollServer != nil {
		fmt.Println("Stopping enrollment server...")
		enrollServer.Stop()
	}

	fmt.Println("Stopping tunnel...")
	if err := dev.Down(); err != nil {
		fmt.Printf("Warning: error stopping tunnel: %v\n", err)
	}

	fmt.Println("GHOSTWIRE stopped")
	return nil
}

// generateTLSCert generates a self-signed TLS certificate (fallback when no CA available)
func generateTLSCert(serverName string) (tls.Certificate, error) {
	return generateTLSCertWithCA(serverName, nil, nil)
}

// generateTLSCertWithCA generates a TLS certificate signed by the mesh CA.
// If caCert/caKey are nil, falls back to self-signing.
func generateTLSCertWithCA(serverName string, caCert *x509.Certificate, caKey interface{}) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: serverName,
		},
		// Backdated: a joining machine whose clock runs behind (a VM just
		// resumed, a board without a battery-backed clock) would otherwise
		// reject the certificate as not yet valid.
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	if serverName != "" {
		template.DNSNames = []string{serverName, "localhost"}
	}
	// Add common Docker/local IPs as SANs so cert validates regardless of how peer connects
	template.IPAddresses = []net.IP{
		net.ParseIP("127.0.0.1"),
		net.ParseIP("0.0.0.0"),
	}
	// Add the host's detected outbound IP
	if hostIP := net.ParseIP(detectOutboundIP()); hostIP != nil {
		template.IPAddresses = append(template.IPAddresses, hostIP)
	}

	// Sign with CA if available, otherwise self-sign
	issuer := &template
	signingKey := interface{}(priv)
	if caCert != nil && caKey != nil {
		issuer = caCert
		signingKey = caKey
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, issuer, &priv.PublicKey, signingKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}

	// If CA-signed, include the CA cert in the chain so peers can verify
	if caCert != nil {
		tlsCert.Certificate = append(tlsCert.Certificate, caCert.Raw)
	}

	return tlsCert, nil
}

// parsePrivateKey extracts the private key bytes from PEM format
func parsePrivateKey(pemData string) ([]byte, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("invalid PEM data")
	}

	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8: %w", err)
	}

	// Extract the raw private key bytes based on type
	switch k := key.(type) {
	case interface{ Seed() []byte }:
		return k.Seed(), nil
	default:
		return nil, fmt.Errorf("unsupported key type: %T", key)
	}
}

// policyFilter adapts the policy enforcer to the tunnel data path
// (tunnel.PacketFilter). In observe-only mode it evaluates and logs denials
// but still allows the packet; in enforce mode it drops denied packets.
type policyFilter struct {
	enforcer *policy.Enforcer
	enforce  bool
}

func (p policyFilter) Allow(packet []byte, direction string) bool {
	if p.enforcer.CheckPacket(packet, direction) == policy.VerdictAllow {
		return true
	}
	// Denied: the enforcer's OnDeny callback has already logged it.
	return !p.enforce
}

// detectOutboundIP finds this host's preferred outbound IPv4 address.
//
// It enumerates local interfaces rather than referencing a public resolver:
// ghostwire is built for contested/air-gapped networks where 8.8.8.8 is
// unreachable, and a failed dial there silently produced 127.0.0.1 — which
// then became the gossip advertise IP and a TLS cert SAN, breaking mesh
// formation. Private addresses (the typical mesh underlay) are preferred.
func detectOutboundIP() string {
	if advertiseIPOverride != "" {
		return advertiseIPOverride
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		var candidate string
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
					continue
				}
				if ip4.IsPrivate() {
					return ip4.String() // best fit for a mesh underlay
				}
				if candidate == "" {
					candidate = ip4.String()
				}
			}
		}
		if candidate != "" {
			return candidate
		}
	}

	// Last resort: consult the routing table via a UDP socket to an RFC 5737
	// documentation address (never routed off-link, no packet is sent).
	if conn, err := net.Dial("udp4", "203.0.113.1:9"); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && !addr.IP.IsLoopback() {
			return addr.IP.String()
		}
	}

	return "127.0.0.1"
}

// addPeerFromConfig adds a peer from the config
func addPeerFromConfig(dev *tunnel.Device, peerCfg *config.PeerConfig) error {
	// Decode public key from base64
	pubKeyBytes, err := base64.StdEncoding.DecodeString(peerCfg.PublicKey)
	if err != nil {
		return fmt.Errorf("decode public key: %w", err)
	}
	if len(pubKeyBytes) != 32 {
		return fmt.Errorf("invalid public key length: %d", len(pubKeyBytes))
	}

	var pubKey [32]byte
	copy(pubKey[:], pubKeyBytes)

	// Parse mesh IP from peer config
	meshIP, err := netip.ParseAddr(peerCfg.MeshIP)
	if err != nil {
		return fmt.Errorf("parse peer mesh IP: %w", err)
	}

	// Register the peer's public key for knock authentication
	dev.RegisterKnockPeer(pubKeyBytes)

	// A peer with no known address cannot be sent keepalives; asking for them
	// only produces an error line every few seconds until it connects.
	keepalive := tunnel.PeerKeepalive
	if len(peerCfg.Endpoints) == 0 {
		keepalive = 0
	}
	peer := tunnel.NewPeer(&tunnel.PeerConfig{
		NodeID:              peerCfg.NodeID,
		PublicKey:           pubKey,
		MeshIP:              meshIP,
		Endpoints:           peerCfg.Endpoints,
		PersistentKeepalive: keepalive,
		Roles:               peerCfg.Roles,
	})

	return dev.AddPeer(peer)
}

func newDownCmd() *cobra.Command {
	var (
		configDir string
		force     bool
	)

	cmd := &cobra.Command{
		Use:   "down",
		Short: "Deactivate mesh interface and disconnect",
		Long:  `Stop the GHOSTWIRE daemon and disconnect from all peers.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Set default config directory
			if configDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("get home dir: %w", err)
				}
				configDir = filepath.Join(home, ".config", "gw")
			}

			daemonMgr := daemon.NewManager(configDir)

			running, pid := daemonMgr.IsRunning()
			if !running {
				fmt.Println("Daemon is not running")
				return nil
			}

			fmt.Printf("Stopping GHOSTWIRE daemon (PID %d)...\n", pid)

			var err error
			if force {
				err = daemonMgr.ForceStop()
			} else {
				err = daemonMgr.Stop()
			}

			if err != nil {
				return fmt.Errorf("stop daemon: %w", err)
			}

			fmt.Println("Stop signal sent. Daemon will shut down gracefully.")
			return nil
		},
	}

	cmd.Flags().StringVarP(&configDir, "config", "c", "", "config directory (default: ~/.config/gw)")
	cmd.Flags().BoolVar(&force, "force", false, "force immediate shutdown (SIGKILL)")

	return cmd
}

// inMeshSubnet reports whether ip is an address inside the mesh subnet.
func inMeshSubnet(subnet string, ip netip.Addr) bool {
	prefix, err := netip.ParsePrefix(subnet)
	return err == nil && prefix.Contains(ip.Unmap())
}
