package gui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var webAssets embed.FS

// Server is the GUI HTTP server
type Server struct {
	mu              sync.RWMutex
	config          *Config
	httpServer      *http.Server
	listener        net.Listener
	api             *API
	wsHub           *Hub
	authToken       string
	auth            *auth
	running         bool
	onChatSend      func(text string)
	onForwardCreate func(name, protocol, listen, target string) error
	onForwardDelete func(name string) error
	onForwardList   func() []map[string]interface{}
	onCreateToken   func(roles []string, expires time.Duration, maxUses int, name string) (string, error)
	onListEnrolled  func() []EnrolledPeer
	onRemovePeer    func(name string) error
	onConnect       func(passphrase string) error
	onDisconnect    func() error
}

// Config configures the GUI server
type Config struct {
	ListenAddr string // Default: "127.0.0.1:9999"
	AuthToken  string // API token for programs; if empty, generated randomly
	AuthFile   string // browser login file written by `ghostwire gui passwd` ("" = none)
	AutoOpen   bool   // Open browser on start
	DaemonAddr string // Daemon RPC address (if separate)
}

// DefaultConfig returns default configuration
func DefaultConfig() *Config {
	return &Config{
		ListenAddr: "127.0.0.1:9999",
		AutoOpen:   true,
	}
}

// New creates a new GUI server
func New(cfg *Config) (*Server, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:9999"
	}

	// Generate auth token if not provided
	authToken := cfg.AuthToken
	if authToken == "" {
		tokenBytes := make([]byte, 16)
		if _, err := rand.Read(tokenBytes); err != nil {
			return nil, fmt.Errorf("generate auth token: %w", err)
		}
		authToken = hex.EncodeToString(tokenBytes)
	}

	s := &Server{
		config:    cfg,
		authToken: authToken,
		auth:      newAuth(cfg.AuthFile),
		wsHub:     NewHub(),
	}

	s.api = NewAPI(s)

	return s, nil
}

// Start starts the GUI server
func (s *Server) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("server already running")
	}

	// Create HTTP mux
	mux := http.NewServeMux()

	// Sign-in endpoints (the only API routes reachable without auth)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/session", s.handleSession)

	// API routes (require auth)
	mux.Handle("/api/", s.authMiddleware(http.HandlerFunc(s.api.ServeHTTP)))

	// WebSocket (requires auth via query param)
	mux.HandleFunc("/ws", s.handleWebSocket)

	// Static files
	webFS, err := fs.Sub(webAssets, "web")
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("create web filesystem: %w", err)
	}
	mux.Handle("/", http.FileServer(http.FS(webFS)))

	s.httpServer = &http.Server{
		Addr:         s.config.ListenAddr,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	// Start WebSocket hub
	go s.wsHub.Run()

	// Start HTTP server
	ln, err := net.Listen("tcp", s.config.ListenAddr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("listen: %w", err)
	}

	s.listener = ln
	s.running = true
	s.mu.Unlock()

	// Open browser if configured
	if s.config.AutoOpen {
		go func() {
			time.Sleep(100 * time.Millisecond)
			s.openBrowser()
		}()
	}

	return s.httpServer.Serve(ln)
}

// Stop stops the GUI server
func (s *Server) Stop(ctx context.Context) error {
	// http.Server.Shutdown dereferences ctx.Done(); a nil context panics once
	// any connection lingers past the first poll. Be defensive.
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running {
		return nil
	}

	s.wsHub.Close()

	if s.httpServer != nil {
		if err := s.httpServer.Shutdown(ctx); err != nil {
			return err
		}
	}

	s.running = false
	return nil
}

// URL returns the address of the web UI.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/", s.Addr())
}

// Addr returns the actual listening address
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.config.ListenAddr
}

// AuthToken returns the auth token
func (s *Server) AuthToken() string {
	return s.authToken
}

// tokenMatches compares a presented token against the server's auth token in
// constant time, to avoid leaking it via timing.
func (s *Server) tokenMatches(presented string) bool {
	return subtle.ConstantTimeCompare([]byte(presented), []byte(s.authToken)) == 1
}

// authMiddleware checks the auth token
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check Authorization header (Bearer <token>)
		if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && s.tokenMatches(bearer) {
			next.ServeHTTP(w, r)
			return
		}

		// Check query parameter
		if s.tokenMatches(r.URL.Query().Get("token")) {
			next.ServeHTTP(w, r)
			return
		}

		// A signed-in browser
		if s.sessionValid(r) {
			next.ServeHTTP(w, r)
			return
		}

		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	})
}

// handleWebSocket handles WebSocket connections
func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// A signed-in browser (the session cookie rides on the upgrade request;
	// the upgrader also checks the Origin), or a program with the API token.
	if !s.tokenMatches(r.URL.Query().Get("token")) && !s.sessionValid(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	s.wsHub.ServeWs(w, r)
}

// Broadcast sends a message to all connected clients
func (s *Server) Broadcast(msgType string, data interface{}) {
	s.wsHub.Broadcast(Message{
		Type: msgType,
		Data: data,
	})
}

// openBrowser opens the default browser to the GUI URL
func (s *Server) openBrowser() {
	url := s.URL()
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return
	}

	cmd.Start()
}

// SetForwardHandlers sets the callbacks for creating and deleting port forwards
// and for listing them.
func (s *Server) SetForwardHandlers(onCreate func(name, protocol, listen, target string) error, onDelete func(name string) error, list func() []map[string]interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onForwardCreate = onCreate
	s.onForwardDelete = onDelete
	s.onForwardList = list
}

// BroadcastForwards updates stored links and broadcasts to all clients
func (s *Server) BroadcastForwards(links interface{}) {
	if typedLinks, ok := links.([]map[string]interface{}); ok {
		s.api.SetForwards(typedLinks)
	}
	s.Broadcast("forwards", links)
}

// SetEnrollHandler sets the callback invoked to create an enrollment token via
// the loopback API (delegated to the running enrollment server).
func (s *Server) SetEnrollHandler(handler func(roles []string, expires time.Duration, maxUses int, name string) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onCreateToken = handler
}

// EnrolledPeer is a node as the admin has it on record.
type EnrolledPeer struct {
	NodeID string   `json:"node_id"`
	MeshIP string   `json:"mesh_ip"`
	Roles  []string `json:"roles"`
}

// SetPeerAdminHandlers sets the callbacks behind the loopback API's enrolled-
// peer listing and removal (admin nodes only).
func (s *Server) SetPeerAdminHandlers(list func() []EnrolledPeer, remove func(name string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onListEnrolled = list
	s.onRemovePeer = remove
}

// SetConnectionHandlers sets the callbacks invoked by the /connect and
// /disconnect API endpoints. Either may be nil: in the default in-process
// deployment the daemon owns the mesh lifecycle, so /connect simply reports the
// current state and /disconnect is unavailable unless a handler triggers a
// graceful shutdown.
func (s *Server) SetConnectionHandlers(onConnect func(passphrase string) error, onDisconnect func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onConnect = onConnect
	s.onDisconnect = onDisconnect
}

// SetChatHandler sets the callback invoked when a client sends a chat message
func (s *Server) SetChatHandler(handler func(text string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChatSend = handler
}

// BroadcastChat adds a chat message to history and broadcasts it to all clients
func (s *Server) BroadcastChat(sender, text string, timestamp int64) {
	msg := ChatMsg{
		Sender:    sender,
		Text:      text,
		Timestamp: timestamp,
	}
	s.api.AddChatMessage(msg)
	s.Broadcast("chat", msg)
}

// SetStatus updates the mesh status and broadcasts to clients
func (s *Server) SetStatus(status *Status) {
	s.api.SetStatus(status)
	s.Broadcast("status", status)
}

// SetPeers updates the peer list and broadcasts to clients
func (s *Server) SetPeers(peers []*Peer) {
	s.api.SetPeers(peers)
	s.Broadcast("peers", peers)
}
