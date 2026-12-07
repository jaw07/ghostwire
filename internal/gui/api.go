package gui

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ChatMsg represents a chat message
type ChatMsg struct {
	Sender    string `json:"sender"`
	Text      string `json:"text"`
	Timestamp int64  `json:"timestamp"`
}

// API handles REST API requests
type API struct {
	server       *Server
	mu           sync.RWMutex
	status       *Status
	peers        []*Peer
	chatMsgs     []ChatMsg
	mavlinkLinks []map[string]interface{}
}

// Status represents the mesh status
type Status struct {
	Connected   bool      `json:"connected"`
	NodeID      string    `json:"node_id"`
	MeshName    string    `json:"mesh_name"`
	MeshIP      string    `json:"mesh_ip"`
	Transport   string    `json:"transport"`
	Uptime      int64     `json:"uptime_seconds"`
	PeerCount   int       `json:"peer_count"`
	BytesSent   uint64    `json:"bytes_sent"`
	BytesRecv   uint64    `json:"bytes_recv"`
	LastUpdated time.Time `json:"last_updated"`
}

// Peer represents a connected peer
type Peer struct {
	NodeID        string    `json:"node_id"`
	MeshIP        string    `json:"mesh_ip"`
	Endpoint      string    `json:"endpoint,omitempty"`
	Roles         []string  `json:"roles"`
	Connected     bool      `json:"connected"`
	LastHandshake time.Time `json:"last_handshake"`
	BytesSent     uint64    `json:"bytes_sent"`
	BytesRecv     uint64    `json:"bytes_recv"`
	Latency       int64     `json:"latency_ms"`
}

// NewAPI creates a new API handler
func NewAPI(server *Server) *API {
	return &API{
		server:       server,
		status:       &Status{},
		peers:        make([]*Peer, 0),
		chatMsgs:     make([]ChatMsg, 0),
		mavlinkLinks: make([]map[string]interface{}, 0),
	}
}

// ServeHTTP handles API requests
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Remove /api/ prefix
	path := strings.TrimPrefix(r.URL.Path, "/api")

	switch {
	case path == "/status" && r.Method == "GET":
		a.handleGetStatus(w, r)
	case path == "/peers" && r.Method == "GET":
		a.handleGetPeers(w, r)
	case path == "/connect" && r.Method == "POST":
		a.handleConnect(w, r)
	case path == "/disconnect" && r.Method == "POST":
		a.handleDisconnect(w, r)
	case path == "/stats" && r.Method == "GET":
		a.handleGetStats(w, r)
	case path == "/chat" && r.Method == "GET":
		a.handleGetChat(w, r)
	case path == "/chat" && r.Method == "POST":
		a.handlePostChat(w, r)
	case path == "/mavlink/links" && r.Method == "GET":
		a.handleGetMAVLinkLinks(w, r)
	case path == "/mavlink/links" && r.Method == "POST":
		a.handleCreateMAVLinkLink(w, r)
	case path == "/mavlink/links" && r.Method == "DELETE":
		a.handleDeleteMAVLinkLink(w, r)
	case path == "/enroll/token" && r.Method == "POST":
		a.handleCreateEnrollToken(w, r)
	case path == "/enroll/peers" && r.Method == "GET":
		if a.server == nil || a.server.onListEnrolled == nil {
			a.writeError(w, http.StatusServiceUnavailable, "enrollment not available on this node")
			return
		}
		peers := a.server.onListEnrolled()
		if peers == nil {
			peers = []EnrolledPeer{}
		}
		a.writeJSON(w, map[string]interface{}{"peers": peers})
	case path == "/enroll/peers" && r.Method == "DELETE":
		if a.server == nil || a.server.onRemovePeer == nil {
			a.writeError(w, http.StatusServiceUnavailable, "enrollment not available on this node")
			return
		}
		name := r.URL.Query().Get("name")
		if name == "" {
			a.writeError(w, http.StatusBadRequest, "name is required")
			return
		}
		if err := a.server.onRemovePeer(name); err != nil {
			a.writeError(w, http.StatusNotFound, err.Error())
			return
		}
		a.writeJSON(w, map[string]string{"removed": name})
	default:
		http.NotFound(w, r)
	}
}

// handleGetStatus returns the current mesh status
func (a *API) handleGetStatus(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	status := a.status
	a.mu.RUnlock()

	a.writeJSON(w, status)
}

// handleGetPeers returns the list of peers
func (a *API) handleGetPeers(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	peers := a.peers
	a.mu.RUnlock()

	a.writeJSON(w, peers)
}

// handleConnect initiates a connection
func (a *API) handleConnect(w http.ResponseWriter, r *http.Request) {
	// Parse request
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	// When a connect handler is wired, delegate to it (unlock + bring the mesh
	// up). In the default deployment the daemon runs in-process with the GUI and
	// already owns the mesh lifecycle, so there is no handler — report the
	// actual connection state rather than a misleading "connecting".
	if a.server != nil && a.server.onConnect != nil {
		if err := a.server.onConnect(req.Passphrase); err != nil {
			a.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		a.writeJSON(w, map[string]string{"status": "connecting"})
		return
	}

	a.mu.RLock()
	connected := a.status != nil && a.status.Connected
	a.mu.RUnlock()
	state := "disconnected"
	if connected {
		state = "connected"
	}
	a.writeJSON(w, map[string]string{"status": state})
}

// handleDisconnect disconnects from the mesh
func (a *API) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	// Disconnecting tears down the running daemon, so it only works when a
	// handler is wired to trigger graceful shutdown. Without one there is
	// nothing this endpoint can safely do.
	if a.server == nil || a.server.onDisconnect == nil {
		a.writeError(w, http.StatusServiceUnavailable, "disconnect not available; stop the daemon to disconnect")
		return
	}
	if err := a.server.onDisconnect(); err != nil {
		a.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.writeJSON(w, map[string]string{"status": "disconnecting"})
}

// handleGetStats returns traffic statistics
func (a *API) handleGetStats(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	status := a.status
	a.mu.RUnlock()

	stats := map[string]interface{}{
		"bytes_sent": status.BytesSent,
		"bytes_recv": status.BytesRecv,
		"peer_count": status.PeerCount,
		"uptime":     status.Uptime,
	}

	a.writeJSON(w, stats)
}

// handleGetChat returns the chat message history
func (a *API) handleGetChat(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	msgs := a.chatMsgs
	a.mu.RUnlock()

	a.writeJSON(w, msgs)
}

// handlePostChat receives a new chat message from the client
func (a *API) handlePostChat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if a.server != nil && a.server.onChatSend != nil {
		a.server.onChatSend(req.Text)
	}

	a.writeJSON(w, map[string]string{"status": "sent"})
}

// AddChatMessage appends a chat message, capped at 200 entries
func (a *API) AddChatMessage(msg ChatMsg) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.chatMsgs = append(a.chatMsgs, msg)
	if len(a.chatMsgs) > 200 {
		a.chatMsgs = a.chatMsgs[len(a.chatMsgs)-200:]
	}
}

// SetStatus updates the status
func (a *API) SetStatus(status *Status) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status = status
}

// SetPeers updates the peers list
func (a *API) SetPeers(peers []*Peer) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.peers = peers
}

// handleGetMAVLinkLinks returns the list of MAVLink links
func (a *API) handleGetMAVLinkLinks(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	links := a.mavlinkLinks
	a.mu.RUnlock()

	a.writeJSON(w, links)
}

// handleCreateMAVLinkLink creates a new MAVLink link
func (a *API) handleCreateMAVLinkLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Protocol   string `json:"protocol"`
		ListenAddr string `json:"listen_addr"`
		TargetAddr string `json:"target_addr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if a.server != nil && a.server.onMAVLinkCreate != nil {
		if err := a.server.onMAVLinkCreate(req.Name, req.Protocol, req.ListenAddr, req.TargetAddr); err != nil {
			a.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	a.writeJSON(w, map[string]string{"status": "created"})
}

// handleDeleteMAVLinkLink removes a MAVLink link by name
func (a *API) handleDeleteMAVLinkLink(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		a.writeError(w, http.StatusBadRequest, "Missing name parameter")
		return
	}

	if a.server != nil && a.server.onMAVLinkDelete != nil {
		if err := a.server.onMAVLinkDelete(name); err != nil {
			a.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	a.writeJSON(w, map[string]string{"status": "removed"})
}

// SetMAVLinkLinks updates the stored MAVLink links
func (a *API) SetMAVLinkLinks(links []map[string]interface{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.mavlinkLinks = links
}

// handleCreateEnrollToken creates a new enrollment token via the running
// daemon (loopback + auth). This avoids decrypting the admin config a second
// time and is seen by the enrollment server immediately.
func (a *API) handleCreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Roles          []string `json:"roles"`
		MaxUses        int      `json:"max_uses"`
		ExpiresSeconds int      `json:"expires_seconds"`
		Name           string   `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		a.writeError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if a.server == nil || a.server.onCreateToken == nil {
		a.writeError(w, http.StatusServiceUnavailable, "enrollment not available on this node")
		return
	}

	expires := time.Duration(req.ExpiresSeconds) * time.Second
	if expires <= 0 {
		expires = time.Hour
	}
	maxUses := req.MaxUses
	if maxUses == 0 {
		maxUses = 1
	}

	tokenStr, err := a.server.onCreateToken(req.Roles, expires, maxUses, req.Name)
	if err != nil {
		a.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.writeJSON(w, map[string]string{"token": tokenStr})
}

// writeJSON writes a JSON response
func (a *API) writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

// writeError writes an error response
func (a *API) writeError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
