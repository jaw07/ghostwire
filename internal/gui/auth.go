package gui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Browser login.
//
// The web UI is signed in to with a username and password. The password is
// stored only as a bcrypt hash, in a file next to the node's config
// (written by `ghostwire gui passwd`), or supplied through the environment
// for headless deployments. A successful login sets a session cookie.
//
// The random API token still exists for programs: the CLI and scripts send it
// as a bearer token. It is no longer needed, or shown, for the browser.

const (
	// AuthFileName is the credentials file inside the config directory.
	AuthFileName  = "gui-auth"
	sessionCookie = "gw_session"
	sessionTTL    = 12 * time.Hour
	bcryptCost    = 12

	loginMaxFailures = 5
	loginLockout     = 30 * time.Second
)

type credentials struct {
	Username string `json:"username"`
	Hash     string `json:"hash"`
}

// SetCredentials writes the UI login to path, replacing any existing one. A
// running daemon picks the change up at the next login.
func SetCredentials(path, username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || len(username) > 64 {
		return fmt.Errorf("username must be 1-64 characters")
	}
	if len(password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	if len(password) > 72 {
		return fmt.Errorf("password must be at most 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	data, err := json.Marshal(credentials{Username: username, Hash: string(hash)})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gui-auth-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// auth holds login state for a Server.
type auth struct {
	file string       // credentials file ("" = none)
	env  *credentials // from GHOSTWIRE_GUI_USER / GHOSTWIRE_GUI_PASSWORD, if set

	mu          sync.Mutex
	sessions    map[string]time.Time // session ID -> expiry
	failures    int
	lockedUntil time.Time
}

func newAuth(file string) *auth {
	a := &auth{file: file, sessions: make(map[string]time.Time)}
	user, pass := os.Getenv("GHOSTWIRE_GUI_USER"), os.Getenv("GHOSTWIRE_GUI_PASSWORD")
	if user != "" && pass != "" && len(pass) <= 72 {
		if hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcryptCost); err == nil {
			a.env = &credentials{Username: user, Hash: string(hash)}
		}
	}
	return a
}

// current returns the configured login, or nil if none has been set. The file
// is read each time so `ghostwire gui passwd` takes effect without a restart.
func (a *auth) current() *credentials {
	if a.file != "" {
		if data, err := os.ReadFile(a.file); err == nil {
			var c credentials
			if json.Unmarshal(data, &c) == nil && c.Username != "" && c.Hash != "" {
				return &c
			}
		}
	}
	return a.env
}

// login checks a username and password and returns a new session ID.
func (a *auth) login(username, password string) (string, error) {
	a.mu.Lock()
	if time.Now().Before(a.lockedUntil) {
		a.mu.Unlock()
		return "", fmt.Errorf("too many failed attempts; try again shortly")
	}
	a.mu.Unlock()

	c := a.current()
	if c == nil {
		return "", fmt.Errorf("no login has been set on this node")
	}
	// Always run the hash comparison, so a wrong username takes as long as a
	// wrong password.
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(c.Username)) == 1
	passOK := bcrypt.CompareHashAndPassword([]byte(c.Hash), []byte(password)) == nil

	a.mu.Lock()
	defer a.mu.Unlock()
	if !userOK || !passOK {
		a.failures++
		if a.failures >= loginMaxFailures {
			a.failures = 0
			a.lockedUntil = time.Now().Add(loginLockout)
		}
		return "", fmt.Errorf("wrong username or password")
	}
	a.failures = 0

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	now := time.Now()
	for k, exp := range a.sessions {
		if now.After(exp) {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = now.Add(sessionTTL)
	return id, nil
}

func (a *auth) valid(id string) bool {
	if id == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[id]
	if !ok || time.Now().After(exp) {
		delete(a.sessions, id)
		return false
	}
	return true
}

func (a *auth) logout(id string) {
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
}

// sameOrigin reports whether a browser request came from this server's own
// page. Requests without an Origin header (curl, the CLI) pass: they carry no
// ambient cookie a third-party page could abuse.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

// sessionValid reports whether the request carries a live session cookie. For
// anything that changes state it must also come from our own page.
func (s *Server) sessionValid(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || !s.auth.valid(c.Value) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
		return false
	}
	return true
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	id, err := s.auth.login(req.Username, req.Password)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"username": req.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.auth.logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// handleSession tells the page whether it is signed in, and whether a login
// exists at all (so it can say how to create one).
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{
		"authenticated": s.sessionValid(r),
		"configured":    s.auth.current() != nil,
	})
}

// LoginConfigured reports whether a UI login has been set.
func (s *Server) LoginConfigured() bool { return s.auth.current() != nil }
