package gui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// authServer returns a started-enough server (handlers only) with a login set.
func authServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), AuthFileName)
	s, err := New(&Config{AuthFile: file})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)
	mux.HandleFunc("/api/session", s.handleSession)
	mux.Handle("/api/", s.authMiddleware(http.HandlerFunc(s.api.ServeHTTP)))
	return s, mux, file
}

func do(h http.Handler, method, path, body string, hdr map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:9999"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func loginCookie(t *testing.T, h http.Handler, user, pass string) (*http.Cookie, int) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	rec := do(h, "POST", "/api/login", string(body), nil, nil)
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c, rec.Code
		}
	}
	return nil, rec.Code
}

func TestLoginFlow(t *testing.T) {
	_, h, file := authServer(t)

	// Nothing set yet: the API is closed and nobody can sign in.
	if rec := do(h, "GET", "/api/status", "", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API call: %d", rec.Code)
	}
	if c, code := loginCookie(t, h, "admin", "whatever-password"); c != nil || code != http.StatusUnauthorized {
		t.Fatalf("login with no credentials configured: cookie=%v code=%d", c, code)
	}

	if err := SetCredentials(file, "pilot", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(file); bytes.Contains(data, []byte("correct horse")) {
		t.Fatal("the password is stored in the clear")
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0600 {
		t.Errorf("credentials file mode %o, want 600", info.Mode().Perm())
	}

	if c, _ := loginCookie(t, h, "pilot", "wrong password"); c != nil {
		t.Fatal("signed in with the wrong password")
	}
	if c, _ := loginCookie(t, h, "someone", "correct horse battery"); c != nil {
		t.Fatal("signed in with the wrong username")
	}
	c, code := loginCookie(t, h, "pilot", "correct horse battery")
	if c == nil || code != http.StatusOK {
		t.Fatalf("correct login refused: %d", code)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie is not HttpOnly + SameSite=Strict: %+v", c)
	}

	if rec := do(h, "GET", "/api/status", "", nil, c); rec.Code != http.StatusOK {
		t.Fatalf("API call with a session: %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/status", "", nil, &http.Cookie{Name: sessionCookie, Value: "forged"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("API call with a forged session: %d", rec.Code)
	}

	do(h, "POST", "/api/logout", "", nil, c)
	if rec := do(h, "GET", "/api/status", "", nil, c); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session still valid after sign-out: %d", rec.Code)
	}
}

// A page on another origin must not be able to act with the user's session.
func TestSessionRejectsCrossOriginWrites(t *testing.T) {
	_, h, file := authServer(t)
	SetCredentials(file, "pilot", "correct horse battery")
	c, _ := loginCookie(t, h, "pilot", "correct horse battery")

	evil := map[string]string{"Origin": "http://evil.example", "Content-Type": "application/json"}
	if rec := do(h, "POST", "/api/chat", `{"text":"x"}`, evil, c); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-origin write with a session cookie: %d", rec.Code)
	}
	own := map[string]string{"Origin": "http://127.0.0.1:9999", "Content-Type": "application/json"}
	if rec := do(h, "POST", "/api/chat", `{"text":"x"}`, own, c); rec.Code == http.StatusUnauthorized {
		t.Fatalf("same-origin write refused: %d", rec.Code)
	}
	body := `{"username":"pilot","password":"correct horse battery"}`
	if rec := do(h, "POST", "/api/login", body, evil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin login: %d", rec.Code)
	}
}

func TestLoginLockout(t *testing.T) {
	s, h, file := authServer(t)
	SetCredentials(file, "pilot", "correct horse battery")
	for i := 0; i < loginMaxFailures; i++ {
		loginCookie(t, h, "pilot", "guess-number-"+string(rune('a'+i)))
	}
	if c, _ := loginCookie(t, h, "pilot", "correct horse battery"); c != nil {
		t.Fatal("the correct password worked during the lockout")
	}
	s.auth.mu.Lock()
	s.auth.lockedUntil = s.auth.lockedUntil.Add(-2 * loginLockout)
	s.auth.mu.Unlock()
	if c, _ := loginCookie(t, h, "pilot", "correct horse battery"); c == nil {
		t.Fatal("still locked out after the lockout expired")
	}
}

// Programs keep using the API token; it does not depend on a login existing.
func TestAPITokenStillWorks(t *testing.T) {
	s, h, _ := authServer(t)
	if rec := do(h, "GET", "/api/status", "", map[string]string{"Authorization": "Bearer " + s.AuthToken()}, nil); rec.Code != http.StatusOK {
		t.Fatalf("bearer token: %d", rec.Code)
	}
}

func TestSetCredentialsValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), AuthFileName)
	if SetCredentials(file, "", "long enough password") == nil {
		t.Error("empty username accepted")
	}
	if SetCredentials(file, "pilot", "short") == nil {
		t.Error("7-character password accepted")
	}
	if SetCredentials(file, "pilot", strings.Repeat("x", 73)) == nil {
		t.Error("password longer than bcrypt handles accepted")
	}
}

// The forwards API passes requests to the daemon's handlers and lists live.
func TestForwardsAPI(t *testing.T) {
	s, h, _ := authServer(t)
	var have []map[string]interface{}
	s.SetForwardHandlers(
		func(name, protocol, listen, target string) error {
			have = append(have, map[string]interface{}{"name": name, "protocol": protocol, "listen_addr": listen, "target_addr": target})
			return nil
		},
		func(name string) error { have = nil; return nil },
		func() []map[string]interface{} { return have },
	)
	bearer := map[string]string{"Authorization": "Bearer " + s.AuthToken(), "Content-Type": "application/json"}

	if rec := do(h, "POST", "/api/forwards", `{"name":"cam","protocol":"udp","listen_addr":"127.0.0.1:8554","target_addr":"10.100.0.2:8554"}`, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated create: %d", rec.Code)
	}
	if rec := do(h, "POST", "/api/forwards", `{"name":"cam","protocol":"udp","listen_addr":"127.0.0.1:8554","target_addr":"10.100.0.2:8554"}`, bearer, nil); rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	rec := do(h, "GET", "/api/forwards", "", bearer, nil)
	var got []map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got) != 1 || got[0]["target_addr"] != "10.100.0.2:8554" || got[0]["protocol"] != "udp" {
		t.Fatalf("list: %s", rec.Body)
	}
	if rec := do(h, "DELETE", "/api/forwards?name=cam", "", bearer, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/forwards", "", bearer, nil); strings.TrimSpace(rec.Body.String()) != "null" && strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("list after delete: %s", rec.Body)
	}
}
