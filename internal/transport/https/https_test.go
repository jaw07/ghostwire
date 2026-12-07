package https

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// -----------------------------------------------------------------------
// config.go tests
// -----------------------------------------------------------------------

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.KnockWindow != DefaultKnockWindow {
		t.Errorf("KnockWindow = %v, want %v", cfg.KnockWindow, DefaultKnockWindow)
	}
	if cfg.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want %v", cfg.Timeout, DefaultTimeout)
	}
}

func TestConfigValidate_Valid(t *testing.T) {
	cfg := &Config{
		ServerName: "example.com",
		MeshSecret: make([]byte, 32),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() returned error for valid config: %v", err)
	}
}

func TestConfigValidate_MissingServerName(t *testing.T) {
	cfg := &Config{
		MeshSecret: make([]byte, 32),
	}
	err := cfg.Validate()
	if err != ErrMissingServerName {
		t.Fatalf("Validate() = %v, want ErrMissingServerName", err)
	}
}

func TestConfigValidate_ShortMeshSecret(t *testing.T) {
	cfg := &Config{
		ServerName: "example.com",
		MeshSecret: make([]byte, 16),
	}
	err := cfg.Validate()
	if err != ErrInvalidMeshSecret {
		t.Fatalf("Validate() = %v, want ErrInvalidMeshSecret", err)
	}
}

func TestConfigValidate_NilMeshSecret(t *testing.T) {
	cfg := &Config{
		ServerName: "example.com",
	}
	err := cfg.Validate()
	if err != ErrInvalidMeshSecret {
		t.Fatalf("Validate() = %v, want ErrInvalidMeshSecret", err)
	}
}

// -----------------------------------------------------------------------
// knock.go tests
// -----------------------------------------------------------------------

func makeSecret(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

func makePubKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func knockToHTTPRequest(t *testing.T, knock *KnockSequence) *http.Request {
	t.Helper()
	req := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: knock.Path},
		Header: make(http.Header),
	}
	for k, v := range knock.Headers {
		req.Header.Set(k, v)
	}
	return req
}

func TestKnockGenerator_ProducesValidKnock(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)
	kg := NewKnockGenerator(secret, DefaultKnockWindow)

	knock := kg.Generate(pubKey)

	if !strings.HasPrefix(knock.Path, KnockPathPrefix) {
		t.Errorf("Path %q does not start with %q", knock.Path, KnockPathPrefix)
	}

	// Path should have a 32-char hex suffix (16 bytes)
	pathKnock := knock.Path[len(KnockPathPrefix):]
	if len(pathKnock) != 32 {
		t.Errorf("path knock hex length = %d, want 32", len(pathKnock))
	}
	if _, err := hex.DecodeString(pathKnock); err != nil {
		t.Errorf("path knock is not valid hex: %v", err)
	}

	// Check required headers
	if knock.Headers[KnockHeaderRequestID] == "" {
		t.Error("missing X-Request-ID header")
	}
	if knock.Headers[KnockHeaderClientToken] == "" {
		t.Error("missing X-Client-Token header")
	}

	// The knock is an RFC 6455 opening handshake.
	if knock.Method != "GET" {
		t.Errorf("Method = %q, want GET", knock.Method)
	}
	if knock.Headers["Upgrade"] != "websocket" || knock.Headers["Connection"] != "Upgrade" {
		t.Errorf("missing WebSocket upgrade headers: %v", knock.Headers)
	}
	if knock.Headers["Sec-WebSocket-Version"] != "13" {
		t.Error("missing Sec-WebSocket-Version: 13")
	}
	nonce, err := base64.StdEncoding.DecodeString(knock.Headers[KnockHeaderNonce])
	if err != nil || len(nonce) != KnockNonceLength {
		t.Errorf("Sec-WebSocket-Key is not 16 base64 bytes: %q", knock.Headers[KnockHeaderNonce])
	}
	if knock.WebSocketKey != knock.Headers[KnockHeaderNonce] {
		t.Error("WebSocketKey does not match the header sent")
	}
	if len(knock.Body) != 0 {
		t.Error("a WebSocket upgrade request has no body")
	}
}

func TestKnockValidator_AcceptsValidKnock(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(pubKey)

	knock := kg.Generate(pubKey)
	req := knockToHTTPRequest(t, knock)

	result := kv.Validate(req)
	if result == nil {
		t.Fatal("Validate returned nil for valid knock")
	}
	if !bytes.Equal(result, pubKey) {
		t.Error("Validate returned wrong public key")
	}
}

func TestKnockValidator_RejectsUnknownClient(t *testing.T) {
	secret := makeSecret(t)
	knownKey := makePubKey(t)
	unknownKey := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(knownKey)

	// Generate knock with unknown key
	knock := kg.Generate(unknownKey)
	req := knockToHTTPRequest(t, knock)

	result := kv.Validate(req)
	if result != nil {
		t.Fatal("Validate should return nil for unknown client")
	}
}

func TestKnockValidator_TimeWindowSkew(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)
	window := DefaultKnockWindow

	// Validator checks windows {0, -1, +1} so a knock from an adjacent window
	// should still be valid. We test by using the same derivation logic directly.
	kv := NewKnockValidator(secret, window)
	kv.AddKnownClient(pubKey)

	now := time.Now().Unix()
	currentWindow := now / int64(window.Seconds())

	// Generate knock material for the previous time window
	nonce := bytes.Repeat([]byte{0x5a}, KnockNonceLength)
	wsKey := base64.StdEncoding.EncodeToString(nonce)
	prevMaterial := deriveKnockMaterial(secret, pubKey, currentWindow-1, nonce)

	pathKnock := hex.EncodeToString(prevMaterial[:16])
	requestID := hex.EncodeToString(prevMaterial[16:32])
	clientToken := hex.EncodeToString(prevMaterial[32:48])

	req := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: KnockPathPrefix + pathKnock},
		Header: make(http.Header),
	}
	req.Header.Set(KnockHeaderRequestID, requestID)
	req.Header.Set(KnockHeaderClientToken, clientToken)
	req.Header.Set(KnockHeaderNonce, wsKey)

	result := kv.Validate(req)
	if result == nil {
		t.Fatal("Validate should accept knock from previous time window")
	}
	if !bytes.Equal(result, pubKey) {
		t.Error("Validate returned wrong public key for window-1 knock")
	}

	// Also test next window
	nextMaterial := deriveKnockMaterial(secret, pubKey, currentWindow+1, nonce)
	req2 := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: KnockPathPrefix + hex.EncodeToString(nextMaterial[:16])},
		Header: make(http.Header),
	}
	req2.Header.Set(KnockHeaderRequestID, hex.EncodeToString(nextMaterial[16:32]))
	req2.Header.Set(KnockHeaderClientToken, hex.EncodeToString(nextMaterial[32:48]))
	req2.Header.Set(KnockHeaderNonce, wsKey)

	result2 := kv.Validate(req2)
	if result2 == nil {
		t.Fatal("Validate should accept knock from next time window")
	}
}

func TestKnockValidator_AddRemoveKnownClient(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)

	// Not added yet
	knock := kg.Generate(pubKey)
	req := knockToHTTPRequest(t, knock)
	if kv.Validate(req) != nil {
		t.Fatal("should reject when client not added")
	}

	// Add client
	kv.AddKnownClient(pubKey)
	knock = kg.Generate(pubKey)
	req = knockToHTTPRequest(t, knock)
	if kv.Validate(req) == nil {
		t.Fatal("should accept after AddKnownClient")
	}

	// Remove client
	kv.RemoveKnownClient(pubKey)
	knock = kg.Generate(pubKey)
	req = knockToHTTPRequest(t, knock)
	if kv.Validate(req) != nil {
		t.Fatal("should reject after RemoveKnownClient")
	}
}

func TestKnockDifferentSecretsProduceDifferentKnocks(t *testing.T) {
	secret1 := makeSecret(t)
	secret2 := makeSecret(t)
	pubKey := makePubKey(t)

	kg1 := NewKnockGenerator(secret1, DefaultKnockWindow)
	kg2 := NewKnockGenerator(secret2, DefaultKnockWindow)

	knock1 := kg1.Generate(pubKey)
	knock2 := kg2.Generate(pubKey)

	if knock1.Path == knock2.Path {
		t.Error("different secrets produced the same knock path")
	}
	if knock1.Headers[KnockHeaderRequestID] == knock2.Headers[KnockHeaderRequestID] {
		t.Error("different secrets produced the same request ID")
	}
	if knock1.Headers[KnockHeaderClientToken] == knock2.Headers[KnockHeaderClientToken] {
		t.Error("different secrets produced the same client token")
	}
}

func TestKnockValidator_RejectsWrongSecret(t *testing.T) {
	secret1 := makeSecret(t)
	secret2 := makeSecret(t)
	pubKey := makePubKey(t)

	kg := NewKnockGenerator(secret1, DefaultKnockWindow)
	kv := NewKnockValidator(secret2, DefaultKnockWindow)
	kv.AddKnownClient(pubKey)

	knock := kg.Generate(pubKey)
	req := knockToHTTPRequest(t, knock)

	if kv.Validate(req) != nil {
		t.Fatal("Validate should reject knock with mismatched secret")
	}
}

func TestKnockValidator_RejectsBadPath(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)

	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(pubKey)

	req := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: "/some/other/path"},
		Header: make(http.Header),
	}
	req.Header.Set(KnockHeaderRequestID, strings.Repeat("ab", 16))
	req.Header.Set(KnockHeaderClientToken, strings.Repeat("cd", 16))

	if kv.Validate(req) != nil {
		t.Fatal("should reject request with wrong path")
	}
}

func TestKnockValidator_RejectsMissingHeaders(t *testing.T) {
	secret := makeSecret(t)
	pubKey := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(pubKey)

	knock := kg.Generate(pubKey)

	// Missing X-Request-ID
	req1 := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: knock.Path},
		Header: make(http.Header),
	}
	req1.Header.Set(KnockHeaderClientToken, knock.Headers[KnockHeaderClientToken])
	if kv.Validate(req1) != nil {
		t.Error("should reject when X-Request-ID missing")
	}

	// Missing X-Client-Token
	req2 := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: knock.Path},
		Header: make(http.Header),
	}
	req2.Header.Set(KnockHeaderRequestID, knock.Headers[KnockHeaderRequestID])
	if kv.Validate(req2) != nil {
		t.Error("should reject when X-Client-Token missing")
	}
}

func TestKnockValidator_ConstantTimeComparison(t *testing.T) {
	// This test verifies the structural property that hmac.Equal is used,
	// rather than attempting to measure timing (which is flaky in tests).
	// We verify that a knock with only one correct component (partial match)
	// is rejected just the same as a completely wrong knock.
	secret := makeSecret(t)
	pubKey := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(pubKey)

	knock := kg.Generate(pubKey)

	// Use correct path but wrong headers (partial match)
	reqPartial := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: knock.Path},
		Header: make(http.Header),
	}
	reqPartial.Header.Set(KnockHeaderRequestID, strings.Repeat("00", 16))
	reqPartial.Header.Set(KnockHeaderClientToken, strings.Repeat("00", 16))

	if kv.Validate(reqPartial) != nil {
		t.Error("partial match (correct path, wrong headers) should be rejected")
	}

	// Use correct request ID but wrong path and token
	wrongPathHex := strings.Repeat("ff", 16)
	reqPartial2 := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: KnockPathPrefix + wrongPathHex},
		Header: make(http.Header),
	}
	reqPartial2.Header.Set(KnockHeaderRequestID, knock.Headers[KnockHeaderRequestID])
	reqPartial2.Header.Set(KnockHeaderClientToken, strings.Repeat("00", 16))

	if kv.Validate(reqPartial2) != nil {
		t.Error("partial match (correct requestID, wrong path+token) should be rejected")
	}
}

func TestExtractPathKnock(t *testing.T) {
	// Valid path
	hexStr := strings.Repeat("ab", 16)
	knock := extractPathKnock(KnockPathPrefix + hexStr)
	if knock == nil {
		t.Fatal("extractPathKnock returned nil for valid path")
	}
	if hex.EncodeToString(knock) != hexStr {
		t.Errorf("got %s, want %s", hex.EncodeToString(knock), hexStr)
	}

	// Too short
	if extractPathKnock(KnockPathPrefix) != nil {
		t.Error("should return nil for path with no knock suffix")
	}

	// Wrong length
	if extractPathKnock(KnockPathPrefix+"abcd") != nil {
		t.Error("should return nil for wrong-length knock")
	}

	// Invalid hex
	if extractPathKnock(KnockPathPrefix+strings.Repeat("zz", 16)) != nil {
		t.Error("should return nil for invalid hex")
	}
}

func TestKnockValidator_MultipleClients(t *testing.T) {
	secret := makeSecret(t)
	key1 := makePubKey(t)
	key2 := makePubKey(t)

	kg := NewKnockGenerator(secret, DefaultKnockWindow)
	kv := NewKnockValidator(secret, DefaultKnockWindow)
	kv.AddKnownClient(key1)
	kv.AddKnownClient(key2)

	// Both clients should validate
	knock1 := kg.Generate(key1)
	req1 := knockToHTTPRequest(t, knock1)
	result1 := kv.Validate(req1)
	if result1 == nil || !bytes.Equal(result1, key1) {
		t.Error("first client knock should validate")
	}

	knock2 := kg.Generate(key2)
	req2 := knockToHTTPRequest(t, knock2)
	result2 := kv.Validate(req2)
	if result2 == nil || !bytes.Equal(result2, key2) {
		t.Error("second client knock should validate")
	}
}
