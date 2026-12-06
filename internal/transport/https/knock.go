package https

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	// KnockPathPrefix is the API path prefix for knock requests
	KnockPathPrefix = "/api/v1/telemetry/"

	// KnockHeaderRequestID is the knock request ID header
	KnockHeaderRequestID = "X-Request-ID"

	// KnockHeaderClientToken is the knock client token header
	KnockHeaderClientToken = "X-Client-Token"

	// KnockHeaderTimestamp is the timestamp header
	KnockHeaderTimestamp = "X-Timestamp"

	// KnockHeaderNonce carries the per-attempt nonce. It is the standard
	// WebSocket opening-handshake key header: 16 random bytes, base64.
	KnockHeaderNonce = "Sec-WebSocket-Key"

	// KnockNonceLength is the decoded length of the nonce.
	KnockNonceLength = 16

	// KnockMaterialLength is the total length of derived knock material
	KnockMaterialLength = 64

	// knockSalt versions the derivation. v2 mixes a per-attempt nonce into
	// the HKDF info, so two knocks in one time window differ; v1 knocks were
	// identical within a window, which made the replay cache reject a
	// legitimate reconnect for up to a full window.
	knockSalt = "ghostwire-knock-v2"

	// wsHandshakeGUID is the fixed GUID from RFC 6455 section 1.3.
	wsHandshakeGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// WebSocketAccept computes the Sec-WebSocket-Accept value for a
// Sec-WebSocket-Key, per RFC 6455 section 4.2.2.
func WebSocketAccept(key string) string {
	h := sha1.Sum([]byte(key + wsHandshakeGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// KnockSession is what both ends derive from an accepted knock.
type KnockSession struct {
	// PeerKey is the client's public key (server side only).
	PeerKey []byte
	// LenMask masks the real-length field of tunnel frames. It is derived
	// from the knock material rather than sent on the wire, so every byte
	// after the upgrade is a well-formed WebSocket frame.
	LenMask [2]byte
	// WebSocketKey is the client's Sec-WebSocket-Key, needed to answer the
	// upgrade with the matching Sec-WebSocket-Accept.
	WebSocketKey string
}

// KnockGenerator creates knock sequences for authentication
type KnockGenerator struct {
	meshSecret []byte
	window     time.Duration
}

// NewKnockGenerator creates a new knock generator
func NewKnockGenerator(meshSecret []byte, window time.Duration) *KnockGenerator {
	return &KnockGenerator{
		meshSecret: meshSecret,
		window:     window,
	}
}

// KnockSequence represents a complete knock authentication request
type KnockSequence struct {
	Method    string
	Path      string
	Headers   map[string]string
	Body      []byte
	Timestamp int64

	// LenMask is the frame length mask this knock establishes (see
	// KnockSession.LenMask).
	LenMask [2]byte
	// WebSocketKey is the Sec-WebSocket-Key sent, for checking the reply.
	WebSocketKey string
}

// Generate creates a knock sequence for the given public key
func (kg *KnockGenerator) Generate(clientPubKey []byte) *KnockSequence {
	timestamp := time.Now().Unix()
	windowSecs := int64(kg.window.Seconds())
	if windowSecs <= 0 {
		windowSecs = 30 // fallback
	}
	window := timestamp / windowSecs

	// A fresh nonce per attempt: it doubles as the WebSocket handshake key.
	nonce := make([]byte, KnockNonceLength)
	if _, err := rand.Read(nonce); err != nil {
		// crypto/rand does not fail on supported platforms; a zero nonce
		// would only cost the per-attempt uniqueness, not authentication.
		nonce = make([]byte, KnockNonceLength)
	}
	wsKey := base64.StdEncoding.EncodeToString(nonce)

	// Derive knock material using HKDF
	knockMaterial := deriveKnockMaterial(kg.meshSecret, clientPubKey, window, nonce)

	// Split material into components
	pathKnock := knockMaterial[:16]
	requestID := knockMaterial[16:32]
	clientToken := knockMaterial[32:48]

	// The request is a genuine RFC 6455 opening handshake, so it survives
	// HTTP intermediaries (CDNs, reverse proxies) that only pass WebSocket
	// upgrades through.
	return &KnockSequence{
		Method: "GET",
		Path:   fmt.Sprintf("%s%s", KnockPathPrefix, hex.EncodeToString(pathKnock)),
		Headers: map[string]string{
			"Upgrade":               "websocket",
			"Connection":            "Upgrade",
			"Sec-WebSocket-Version": "13",
			KnockHeaderNonce:        wsKey,
			KnockHeaderRequestID:    hex.EncodeToString(requestID),
			KnockHeaderClientToken:  hex.EncodeToString(clientToken),
		},
		Timestamp:    timestamp,
		LenMask:      [2]byte{knockMaterial[48], knockMaterial[49]},
		WebSocketKey: wsKey,
	}
}

// deriveKnockMaterial derives the knock material using HKDF. The info binds
// the client's public key, the time window and the per-attempt nonce.
func deriveKnockMaterial(meshSecret, clientPubKey []byte, window int64, nonce []byte) []byte {
	info := make([]byte, 0, len(clientPubKey)+8+len(nonce))
	info = append(info, clientPubKey...)
	info = binary.BigEndian.AppendUint64(info, uint64(window))
	info = append(info, nonce...)

	reader := hkdf.New(sha256.New, meshSecret, []byte(knockSalt), info)

	material := make([]byte, KnockMaterialLength)
	io.ReadFull(reader, material)

	return material
}

// KnockValidator validates knock sequences
type KnockValidator struct {
	meshSecret   []byte
	window       time.Duration
	clockSkew    time.Duration
	knownClients map[string][]byte // pubKeyHex -> pubKey
	clientsMu    sync.RWMutex      // guards knownClients (peers are added from gossip while connections validate)
	seenKnocks   map[string]int64  // knockHex -> expiry unix timestamp
	seenMu       sync.Mutex
}

// NewKnockValidator creates a new knock validator
func NewKnockValidator(meshSecret []byte, window time.Duration) *KnockValidator {
	return &KnockValidator{
		meshSecret:   meshSecret,
		window:       window,
		clockSkew:    60 * time.Second,
		knownClients: make(map[string][]byte),
		seenKnocks:   make(map[string]int64),
	}
}

// AddKnownClient adds a client public key for validation
func (kv *KnockValidator) AddKnownClient(pubKey []byte) {
	kv.clientsMu.Lock()
	defer kv.clientsMu.Unlock()
	kv.knownClients[hex.EncodeToString(pubKey)] = pubKey
}

// RemoveKnownClient removes a client public key
func (kv *KnockValidator) RemoveKnownClient(pubKey []byte) {
	kv.clientsMu.Lock()
	defer kv.clientsMu.Unlock()
	delete(kv.knownClients, hex.EncodeToString(pubKey))
}

// Validate checks if a request contains a valid knock sequence
// Returns the client public key if valid, nil otherwise
func (kv *KnockValidator) Validate(req *http.Request) []byte {
	if session := kv.ValidateSession(req); session != nil {
		return session.PeerKey
	}
	return nil
}

// ValidateSession checks a knock and, if it is valid, returns the session
// parameters it establishes. It returns nil for an invalid or replayed knock.
func (kv *KnockValidator) ValidateSession(req *http.Request) *KnockSession {
	// Defensive: never dereference a nil URL (a malformed request can produce
	// one); the request parser should already reject these.
	if req == nil || req.URL == nil {
		return nil
	}

	wsKey := req.Header.Get(KnockHeaderNonce)
	nonce, err := base64.StdEncoding.DecodeString(wsKey)
	if err != nil || len(nonce) != KnockNonceLength {
		return nil
	}
	// Extract knock components from request
	pathKnock := extractPathKnock(req.URL.Path)
	if pathKnock == nil {
		return nil
	}

	requestID, err := hex.DecodeString(req.Header.Get(KnockHeaderRequestID))
	if err != nil || len(requestID) != 16 {
		return nil
	}

	clientToken, err := hex.DecodeString(req.Header.Get(KnockHeaderClientToken))
	if err != nil || len(clientToken) != 16 {
		return nil
	}

	// Combine knock parts
	presentedKnock := make([]byte, 48)
	copy(presentedKnock[0:16], pathKnock)
	copy(presentedKnock[16:32], requestID)
	copy(presentedKnock[32:48], clientToken)

	// Reject replayed knocks
	knockKey := hex.EncodeToString(presentedKnock)
	kv.seenMu.Lock()
	// Prune expired entries
	now := time.Now().Unix()
	for k, expiry := range kv.seenKnocks {
		if now > expiry {
			delete(kv.seenKnocks, k)
		}
	}
	if _, seen := kv.seenKnocks[knockKey]; seen {
		kv.seenMu.Unlock()
		return nil // Replay rejected
	}
	kv.seenMu.Unlock()

	windowSecs := int64(kv.window.Seconds())
	if windowSecs <= 0 {
		windowSecs = 30
	}
	currentWindow := now / windowSecs

	// Snapshot the client set: peers are registered concurrently by gossip.
	kv.clientsMu.RLock()
	clients := make([][]byte, 0, len(kv.knownClients))
	for _, k := range kv.knownClients {
		clients = append(clients, k)
	}
	kv.clientsMu.RUnlock()

	// Try current and adjacent windows (for clock skew)
	for _, windowOffset := range []int64{0, -1, 1} {
		window := currentWindow + windowOffset

		// Try each known client
		for _, clientPubKey := range clients {
			expectedKnock := deriveKnockMaterial(kv.meshSecret, clientPubKey, window, nonce)

			// Constant-time comparison to prevent timing attacks
			if hmac.Equal(presentedKnock, expectedKnock[:48]) {
				// Mark as used — kept for 3 windows, covering the {W-1, W, W+1} skew range
				// Re-check under the lock so two concurrent copies of the
				// same knock cannot both be accepted.
				kv.seenMu.Lock()
				if _, seen := kv.seenKnocks[knockKey]; seen {
					kv.seenMu.Unlock()
					return nil
				}
				kv.seenKnocks[knockKey] = now + windowSecs*3
				kv.seenMu.Unlock()
				return &KnockSession{
					PeerKey:      clientPubKey,
					LenMask:      [2]byte{expectedKnock[48], expectedKnock[49]},
					WebSocketKey: wsKey,
				}
			}
		}
	}

	return nil
}

// extractPathKnock extracts the knock from the URL path
func extractPathKnock(path string) []byte {
	if len(path) <= len(KnockPathPrefix) {
		return nil
	}

	knockHex := path[len(KnockPathPrefix):]
	if len(knockHex) != 32 { // 16 bytes = 32 hex chars
		return nil
	}

	knock, err := hex.DecodeString(knockHex)
	if err != nil {
		return nil
	}

	return knock
}
