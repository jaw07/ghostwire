# ghostwire

Mesh VPN with traffic obfuscation. WireGuard tunnels wrapped in WebSocket-framed HTTPS to evade DPI. SWIM gossip for peer discovery. CEL policy engine. 24-hour auto-rotating certificates.

## Building

Go 1.26+ (go.mod pins toolchain go1.26.9; `go` downloads it automatically).

```bash
make build          # current platform
make release        # linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64
make test           # tests with race detector
```

## Usage

```bash
# Initialize mesh (generates CA, admin cert, encrypted config)
# --advertise sets the host:port enrolling nodes dial for the transport when it
# differs from the local listen address (behind a tunnel/NAT). Optional.
ghostwire init --mesh-name ops --server-name vpn.example.com --listen :8443 \
  --advertise vpn.example.com:443

# Start daemon (WireGuard tunnel + gossip + transport listener + GUI)
ghostwire up -f

# Create enrollment token against the RUNNING daemon (no passphrase, honored
# immediately). enroll create still works offline against the encrypted config.
# enroll list / enroll revoke <id-prefix> manage tokens offline (with the daemon
# stopped: a running daemon holds its own copy and overwrites the file).
ghostwire token create --role operator --expires 1h

# Join from another node
ghostwire join --token gw_enroll_... --endpoint vpn.example.com:8443

# Emergency wipe (stops the daemon, then overwrite + rename + delete)
ghostwire panic --wipe-all --force
```

GUI runs on `127.0.0.1:9999` (loopback only) with token auth, printed at startup.

### Low-latency (peer-to-peer) mode

The default transport, `https-mimic`, carries WireGuard inside a TLS/TCP stream.
That hides the tunnel but adds TCP's head-of-line blocking: one lost segment
stalls everything behind it, which shows up as stutter on live video. Where the
underlay allows UDP, use the direct transport instead:

```bash
ghostwire init --mesh-name ops --transport direct --wg-port 51820 --listen :8443
```

Every node then runs plain WireGuard UDP on the one mesh-wide port and peers
talk to each other directly. The transport is chosen per mesh at `init` and
inherited by every node that joins. At least one side of each pair must be
reachable (public address or forwarded UDP port), or both must reach a relay
(see Relay and NAT below).

`ghostwire up --advertise-ip <ip>` (or `GHOSTWIRE_ADVERTISE_IP`) sets the
underlay address a node announces to its peers. Set it on a VPS behind 1:1 NAT
(to the public IP) or when the mesh runs across another overlay such as
Cloudflare Mesh or a site VPN (to that overlay's address); otherwise the node
announces the first private address it finds.

### Non-interactive / headless

All commands that need the config passphrase read it from `GHOSTWIRE_PASSPHRASE`
or `GHOSTWIRE_PASSPHRASE_FILE` (e.g. a mounted secret) before falling back to an
interactive prompt — so `init`/`up`/`join`/`enroll`/`status`/`token` all run
without a TTY. See [deploy/k8s](deploy/k8s/README.md) for a Kubernetes example.

## Architecture

```
CLI
  init | join | up | down | status | enroll | token | panic | version
Mesh
  SWIM gossip (UDP 7947, HMAC-SHA256, replay dedup)
  Path selection: direct when possible, through a relay when not (see Relay and NAT)
  Hole punching via addresses a relay observes; the STUN code in internal/routing is unused
  Policy engine (CEL, default-deny; observe-only unless GHOSTWIRE_POLICY_ENFORCE=1)
  Certificate renewal over the mesh (nodes via /renew, admin renews itself)
  Gossip membership bound to CA-signed certificates
Transport
  HTTPS-mimic: TLS 1.3 -> HTTP POST knock -> 101 WebSocket upgrade -> binary frames
  Direct UDP: peer-to-peer WireGuard on one mesh-wide port (lowest latency)
  Hybrid: direct UDP that also accepts HTTPS-mimic connections (no automatic fallback yet)
  QUIC, domain fronting, DNS-over-HTTPS: packages exist, not wired into the daemon
Tunnel
  WireGuard via wireguard-go
  Custom conn.Bind routes packets through transport layer
  Peers added dynamically via gossip callbacks
Crypto
  Ed25519 signing, X25519 key agreement
  age + scrypt config encryption
  Hybrid X25519 + Kyber-768 (post-quantum): package exists, not wired into the daemon
```

Also present under `internal/` but not yet started by `ghostwire up`: `attestation` (software binary-hash claims), `canary` (dead-man check-in), `secure` (mlock'd compartments), `logging` (encrypted rotating logs), and the timing-jitter and decoy-traffic halves of `obfuscation`.

## Transport protocol

Session flow as seen on the wire:

```
Client                                       Server
  |                                            |
  |-- TLS 1.3 ClientHello ------------------>  |
  |<- TLS 1.3 ServerHello + Finished --------> |
  |                                            |
  |-- GET /api/v1/telemetry/{knock} -------->  |  WebSocket opening handshake
  |   Host: {host}                             |  (RFC 6455); path and two
  |   Upgrade: websocket                       |  headers carry the HKDF tag
  |   Connection: Upgrade                      |
  |   Sec-WebSocket-Version: 13                |
  |   Sec-WebSocket-Key: {base64 nonce}        |  16 random bytes per attempt
  |   X-Request-ID: {hex}                      |
  |   X-Client-Token: {hex}                    |
  |                                            |
  |<- 101 Switching Protocols ---------------  |  WebSocket upgrade
  |   Upgrade: websocket                       |
  |   Sec-WebSocket-Accept: {base64}           |  SHA-1(key + RFC GUID)
  |                                            |
  |== WebSocket binary frames ==============>  |  All subsequent traffic
  |   [0x82][len][MASK key][payload]           |  RFC 6455 + MASK bit
  |                                            |
  |   payload = [maskedLen:2][WG pkt][pad]     |  WG pkt + 4-64 rand
  |                                            |
```

### Knock derivation

```
mesh_secret     = 32 bytes (shared across mesh)
client_pubkey   = 32 bytes (X25519 public key)
time_window     = floor(unix_timestamp / window_seconds)
nonce           = 16 random bytes, sent as Sec-WebSocket-Key
info            = client_pubkey || BigEndian(time_window) || nonce

knock_material  = HKDF-SHA256(secret=mesh_secret, salt="ghostwire-knock-v2",
                              info=info, length=64)

path_knock      = knock_material[0:16]    -> hex-encoded in URL path
request_id      = knock_material[16:32]   -> X-Request-ID header
client_token    = knock_material[32:48]   -> X-Client-Token header
len_mask        = knock_material[48:50]   -> frame length mask (never sent)
```

Validation: server reads the nonce from the request and recomputes the knock for each known client across windows `{W, W-1, W+1}` (clock skew tolerance). Constant-time comparison. Used knocks are stored in a replay cache with TTL = 3 * window. Because every attempt has its own nonce, a node can reconnect immediately; a captured knock replayed verbatim is refused. The client checks that the reply is a 101 with the `Sec-WebSocket-Accept` matching its key; a rejected knock gets a 200 cover page.

This is knock **v2** and is not compatible with earlier builds (which sent a POST with a per-window knock): every node in a mesh must run the same version.

**Through a CDN / domain fronting.** The request is a genuine WebSocket upgrade and everything after it is well-formed WebSocket frames, so it can pass through an HTTP intermediary that proxies WebSockets. `transport.https.server_name` is the TLS SNI; `transport.https.host_header` (`init --host-header`) is the HTTP `Host`. Leave `host_header` empty for a direct connection, or set it to the real service name while `server_name` names the front domain. The client does not verify the TLS certificate it is shown (the WireGuard handshake inside authenticates the peer), and uses Go's standard TLS ClientHello rather than a browser fingerprint.

### WebSocket frame format

```
+--------+------+----------+----------+---------------------------------+
| Offset | Size | Field    | Value    | Notes                           |
+--------+------+----------+----------+---------------------------------+
| 0      | 1    | Opcode   | 0x82     | FIN=1, RSV=000, opcode=binary   |
| 1      | 1    | Len+Mask | 0x80|len | MASK bit set (client->server)   |
| 2      | 2    | ExtLen16 | uint16   | Only if Len field == 126        |
|  or 2  | 8    | ExtLen64 | uint64   | Only if Len field == 127        |
| var    | 4    | MaskKey  | random   | RFC 6455 masking key            |
+--------+------+----------+----------+---------------------------------+
|                   Masked payload (XOR'd with MaskKey)                 |
+--------+------+----------+----------+---------------------------------+
| +0     | 2    | RealLen  | XOR'd    | BigEndian(realLen) XOR lenMask  |
| +2     | var  | Data     | WG pkt   | WireGuard packet (realLen B)    |
| +2+rl  | var  | Padding  | random   | 4-64 bytes from crypto/rand     |
+--------+------+----------+----------+---------------------------------+

lenMask  = 2 bytes derived from the knock material by both ends (not sent)
MaskKey  = 4 random bytes per frame, per RFC 6455 Section 5.3
Padding length derived from crypto/rand (not from payload content)
```

DPI sees standard WebSocket binary frames. The XOR-masked length field prevents statistical correlation between frame size and payload size.

## PKI

### Certificate hierarchy

```
Root CA (Ed25519, 2-year validity, offline)
  Mesh ID = SHA-256(CA_public_key)       -- 32 bytes, identifies the mesh
  |
  +-- Node Certificate (Ed25519, 24-hour validity)
        Subject CN = node_id
        IPAddresses = [mesh_ip]
        Extensions:
          1.3.6.1.4.1.99999.1.1  NodeID          (string, non-critical)
          1.3.6.1.4.1.99999.1.2  Roles           (string[], critical)
          1.3.6.1.4.1.99999.1.3  AllowedNetworks (CIDR+direction, critical)
          1.3.6.1.4.1.99999.1.4  MeshID          (32 bytes, critical)
          1.3.6.1.4.1.99999.1.5  Compartment     (string, non-critical)
          1.3.6.1.4.1.99999.1.6  WGPubKey        (32 bytes X25519, non-critical)
```

### Enrollment flow

```
Admin                                            New Node
  |                                                |
  |  1. Generate token:                            |
  |     token = Sign(CA_key, {id, mesh_id,         |
  |       roles, not_before, not_after, max_uses}) |
  |                                                |
  |<--- TLS 1.3 handshake -------------------------| 2. Generate Ed25519 + X25519
  |     server cert signed by mesh CA,             |
  |     CA cert included in chain                  |
  |                                                | 3. Node pins the session:
  |                                                |    chain must contain a CA with
  |                                                |    SHA-256(pubkey) == token.mesh_id
  |                                                |    and the leaf must chain to it
  |                                                |
  |<--- POST /enroll {token, pubkey} --------------| 4. Token sent only after pin
  |                                                |
  |  5. Validate token signature                   |
  |     Check expiry, usage count                  |
  |     Allocate mesh IP                           |
  |     Issue X.509 certificate                    |
  |                                                |
  |--- {cert, ca_cert, peers, -------------------->| 6. Mesh config response
  |     mesh_secret, transport}                    |
  |                                                |
  |                                                | 7. Node re-verifies:
  |                                                |    SHA-256(ca_cert.pubkey)
  |                                                |      == token.mesh_id
  |                                                |    cert chains to ca_cert
```

Step 3 prevents MITM: the joining node has no CA bundle yet, so the system verifier is disabled and replaced by a `VerifyConnection` hook that pins the TLS chain to the mesh ID embedded in the token (session resumption is disabled so the hook always runs). The one-time enrollment token is never transmitted to an unpinned server. Step 7 repeats the check on the response body before any of it (mesh secret, assigned IP, peer list) is read or stored.

Tokens can be minted two ways:
- `ghostwire token create` — calls the **running daemon** over its loopback API. The token is added to the in-memory config, so the enrollment server honors it immediately (no restart) and the on-disk config is not decrypted a second time. Preferred for a live admin node.
- `ghostwire enroll create` — decrypts the admin config offline and appends the token. Use when no daemon is running; a running daemon won't see the new token until it reloads.

Node names must be 1-63 characters of letters, digits, `.`, `_` or `-`, and must be unique. A name already in use is refused unless the token was created for exactly that name (`token create --name <node>`), which is how a node whose certificate lapsed re-enrolls and keeps its mesh IP. The admin node's own name can never be re-issued.

A node's advertised transport endpoint comes from `Transport.HTTPS.AdvertiseEndpoint` (set via `init --advertise`) when present, otherwise the admin host + transport port.

### Certificate renewal

Node certificates live 24 hours and are renewed automatically once fewer than `cert_renewal_threshold` (default 6 h) remain.

- **Nodes** send the request below to the admin's enrollment server **through the tunnel** (the admin's mesh IP and the enrollment port), over TLS pinned to the mesh CA. The node installs the reply only if it is signed by the mesh CA, for its own node ID and its own key.
- **The admin** holds the CA and reissues its own certificate, at startup and hourly while running.

```
Node                                           Admin
  |                                              |
  |  nonce = random(16 bytes)                    |
  |  sig = Sign(node_key, "ghostwire-renew-v1:"  |
  |          "node_id:cert_hash:nonce:ts")       |
  |                                              |
  |-- POST /renew -----------------------------> |
  |   {certificate, node_id, cert_hash,          |
  |    nonce, ts, sig}                           |
  |                                              |
  |                    Certificate issued by     |
  |                    this CA, not expired by   |
  |                    more than 7 days          |
  |                    sig valid for the         |
  |                    certificate's own key     |
  |                    ts within 5 min, nonce    |
  |                    not seen before           |
  |                    node still in the peer    |
  |                    list with the same        |
  |                    WireGuard key             |
  |                                              |
  |<- {new_cert, expires_at} -----------------   |
  |   same key, roles, mesh IP                   |
```

The server keeps no per-node renewal state: the request carries the certificate being renewed. The membership check is what makes removal stick — a node dropped from the admin's peer list, or re-enrolled under a new key, cannot renew its old certificate. A certificate up to 7 days past expiry is still accepted for renewal and as proof of identity in gossip, so a node that was offline across a renewal is not locked out; past that it must re-enroll with a token created for its name. There is no revocation list: a removed node's last certificate remains usable as gossip identity until it ages out of that window.

## Key derivation

```
seed (32 random bytes)
  |
  v
Ed25519 private key = ed25519.NewKeyFromSeed(seed)
Ed25519 public key  = private.Public()
  |
  v
h = SHA-512(seed)                    -- 64 bytes
h[0]  &= 248                        -- clear bottom 3 bits  \
h[31] &= 127                        -- clear top bit         | RFC 7748 clamping
h[31] |= 64                         -- set second-to-top bit /
  |
  v
X25519 private key = h[0:32]
X25519 public key  = ScalarBaseMult(private, basepoint)
  |
  v
WireGuard uses X25519 keypair for Noise IK handshake
Knock uses X25519 public key as HKDF info component
  |
  v
defer WipeBytes(x25519_private)      -- zeroed after tunnel creation
WipeBytes(h[:])                      -- SHA-512 intermediate zeroed immediately
```

The Ed25519 and X25519 keys are mathematically linked via the birational equivalence between the twisted Edwards curve (Ed25519) and the Montgomery curve (Curve25519). The conversion uses `edwards25519.ScalarBaseMult` followed by `BytesMontgomery()` for the Edwards-to-Montgomery point mapping.

This shared keypair is **intentional and load-bearing**: a node's CA-signed Ed25519 certificate authenticates its WireGuard identity precisely because the WireGuard public key is the birational image of the certificate's Ed25519 public key. The certificate carries the WireGuard key, mesh IP and roles as signed extensions, and the daemon checks them: a peer is admitted from gossip only when its record comes with a certificate from the mesh CA that names exactly that node ID, WireGuard key, mesh IP and roles (see Gossip, "Certificate-bound membership"). Deriving the WireGuard key independently would sever that binding and break peer authentication. Using one Ed25519/X25519 pair for both signatures and Diffie-Hellman is a well-analyzed, accepted construction.

## Gossip

SWIM (Scalable Weakly-consistent Infection-style Membership) over UDP port 7947.

### Protocol cycles

```
Every 2 seconds (probe):
  1. Pick random alive member M
  2. Send Ping{seqno, self_state, piggybacked_broadcasts}
  3. If no Ack within 3s:
     a. Pick 3 random members as helpers
     b. Send PingReq{target=M} to each helper
     c. Helper pings M, forwards Ack back
  4. If still no Ack after 3s: mark M as suspect
  5. After 15s suspect timeout: mark M as dead, broadcast

Every 1 second (gossip):
  1. Pick random alive member
  2. Send Sync (carries a state digest)
  3. Recipient replies with its full member list
  4. Merge received state (incarnation + state precedence)
```

The Sync digest is currently advisory: each node's digest covers only its own member view (excluding self), so two nodes' digests never match even when in sync, and the recipient always returns the full list. Skipping the list when states agree would require a canonical cluster-state digest.

### Certificate-bound membership

The HMAC below proves only that a message came from someone holding the shared mesh secret, which every enrolled node does. On its own that would let any one node introduce a peer, or announce a different WireGuard key, mesh IP or `admin` role for an existing one. So identity is bound to certificates:

- A member record is accepted as a **new member, or as a change to a member's key, mesh IP or roles, only with a certificate** from the mesh CA whose signed contents match the record exactly.
- Records without a certificate (pings, acks, piggybacked updates) can only restate an identity already established, so they can report state (alive/suspect/dead) and endpoints but nothing else.
- Certificates travel in sync messages, not in pings. A node that hears from a peer it has no trusted record for asks that peer for a sync, and both sides exchange certificates.
- A node's identity changes only by re-enrollment, which issues a newer certificate; an older, still-valid certificate cannot switch it back. Peers follow the change and re-key the tunnel.
- Peers listed in a node's own config (delivered by the admin over the pinned enrollment channel) are trusted until their certificate arrives.

What the mesh secret alone still allows: reporting another node suspect or dead (which that node refutes), and advertising a wrong underlay endpoint for it (a nuisance; the WireGuard handshake still authenticates the peer). Setting `GHOSTWIRE_GOSSIP_CERTS=0` disables the binding, for a mesh that still has nodes on a build that does not send certificates.

### Message authentication

```
HMAC = HMAC-SHA256(mesh_secret,
  timestamp(8 bytes) ||
  from(string) ||
  type(1 byte) ||
  seqno(8 bytes) ||
  target(string) ||
  digest(bytes) ||
  payload(bytes) ||
  for each member: nodeID || state || incarnation ||
                   publicKey || meshIP || transport ||
                   endpoints || roles    (NUL-separated)
)[0:16]

Verification:
  1. Check |now - timestamp| <= 30 seconds
  2. Constant-time compare HMAC
  3. Compute msg_hash = SHA-256(from || seqno || timestamp)[0:8]
  4. Reject if msg_hash in seen set (bounded to 10k entries)
  5. Add msg_hash to seen set with 30s TTL
```

### State merge

```
For incoming member M with incarnation I and state S:
  If M not in local list: add, trigger onJoin callback
  If M.incarnation > local.incarnation: update (higher incarnation wins)
  If M.incarnation == local.incarnation:
    If M.state > local.state: update (higher state value wins)
    Where state values: Alive(0) < Suspect(1) < Dead(2) < Left(3)
  If M.incarnation < local.incarnation: ignore (stale)
```

A confirmed-dead member is only promoted to dead from the suspect state (SWIM
refutation): a node that gossips a higher incarnation back to Alive during the
suspicion window is spared.

## Policy engine

Default-deny. Rules evaluated by priority descending, first match wins.

The enforcer is wired into the WireGuard data path via a filtering TUN wrapper: every packet is evaluated on read (egress) and write (ingress). Enforcement defaults to **observe-only** — denied packets are logged but still pass — so enabling it cannot black-hole a mesh whose peers are still being discovered. Set `GHOSTWIRE_POLICY_ENFORCE=1` to actually drop denied packets. Peers are registered with the enforcer both from config and as they are discovered via gossip.

```yaml
- name: operators-mesh-access
  priority: 50
  subjects: { roles: [operator] }
  resources: { nodes: ["*"], protocols: [tcp, udp] }
  condition: 'dest_roles.exists(r, r == "operator" || r == "relay")'
  effect: allow
```

### Evaluation path

```
IP packet arrives on WireGuard interface
    |
    v
Parse IPv4 header
    |--- src_ip, dst_ip, protocol, src_port, dst_port
    |
    v
Peer cache lookup
    |--- src_ip --> {node_id, roles, compartment}
    |--- dst_ip --> {node_id, roles, compartment}
    |
    v
Build Request{source_*, dest_*, protocol, direction}
    |
    v
For each rule (sorted by priority desc):
    |--- Match subjects?   (roles OR node_ids OR compartments; all fields AND'd)
    |--- Match resources?  (nodes, ports, protocols, direction)
    |--- Match condition?  (evaluate CEL program if present)
    |
    +--- [all match] --> return rule.effect (Allow or Deny)
    |
    +--- [no match]  --> continue to next rule
    |
    v
No rules matched --> Deny (default)
```

CEL variables available: `source_node_id`, `source_roles`, `source_compartment`, `source_ip`, `dest_node_id`, `dest_roles`, `dest_compartment`, `dest_ip`, `dest_port`, `protocol`, `direction`, `metadata`.

## WireGuard integration

### Custom conn.Bind

WireGuard normally sends/receives UDP datagrams via `conn.Bind`. ghostwire replaces this with `HTTPSBind` that routes packets through the HTTPS transport:

**Outbound (Send):**

```
WireGuard Send(packet, endpoint)
    |
    v
HTTPSBind.Send
    |--- Lock connsMu
    |--- Lookup endpoint in remoteConns map
    |
    +--- [exists] ---> reuse TLS connection
    |
    +--- [not found]
    |        |--- Unlock (slow I/O ahead)
    |        |--- TCP connect
    |        |--- TLS 1.3 handshake
    |        |--- HTTP POST knock
    |        |--- Read 101 response
    |        |--- Wrap in wsConn (exchange length mask)
    |        |--- Re-lock, double-check map
    |        |--- Store connection
    |        +--- Start receiveLoop goroutine
    |
    v
Write packet --> wsConn --> WebSocket frame --> TLS --> TCP
```

**Inbound (Receive):**

```
Incoming TLS connection
    |
    v
HTTPSBind.handleIncoming
    |--- Buffered read until \r\n\r\n
    |--- Validate knock (check replay cache)
    |
    +--- [invalid] --> serve cover HTML page, close
    |
    +--- [valid]
         |--- Send 101 WebSocket upgrade
         |--- Wrap in wsConn (read client's length mask)
         |--- Store in remoteConns
         +--- Start receiveLoop
                  |
                  +---> Read WS frame --> decode --> strip padding
                  |     Push to recvChan (capacity 256)
                  |     Loop
                  |
                  v
              WireGuard ReceiveFunc blocks on <-recvChan
              Returns packet + endpoint to WireGuard
```

### Peer lifecycle

```
Node starts
    |
    v
Gossip discovers peer (onJoin callback)
    |
    +--- RegisterKnockPeer(pubkey)         Add to knock validator
    |
    +--- IpcSet to WireGuard device:
    |      public_key={hex}
    |      allowed_ip={mesh_ip}/32
    |      endpoint={underlay_ip}:8444     Transport port from gossip
    |      persistent_keepalive_interval=25
    |
    v
WireGuard initiates Noise IK handshake via HTTPSBind.Send
    |
    v
Handshake completes --> encrypted session established
    |
    v
Traffic path:
    App --> TUN --> WireGuard encrypt --> HTTPSBind --> wsConn --> TLS --> TCP
```

## Post-quantum key exchange

**Status: library only.** `internal/pqc` implements the exchange below and is tested, but nothing in the daemon calls it yet; the tunnel's key agreement is WireGuard's classical Noise IK. It is kept as the building block for a future PQ-protected transport handshake.

Hybrid X25519 + Kyber-768 (round-3 Kyber via `circl`, which is not wire-compatible with the standardized FIPS 203 ML-KEM). Both must be broken to recover the shared secret.

```
Alice                                            Bob
  |                                                |
  |  x25519_eph = random X25519 keypair            |
  |  kyber_eph  = random Kyber-768 keypair         |
  |                                                |
  |--- x25519_eph.pub, kyber_eph.pub ------------> | 
  |                                                |
  |                     x25519_ss = X25519(        |
  |                       bob_priv, alice_x25519)  |
  |                     kyber_ss, kyber_ct =       |
  |                       Kyber.Encapsulate(       |
  |                         alice_kyber_pub)       |
  |                                                |
  |<-- kyber_ct (1088 bytes) ----------------------|
  |                                                |
  |  x25519_ss = X25519(                           |
  |    alice_priv, bob_x25519_pub)                 |
  |  kyber_ss = Kyber.Decapsulate(                 |
  |    kyber_ct, alice_kyber_priv)                 |
  |                                                |
  |  shared = HKDF-SHA512(                         |  64 bytes
  |    ikm  = x25519_ss || kyber_ss,               |
  |    info = label || scheme || x25519_eph ||     |
  |           kyber_ct || recipient_x25519 ||      |
  |           recipient_kyber)                     |
```

The package returns the 64-byte combined secret; splitting it into cipher and MAC keys is left to the caller.

Security: 128-bit classical (X25519) + 128-bit post-quantum (Kyber-768); both must break to recover the secret. The combined key is derived with **HKDF-SHA512 bound to the full handshake transcript** (scheme tag, ephemeral, ciphertext, and both recipient public keys), not a bare hash of the two shared secrets — so an active attacker cannot substitute KEM material without changing the derived key. Kyber/X25519 input lengths are validated before use, since the underlying KEM panics on malformed input (otherwise a remote DoS).

## NAT traversal

```
Node A (behind NAT)            Relay             Node B (behind NAT)
  |                              |                  |
  |  STUN query to               |                  |
  |  stun.l.google.com:19302     |                  |
  |<-- external addr A' ---------|                  |
  |                              |                  |
  |--- HolePunchReq{A', B'} ---> |                  |
  |                              |--- forward ----->|
  |                              |                  |
  |                              |    STUN query    |
  |                              |<-- addr B' ------|
  |                              |                  |
  |<======= 5 UDP packets at 50ms intervals ======> |
  |          (both sides send simultaneously)       |
  |                              |                  |
  |  NAT mapping opens:          |                  |
  |  outbound pkt matches        |                  |
  |  inbound source addr         |                  |
  |                              |                  |
  |<=========== direct WireGuard tunnel ==========> |
  |              (relay no longer needed)           |
```

NAT classification via STUN:

```
+----------------------------+----------------------------------------------+
| Condition                  | Classification                               |
+----------------------------+----------------------------------------------+
| no STUN server reachable   | NATUnknown                                   |
| A1:P1 == local addr        | NATNone           - public IP, no NAT        |
| A1:P1 == A2:P2             | NATPortRestricted - conservative assumption  |
| A1:P1 != A2:P2             | NATSymmetric      - not hole-punchable       |
+----------------------------+----------------------------------------------+
A1:P1 = external addr from STUN server 1
A2:P2 = external addr from STUN server 2
```

Distinguishing full-cone from restricted-cone NAT would need the extra STUN change-request tests; the detector does not run them, so any consistent mapping is treated as port-restricted (still hole-punchable).

## Userspace mode (no TUN, no root)

`ghostwire up` normally creates a kernel TUN interface, which needs root or `NET_ADMIN` and `/dev/net/tun`. Where those are not available — a Kasm workspace, an unprivileged container or pod, a locked-down laptop — run it with `--userspace` (or `GHOSTWIRE_USERSPACE=1`). The tunnel then ends in a TCP/IP stack inside the ghostwire process: nothing privileged, and no change to the host's network.

```bash
ghostwire up -f --userspace --socks 127.0.0.1:1080 \
  --expose 5760 --expose udp:14550 --expose 8080=127.0.0.1:3000
```

The host's own applications cannot route to mesh addresses in this mode, so the mesh is reached through the daemon:

| | |
|---|---|
| `--socks ADDR` | SOCKS5 proxy (no auth, CONNECT) on a local address; default `127.0.0.1:1080`, empty to disable. Point a browser or tool at it to open TCP connections to mesh IPs. It only connects to IP addresses inside the mesh subnet. |
| `--expose [tcp\|udp:]PORT[=HOST:PORT]` | Makes a local service reachable from the mesh on this node's mesh IP. The target defaults to `127.0.0.1:PORT`. UDP forwards reply to whichever mesh peer sent last (one stream: telemetry, video). |
| MAVLink links | Link targets are dialed through the mesh, so the forwarder works unchanged. |

Everything else is the same: gossip, certificates and renewal, policy, relaying (a userspace node can be a relay), and every transport. An admin in userspace mode also serves the enrollment API on its mesh address, so nodes can renew through the tunnel. What does not work is anything that expects an interface: `ping` to a mesh IP from the host, or applications that cannot use a SOCKS proxy or a forwarded port. Throughput is lower than with a kernel TUN, and the binary carries the network stack (about 3 MB).

## Relay and NAT

Two nodes that are both behind NAT cannot open a connection to each other. A node with the `relay` or `admin` role on a reachable address (a VPS) solves that in two ways.

**Relaying.** Each node watches the direct WireGuard link to every peer. A link counts as up if a handshake has completed and something was received within the last 60 seconds (peers send a keepalive every 25). When the link to a peer is down — after a 10-second grace for a newly added peer — that peer's mesh IP is routed through a relay's WireGuard session instead, and moved back as soon as the direct link comes up. The relay forwards the packet to the destination peer inside the tunnel layer, so the relay host needs no IP-forwarding or routing configuration.

```
A (NAT) ==== WireGuard ====> R (VPS, relay) ==== WireGuard ====> B (NAT)
          B's mesh IP is                      forwards: destination
          routed via R                        is a mesh IP, not R's
```

- The relay terminates both sessions and therefore **sees relayed traffic in the clear**. Only members whose certificate carries the relay or admin role are used.
- A relay never routes through another relay; a relay must reach the nodes it serves directly. Forwarded packets have their TTL decremented.
- Under policy enforcement the relay evaluates transit traffic as the sender's egress to the destination peer, so relaying cannot reach anything the sender could not reach directly.
- Both ends decide independently from their own link state. They normally agree, but during a one-way failure there can be a period where one side relays and the other does not, and packets are dropped until both have noticed.
- Works with every transport. Over `https-mimic` each node holds one TCP connection to the relay.

**Hole punching** (`direct` and `hybrid` only). A relay publishes, to every member, the underlay address it sees each peer's WireGuard socket at. A node whose direct link to a peer is down tries that address in turn with the one the peer advertises, every 30 seconds. Because both sides do this from the same UDP socket they use to reach the relay, the handshakes cross and most NATs let them through; traffic then moves off the relay onto the direct path. It does not work when a NAT assigns a different port per destination (symmetric NAT) — those pairs stay on the relay.

**Gossip behind NAT.** Gossip replies, probes and broadcasts go to the address a member was last heard from rather than the one it advertises, so a NATed node stays reachable for gossip as long as it keeps talking to a public one. Two NATed nodes learn about each other (and fetch each other's certificate) from the relay.

## Chat

Mesh chat between nodes. Messages are HMAC-authenticated with the mesh secret but **not encrypted**: they travel as plaintext JSON over gossip UDP on the underlay. The displayed sender is the gossip-level origin of the message. Messages broadcast via gossip, displayed in the GUI in real-time via WebSocket.

```
Node A (GUI)                    Gossip                    Node B (GUI)
  |                                |                          |
  |  User types message            |                          |
  |-- POST /api/chat ------------> |                          |
  |                                |                          |
  |  ChatService.Send()            |                          |
  |  OnSend callback:              |                          |
  |    json.Marshal(ChatMessage)   |                          |
  |    gossip.BroadcastPayload(    |                          |
  |      MsgChat, payload)         |                          |
  |                                |                          |
  |    UDP send to all alive ----->|--- UDP to Node B ------> |
  |    members directly            |                          |
  |                                |   verifyHMAC (covers     |
  |                                |     Payload field)       |
  |                                |   handleCustomBroadcast  |
  |                                |   ChatService.Receive()  |
  |                                |   OnReceive callback:    |
  |                                |     BroadcastChat() ---->|  WebSocket push
  |                                |                          |  updateChat(msg)
  |                                |                          |
```

Chat messages are HMAC-authenticated (the `Payload` field is included in the gossip HMAC computation) and replay-deduplicated. History capped at 200 messages per node.

API:
- `GET /api/chat?token=` — message history
- `POST /api/chat?token=` — send `{"text":"..."}`
- WebSocket type `"chat"` — real-time push `{sender, text, timestamp}`

## MAVLink port forwarder

Configurable TCP/UDP port forwarder for connecting a ground control station (GCS) to a flight controller (FC) on another mesh node. Managed via the GUI or REST API. No configuration needed on the FC node — the mesh tunnel makes it reachable.

```
GCS Node                        Mesh                        FC Node
  |                               |                           |
  |  QGroundControl               |                           |  ArduPilot / PX4
  |  connects to                  |                           |  listening on
  |  localhost:14550              |                           |  :5760
  |       |                       |                           |
  |       v                       |                           |
  |  Forwarder link               |                           |
  |  (TCP or UDP)                 |                           |
  |       |                       |                           |
  |       +-- TUN/gw0 ----------> | WireGuard encrypt ------->|
  |                               | HTTPS-mimic transport     |
  |                               | WebSocket frames          |
  |                               |                           |
  |                               |             TCP/UDP dial  |
  |                               |             mesh_ip:5760  |
  |                               |                     |     |
  |                               |                     v     |
  |                               |              Flight Controller
  |                               |                           |
  |       <-- telemetry ----------|<-- WireGuard decrypt <----|
  |       ATTITUDE, GPS, etc      |                           |
```

### Setup

From the GUI on the GCS node:
1. Open MAVLink panel → "+ Connect to Flight Controller"
2. Select the drone node from the dropdown (populated from gossip peers)
3. Set FC port (default 5760), protocol (TCP/UDP), GCS listen port (default 14550)
4. Click Connect

Or via API:

```bash
# Create link
curl -X POST "http://localhost:9999/api/mavlink/links?token=..." \
  -H 'Content-Type: application/json' \
  -d '{"name":"drone-1","protocol":"tcp","listen_addr":"0.0.0.0:14550","target_addr":"10.99.0.2:5760"}'

# List active links
curl "http://localhost:9999/api/mavlink/links?token=..."

# Remove link
curl -X DELETE "http://localhost:9999/api/mavlink/links?token=...&name=drone-1"
```

### Link types

| Protocol | Use case | How it works |
|----------|----------|-------------|
| TCP | ArduPilot SITL, most FC connections | Accept on listen, dial target, bidirectional `io.Copy` |
| UDP | MAVLink UDP broadcast, some FC configs | Listen for datagrams, forward to target, return path tracked |

### Packet parser

Extracts headers from MAVLink v1 and v2 packets for logging and routing:

```
MAVLink v1:  [FE][len][seq][sysid][compid][msgid:1][payload][crc]
MAVLink v2:  [FD][len][incompat][compat][seq][sysid][compid][msgid:3][payload][crc]
```

System IDs: 1-200 drones, 200-254 ground stations, 255 default GCS.

## Roles

| Role | Access |
|------|--------|
| admin | Full mesh, CA ops, enrollment |
| relay | Full mesh, forwards for NAT'd nodes |
| operator | Operators, relays, admin |
| sensor | Egress-only to collectors |
| endpoint | Network endpoint, receives traffic |

## Config

age encryption, scrypt KDF (N=2^18, r=8, p=1), ChaCha20-Poly1305. No magic bytes.
Note: the scrypt work factor needs ~256 MiB of RAM per decrypt/encrypt — size container memory limits accordingly.

```
~/.config/gw/
  admin.enc     # admin config + CA key
  config.enc    # node config
  ca.crt        # CA certificate
  daemon-api    # loopback API URL + token, written by `up` for `token create`
```

Relevant config fields / env vars:

| Setting | Purpose |
|---------|---------|
| `transport.https.advertise_endpoint` | host:port enrolling nodes dial for the transport (`init --advertise`) |
| `transport.https.host_header` | HTTP Host for the transport's WebSocket upgrade when it differs from the SNI (`init --host-header`) |
| `transport.https.obfuscate` | extra padding-mimicry layer on the transport (pads frames to common HTTPS sizes). Off by default; **must match on all nodes** |
| `GHOSTWIRE_PASSPHRASE` / `GHOSTWIRE_PASSPHRASE_FILE` | non-interactive config passphrase |
| `GHOSTWIRE_POLICY_ENFORCE=1` | drop policy-denied packets (default: observe-only) |

When `obfuscate` is set, post-knock connections are wrapped with a length-prefixed, padded frame layer (`internal/obfuscation`). Only size-mimicry is applied on the tunnel — timing jitter and decoy traffic (also in that package) are deliberately left off here, since they add latency and waste bandwidth on a live VPN. The flag changes the on-wire framing, so every peer must agree on it.

Secure delete: random overwrite, zero overwrite, rename to random filename, unlink. Not effective on CoW filesystems (APFS, Btrfs).

## Deployment

`deploy/k8s/` has a Kubernetes manifest (ghostwire server + a Cloudflare `cloudflared` connector for enrollment) and a runbook. CI builds/tests on push; tagging `vX.Y.Z` publishes a multi-arch image to GHCR and release binaries (`.github/workflows`).

## Docker testing

```bash
docker compose -f docker-compose.test.yml build
bash testdata/mesh-test/run-mesh-test.sh
```

3 containers (admin, relay, operator) on a bridge network. Tests init, enroll, join, daemon start, WireGuard tunnel, mesh overlay ping, gossip discovery, network degradation (tc netem 50ms latency + 5% loss), panic wipe. The compose file publishes ports 9901-9903, but the GUI binds to loopback inside each container, so it is not reachable from the host through them.

## Requirements

- Go 1.26+
- Root/admin for the TUN device, or `--userspace` to run without either
- macOS, Linux, or Windows
- Docker (optional, for integration tests)
