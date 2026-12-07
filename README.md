# ghostwire

A WireGuard mesh VPN written in Go, intended for carrying drone telemetry and video with low latency over hostile or awkward networks. Nodes discover each other by gossip, authenticate with short-lived certificates from the mesh's own CA, and connect directly where possible and through a relay otherwise. The mesh transport is chosen at `init` from plain WireGuard UDP, masked UDP with optional forward error correction, QUIC datagrams, or a TLS WebSocket over TCP.

```mermaid
flowchart LR
    subgraph siteA["Site A (behind NAT)"]
        A["Operator laptop"]
    end
    subgraph vps["VPS (public address)"]
        R["Admin / relay<br/>mesh CA, enrollment"]
    end
    subgraph siteB["Site B (behind NAT)"]
        B["Drone companion computer"]
    end
    subgraph kasm["Container, no privileges"]
        K["Userspace node<br/>SOCKS5 + port forwards"]
    end
    A <-->|WireGuard| R
    B <-->|WireGuard| R
    K <-->|"WireGuard in TLS/WebSocket"| R
    A <-.->|"direct after hole punch"| B
```

## Status

| Area | State |
|---|---|
| WireGuard tunnel (wireguard-go), kernel TUN or in-process stack | Working |
| Transports: `udp-obfs` (with FEC), `direct`, `https-mimic` | Working |
| Enrollment with one-time tokens, CA-pinned | Working |
| Certificates (24 h default), renewed automatically over the mesh | Working |
| Node removal with CA-signed revocation | Working |
| Gossip membership bound to certificates, failure detection | Working |
| Relay through a reachable node, hole punching | Working; tested across Linux NAT routers in containers |
| Policy engine (CEL) | Working; observe-only by default; only the built-in rules are loaded |
| Userspace mode (no TUN, no root) | Working |
| Port forwards (TCP/UDP), chat, local web GUI | Working |
| Behind a CDN (Cloudflare Tunnel), domain fronting | Working through Cloudflare; fronting only within one zone |

Platforms run so far:

| Platform | Mode |
|---|---|
| Linux | Kernel TUN and userspace |
| macOS | Userspace; kernel TUN needs root |
| Windows 11 ARM64 | Userspace, and native mode with `wintun.dll` placed next to `ghostwire.exe` |

On Windows, inbound ping to a native-mode node was blocked (probably Windows Firewall). Outbound ping and TCP worked.

## Quick start

Go 1.26+ (go.mod pins the toolchain; `go` downloads it).

```bash
make build          # current platform
make release        # linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64
make test           # tests with the race detector
```

```bash
# 1. On the node that will be the admin: create the mesh (CA, admin identity, encrypted config)
ghostwire init --mesh-name ops --listen :8443 --fec 4      # udp-obfs by default; --fec for lossy links

# 2. Start it
ghostwire up -f
ghostwire gui passwd                # optional: a login for the web UI at http://127.0.0.1:9999/

# 3. Mint a one-time enrollment token against the running daemon
ghostwire token create --role operator --expires 1h

# 4. On another machine: join, then start
ghostwire join --token gw_enroll_... --endpoint vpn.example.com:8443
ghostwire up -f

# List and remove nodes (talks to the running admin daemon)
ghostwire peer list
ghostwire peer remove node-7

# Emergency: stop the daemon and overwrite + delete config
ghostwire panic --wipe-all --force
```

`init`, `up`, `join`, `enroll`, `status` and `token` read the config passphrase from `GHOSTWIRE_PASSPHRASE` or `GHOSTWIRE_PASSPHRASE_FILE` before prompting, so they run without a TTY.

All nodes in a mesh must run the same build. A node on a build that predates the current transport handshake can enroll but cannot connect.

### A drone link

Three nodes: a relay with a public IP, the drone's companion computer, and the ground station.

```mermaid
flowchart LR
    gcs["Ground station<br/>10.100.0.2"] <-->|"direct when the NATs allow it"| drone["Drone companion computer<br/>10.100.0.3"]
    gcs <-->|"udp-obfs"| relay["Relay (VPS, public IP)<br/>10.100.0.1"]
    drone <-->|"udp-obfs"| relay
```

```bash
# Relay (VPS). Open 8443/tcp for enrollment, and 51820/udp and 7947/udp for the mesh.
ghostwire init --mesh-name ops --listen :8443 --fec 4
ghostwire up -f          # add --advertise-ip <public IP> if the VPS has a private address behind 1:1 NAT
ghostwire token create --role operator --name gcs
ghostwire token create --role operator --name drone-01

# Ground station and drone, each with its own token
ghostwire join --token gw_enroll_... --endpoint <public IP>:8443 --name drone-01
ghostwire up -f
```

The ground station then talks to the drone at its mesh IP: telemetry at `10.100.0.3:14550`, video at `rtsp://10.100.0.3:8554/...`, and any payload port the same way. Traffic is WireGuard-encrypted end to end and every packet on the wire is masked by `udp-obfs`.

The two ends connect directly when their NATs allow it and go through the relay otherwise. LTE and Starlink usually sit behind carrier NAT, so expect the relay path there and place the VPS between the two sites. If the ground station has a public IP or a forwarded port, it can be the admin node itself and no VPS is needed.

A flight controller on a serial port needs something on the companion computer, such as `mavlink-router`, to put its traffic on a UDP or TCP port. A device on the drone's own LAN can be offered to the mesh with a [port forward](#port-forwards).

### Transport selection

The transport is chosen once, at `init`, and every node that joins inherits it.

| `init --transport` | Wire format | Tunnel MTU | Hole punching |
|---|---|---|---|
| `direct` | Plain WireGuard UDP on one mesh-wide port (`--wg-port`, default 51820) | 1420 | Yes |
| `udp-obfs` (default) | UDP. Every datagram is masked with ChaCha20 keyed from the mesh secret and padded with random bytes, so it has no WireGuard signature. | 1380 | Yes |
| `https-mimic` | WireGuard inside a TLS 1.3 WebSocket session over TCP | 1420 | No, relay is used |

Which to use:

| Situation | Transport |
|---|---|
| UDP allowed, lossy link (radio, LTE) | `udp-obfs` with `--fec`. Loss adds no delay, and FEC repairs most single losses. |
| UDP allowed, traffic must not look like a VPN | `udp-obfs`. |
| UDP blocked | `https-mimic`. Under packet loss TCP retransmission stalls the tunnel (seconds of delay at 3% loss in the test), so it is unsuitable for live video on a lossy link. |

KCP and other retransmission-based (ARQ) schemes were considered and not adopted. They recover loss by resending, which costs at least a round trip and blocks later packets in an ordered stream. FEC recovers without waiting.

Other `init` and `up` flags:

| Flag | Purpose |
|---|---|
| `init --fec N` | `udp-obfs` only, 1-32, 0 = off. After every N data packets one XOR parity packet is sent, and the receiver rebuilds one lost packet per group. Data packets are never delayed. Costs 1/N extra bandwidth. `--fec 1` sends every packet twice. |
| `init --obfuscate` | `https-mimic`: pad frames to common HTTPS response sizes. Mesh-wide; costs bandwidth. |
| `init --advertise host:port` | Address joining nodes dial for the admin's transport, when it differs from the listen address (behind NAT or a tunnel). |
| `init --host-header name` | HTTP Host for the `https-mimic` upgrade when it differs from `--server-name` (domain fronting, below). |
| `init --subnet CIDR` | Mesh subnet (default `10.100.0.0/16`). |
| `up --advertise-ip IP` | Underlay address this node announces to peers (`GHOSTWIRE_ADVERTISE_IP`). Set it on a VPS behind 1:1 NAT, or when the mesh runs over another overlay such as Cloudflare Mesh or a site VPN. |
| `up --userspace` | Run without a TUN device or privileges (below). |

### Video and layer 2

The mesh carries IPv4 only. The tunnel carries IP, so RTP/RTSP, WebRTC (SRTP over UDP), MPEG-TS over UDP and SRT pass through unchanged, and FEC applies to all of them. `transports.sh` sends H.264 and H.265 over RTP. RTSP publishing (RTP over UDP) was tested in both codecs. WebRTC session setup has not been tested.

Ethernet bridging (for broadcast discovery or non-IP protocols) can be layered on top with a standard VXLAN or GRETAP interface between mesh IPs on Linux. It is not built in.

## Node structure

```mermaid
flowchart TB
    apps["Applications on the host"]
    subgraph daemon["ghostwire up"]
        direction TB
        tun["TUN interface<br/>or in-process TCP/IP stack"]
        filter["Packet filter<br/>policy verdict per flow, relay turn-around"]
        wg["WireGuard<br/>Noise IK, per-peer sessions"]
        bind{"Transport"}
        udp["direct / udp-obfs<br/>UDP, optional FEC"]
        https["https-mimic<br/>TLS 1.3 + WebSocket frames"]
        gossip["Gossip<br/>membership, liveness, relay hints, revocations"]
        routes["Route monitor<br/>direct or via relay"]
        enroll["Enrollment server<br/>(admin only): /enroll, /renew"]
        gui["Local GUI + API<br/>127.0.0.1:9999"]
    end
    apps --> tun --> filter --> wg --> bind
    bind --> udp
    bind --> https
    gossip -->|"verified peers"| wg
    gossip --> routes
    routes -->|"which session carries which peer"| wg
    gui --- gossip
```

Packets go from the TUN through the filter into WireGuard and out over the mesh transport. Gossip determines the peer set. The route monitor decides whether each peer is reached over its own WireGuard session or a relay's.

## Identity

### Certificates

```mermaid
flowchart TB
    ca["Mesh CA (Ed25519, 2 years)<br/>mesh ID = SHA-256 of its public key<br/>held by the admin node"]
    admin["Admin certificate (24 h)"]
    node["Node certificate (24 h)"]
    ext["Signed into every node certificate:<br/>node ID, roles, mesh IP, WireGuard public key, mesh ID"]
    ca --> admin
    ca --> node
    node --- ext
```

Certificate lifetime defaults to 24 hours (`GHOSTWIRE_CERT_VALIDITY`). A node has one 32-byte seed. It yields an Ed25519 key (signatures, certificate) and, from the same seed, an X25519 key (WireGuard):

```
seed (32 random bytes)
Ed25519 private key = ed25519.NewKeyFromSeed(seed)
h = SHA-512(seed); clamp h[0:32] per RFC 7748
X25519 private key  = h[0:32]            (WireGuard, Noise IK)
X25519 public key   = ScalarBaseMult(private)
```

The CA private key is in the admin's encrypted config and is loaded by the running admin daemon. It is not kept offline.

### Enrollment

A token is a CA-signed blob naming the mesh ID, allowed roles, expiry, use count and optionally a node name. The joining node can authenticate the admin before it sends anything, because the token contains the mesh ID.

```mermaid
sequenceDiagram
    autonumber
    participant N as Joining node
    participant A as Admin (enrollment server)
    Note over N: has only the token
    N->>A: TLS 1.3 handshake
    A-->>N: certificate chain ending in the mesh CA
    Note over N: CA public key must hash to the token's mesh ID,<br/>or the token is never sent
    N->>A: POST /enroll {token, Ed25519 key, WireGuard key, name}
    Note over A: token signature, expiry and use count<br/>name valid and not taken<br/>allocate mesh IP, issue certificate<br/>admit the node to the admin's tunnel
    A-->>N: certificate, CA certificate, mesh secret, transport config, peer list
    Note over N: verify the certificate chains to the pinned CA<br/>save encrypted config
```

- Node names are 1-63 characters of letters, digits, `.`, `_`, `-`, and unique. A name in use is refused unless the token was created for exactly that name (`token create --name node-7`). That is how a node re-enrolls and keeps its mesh IP. The admin's own name cannot be re-issued.
- A failed enrollment does not consume a token use.
- The admin admits a node to its tunnel at enrollment, not when gossip first hears from it.
- `token create` talks to the running daemon and is honored at once. Its flags are `--role` (default `operator`), `--expires` (default 1h), `--uses` (default 1, 0 = unlimited) and `--name`.
- `enroll create|list|revoke` edit the encrypted config offline and are for when the daemon is stopped (a running daemon holds its own copy and overwrites the file).

### Renewal

Nodes renew when less than `cert_renewal_threshold` (default 6 h) of certificate life remains. The check runs every quarter of the threshold, at most hourly (at least every 5 s). Nodes ask the admin through the tunnel. The admin holds the CA and reissues its own certificate at startup and when it nears the threshold.

```mermaid
sequenceDiagram
    participant N as Node
    participant A as Admin, reached at its mesh IP
    N->>A: TLS pinned to the mesh CA
    N->>A: POST /renew {current certificate, nonce, timestamp,<br/>signature by the certificate's key}
    Note over A: certificate from this CA, not past the grace period<br/>signature valid, timestamp within 5 min, nonce unused<br/>node still in the peer list with the same WireGuard key
    A-->>N: new certificate (same key, roles, mesh IP)
    Note over N: install only if it verifies for its own ID and key<br/>announce it in gossip
```

The server keeps no per-node renewal state. A certificate is honored for renewal and as gossip identity for a grace period past expiry (`GHOSTWIRE_CERT_GRACE`, default 168 h). A node offline for longer than that must re-enroll.

### Removal and revocation

`ghostwire peer remove NODE` runs against the admin daemon and:

1. deletes the node from the admin's peer list;
2. releases its mesh IP (released addresses are reused);
3. drops the node from the admin's tunnel;
4. issues a revocation signed by the mesh CA and gossips it.

Nodes that receive the revocation drop the removed node and refuse certificates issued at or before the revocation time. Re-enrolling issues a newer certificate, which is accepted. Independently of certificates, the admin refuses any node that is not on its peer list.

A node that was offline learns of revocations when it next hears from the admin. Non-admin nodes keep revocations in memory only. The admin keeps them in its config and prunes those old enough that the certificates they cover can no longer be accepted.

## Gossip

SWIM-style gossip over UDP port 7947 on the underlay, as JSON datagrams. Every message carries an HMAC-SHA256 tag (truncated to 16 bytes) keyed with the mesh secret and a timestamp checked to within 30 seconds, and is deduplicated against replay. Messages are authenticated but not encrypted, including chat.

### Membership

The HMAC proves only that the sender holds the mesh secret, which every enrolled node does. Identity comes from certificates:

```mermaid
flowchart TD
    rec["Member record arrives"] --> hascert{"Carries a certificate?"}
    hascert -->|yes| verify{"Issued by the mesh CA, not revoked, and names exactly this<br/>node ID, WireGuard key, mesh IP and roles?"}
    verify -->|no| drop["Reject"]
    verify -->|yes| newer{"Changes an established identity?"}
    newer -->|"no"| accept["Accept; peer is added to WireGuard and policy"]
    newer -->|"yes, and the certificate is newer"| accept
    newer -->|"yes, but the certificate is older"| drop
    hascert -->|no| known{"Restates an identity already established?"}
    known -->|yes| state["Accept state and endpoint changes only"]
    known -->|no| fetch["Reject, and ask the sender for certificates"]
```

- Gossip is sent both to a member's underlay address and, through the tunnel, to its mesh IP. It therefore works with no underlay UDP path (behind a CDN, or between two nodes that reach each other only through a relay).
- Certificates travel in sync messages, not in pings. A node that hears from a peer it has no trusted record for asks for a sync, and both sides exchange certificates.
- A node's identity changes only by re-enrollment, which issues a newer certificate. Peers follow it and re-key the tunnel.
- Peers listed in a node's own config (delivered over the pinned enrollment channel) are trusted until their certificate arrives.
- The mesh secret alone allows reporting a node suspect or dead (which the node refutes) and advertising a wrong underlay endpoint for it (WireGuard still authenticates the peer).
- `GHOSTWIRE_GOSSIP_CERTS=0` turns the certificate binding off, for a mesh that still has nodes on a build that does not send certificates.

### Failure detection

```mermaid
stateDiagram-v2
    [*] --> Alive: admitted
    Alive --> Suspect: direct and indirect probes all fail
    Suspect --> Alive: answers, is reached by a helper, or refutes
    Suspect --> Dead: 15 s without refutation
    Dead --> Alive: refutes with a higher incarnation
```

Each node probes a random member every 2 seconds, and every third round re-probes one it holds as suspect or dead. If the probe times out it asks up to three other members to try, and the target is suspected only if none reaches it. A node that learns it is suspected or declared dead raises its incarnation number, which overrides the rumor everywhere. Replies and broadcasts go to the address a member was last heard from, not the one it advertises, so a node behind NAT stays reachable as long as it keeps talking to a public one.

## Transports

### direct

Standard WireGuard datagrams between peers, with the kernel's batching and segmentation offloads where available. Every node listens on the same mesh-wide port, so a peer's tunnel endpoint is its underlay address plus that port.

### udp-obfs

The same mesh-wide UDP port as `direct`. Each datagram is masked with ChaCha20 keyed from the mesh secret and padded with random bytes (small packets get more padding, to hide handshake and keepalive sizes). The result has no WireGuard header or fixed size. Tunnel MTU is 1380. Hole punching and relay work as for `direct`.

With `--fec N`, one XOR parity packet follows every N data packets. The receiver rebuilds one lost packet per group. Two losses in one group are not repaired. Data packets are not held back for parity, so FEC adds no latency, only 1/N bandwidth. The parity packet is sent right after its group, so a burst that takes a data packet and its parity is not repaired. FEC is configured at `init` as `transport.direct.fec`.

### https-mimic

WireGuard packets are carried as WebSocket binary frames inside TLS 1.3 over TCP. To a network observer it is a TLS connection to `server_name`; inside it is a standard WebSocket upgrade followed by binary frames.

```mermaid
sequenceDiagram
    participant C as Client node
    participant S as Server node (transport listener)
    C->>S: TLS 1.3 handshake (SNI = server_name)
    C->>S: GET /api/v1/telemetry/{tag} HTTP/1.1<br/>Host, Upgrade: websocket, Sec-WebSocket-Key: {nonce}<br/>X-Request-ID: {tag}, X-Client-Token: {tag}
    alt tag verifies for a known peer and was not seen before
        S-->>C: 101 Switching Protocols<br/>Sec-WebSocket-Accept: {SHA-1 of key + RFC 6455 GUID}
        C->>S: WebSocket binary frames, each one WireGuard packet + padding
        S->>C: WebSocket binary frames
    else anything else
        S-->>C: 200 OK, a plain web page
    end
```

The tag identifies a real peer to the server:

```
nonce          = 16 random bytes per attempt, sent as Sec-WebSocket-Key
window         = floor(unix_time / 30)
material       = HKDF-SHA256(secret = mesh_secret, salt = "ghostwire-knock-v2",
                             info = client_wireguard_pubkey || window || nonce, 64 bytes)

material[0:16]   -> URL path          material[32:48] -> X-Client-Token
material[16:32]  -> X-Request-ID      material[48:50] -> frame length mask (never sent)
```

The server recomputes it for each known peer across windows W-1, W, W+1, compares in constant time, and remembers accepted knocks for three windows so a captured one cannot be replayed. Each attempt has its own nonce, so a node can reconnect immediately.

Frame layout, client to server (server frames omit the mask):

| Field | Size | Contents |
|---|---|---|
| Opcode | 1 | `0x82` (final, binary) |
| Length | 1, 3 or 9 | RFC 6455 payload length, MASK bit set |
| Mask key | 4 | random per frame |
| Real length | 2 | length of the WireGuard packet, XORed with the length mask |
| Packet | n | one WireGuard packet |
| Padding | 4-64 | random bytes, random length |

With `transport.https.obfuscate` (`init --obfuscate`, must match on every node) frames are additionally padded up to common HTTPS response sizes. Timing is not altered and no decoy traffic is sent.

Limits of this transport: the client does not verify the server's TLS certificate (the WireGuard handshake inside authenticates the peer, but an active attacker who intercepts TLS can see that the session carries a tunnel); the TLS ClientHello is Go's, not a browser's; and a rejected knock gets a fixed page rather than a real site.

### Behind a CDN

The `https-mimic` handshake is a genuine WebSocket upgrade followed by well-formed frames, so the transport passes through an HTTP intermediary that proxies WebSockets. It was run through a Cloudflare Tunnel hostname over the internet. A node whose only path to the admin was that hostname (the admin's transport port and all underlay UDP blocked) enrolled directly, brought the tunnel up through Cloudflare, gossiped, renewed its certificate and carried traffic.

```mermaid
flowchart LR
    node["Node"] -->|"TLS to the CDN edge<br/>SNI: gw.example.com"| edge["CDN edge"]
    edge -->|"WebSocket upgrade<br/>proxied to the origin"| conn["cloudflared<br/>or origin server"]
    conn -->|"TLS, certificate not verified"| admin["Admin transport listener :8444"]
```

```bash
ghostwire init --mesh-name ops --transport https-mimic \
  --server-name gw.example.com --advertise gw.example.com:443 --listen :8443
```

Point the CDN (for Cloudflare Tunnel, an ingress rule for `gw.example.com` to `https://<admin>:8444` with origin certificate verification off) at the admin's transport listener. Requirements found in testing:

- The client offers only HTTP/1.1 in TLS. With HTTP/2 offered, an edge selects it and the upgrade request is no longer valid.
- The admin admits a node to its tunnel at enrollment. Behind a CDN there is no UDP path for gossip until the tunnel exists.
- Gossip goes to a member's mesh IP through the tunnel as well as to its underlay address, so membership, liveness and renewal work with no direct path.
- Enrollment (`join --endpoint`) is a plain HTTPS request to the admin's enrollment port and needs its own route: a second hostname on the CDN, or direct access during provisioning.
- The CDN terminates the outer TLS and can see a WebSocket carrying opaque binary frames. The WireGuard packets inside remain end to end.

Domain fronting: `transport.https.server_name` is the TLS SNI and `transport.https.host_header` (`init --host-header`) is the HTTP Host, and they can differ. On Cloudflare a request with SNI `docs.example.com` and Host `gw.example.com` (same zone) reached the origin, and a cross-zone request got 403. It hides which hostname is used, not which domain.

## Relay and NAT

Two nodes that are both behind NAT cannot open a connection to each other. A node with the `relay` or `admin` role on a reachable address provides a relay path and the addresses needed for hole punching.

```mermaid
sequenceDiagram
    participant A as A (behind NAT)
    participant R as R (relay, public)
    participant B as B (behind NAT)
    A->>R: WireGuard session
    B->>R: WireGuard session
    Note over A,B: A and B have no direct link (10 s grace for a new peer)
    A->>R: packet for B's mesh IP, inside A's session with R
    R->>B: forwarded inside R's session with B
    R-->>A: gossip: "I see B at 198.51.100.7:40112"
    R-->>B: gossip: "I see A at 203.0.113.9:51820"
    A-)B: WireGuard handshake to B's observed address
    B-)A: WireGuard handshake to A's observed address
    Note over A,B: if the NATs let the crossing handshakes through,<br/>traffic moves to the direct path
    A->>B: direct
```

Relaying. WireGuard sends a keepalive every 5 seconds. Each node watches the direct link to every peer. The link counts as up if a handshake has completed and something was received in the last 15 seconds. When it is down, the peer's mesh IP is routed through a relay's session, and moved back when the direct link returns. The relay forwards inside the tunnel layer, so its host needs no IP forwarding or routing setup.

- The relay terminates both sessions and sees relayed traffic in the clear. Only members whose certificate carries the relay or admin role are used.
- A relay never routes through another relay; it must reach the nodes it serves directly. Forwarded packets have their TTL decremented.
- Under policy enforcement, transit is judged as the sender's egress to the destination, so relaying cannot reach anything the sender could not reach directly.
- Both ends decide from their own link state. During a one-way failure one side may relay while the other does not, and packets drop until both have noticed.
- Works over every transport.

Hole punching (`direct`, `udp-obfs`). A relay publishes the underlay address from which it sees each peer's WireGuard socket. A node with no direct link to a peer alternates that address with the one the peer advertises, every 30 seconds. It does not work when a NAT assigns a different port per destination (symmetric NAT); those pairs stay on the relay. It can also fail against a router that accepts unsolicited packets on its WAN side instead of dropping them, because the far node's first packet then occupies the port mapping the real flow needs. Routers with an ordinary inbound firewall are unaffected.

## Policy

Default-deny rules, highest priority first, first match wins. A rule matches on subjects (roles, node IDs, compartments), resources (nodes, ports, protocols, direction) and an optional CEL condition.

```mermaid
flowchart TD
    pkt["IPv4 packet at the tunnel"] --> cache{"Verdict cached for this flow?"}
    cache -->|yes| verdict["Apply verdict"]
    cache -->|no| who["Look up source and destination peers by mesh IP"]
    who --> rules["Walk rules by priority"]
    rules --> match{"Subjects, resources and CEL condition all match?"}
    match -->|yes| effect["Rule's effect: allow or deny"]
    match -->|"no rule matched"| deny["Deny"]
    effect --> store["Cache per flow"]
    deny --> store
    store --> verdict
```

Verdicts are cached per flow (direction, addresses, protocol, destination port) and dropped whenever peers or policies change.

Enforcement is observe-only by default: denied flows are logged once and still pass. `GHOSTWIRE_POLICY_ENFORCE=1` drops them. Only the built-in rules below are loaded (there is no policy file yet).

| Rule | Who | May reach |
|---|---|---|
| admin-full-access | `admin` | everything |
| relay-forward | `relay` | everything |
| operator-mesh-access | `operator` | TCP, UDP and ICMP to operators, relays, admins |
| sensor-egress-only | `sensor` | TCP/UDP out to collectors and admins |
| default-deny | everyone | nothing else |

With enforcement on, operators reached each other and the admin over TCP and ping, certificate renewal worked, and membership stayed stable (`lifecycle.sh`).

CEL variables: `source_node_id`, `source_roles`, `source_compartment`, `source_ip`, `dest_node_id`, `dest_roles`, `dest_compartment`, `dest_ip`, `dest_port`, `protocol`, `direction`, `metadata`.

```yaml
- name: operators-mesh-access
  priority: 50
  subjects: { roles: [operator] }
  resources: { nodes: ["*"], protocols: [tcp, udp, icmp] }
  condition: 'dest_roles.exists(r, r == "operator" || r == "relay" || r == "admin")'
  effect: allow
```

Roles, as signed into certificates: `admin` (CA, enrollment, relays), `relay` (forwards for others), `operator`, `sensor`, `endpoint`.

## Userspace mode

`ghostwire up` normally creates a kernel TUN interface, which needs root or `NET_ADMIN` and `/dev/net/tun`. With `--userspace` (or `GHOSTWIRE_USERSPACE=1`) the tunnel ends in a TCP/IP stack inside the ghostwire process. Nothing is privileged and the host's network is unchanged. This suits a Kasm workspace or an unprivileged container or pod.

```mermaid
flowchart LR
    subgraph host["Unprivileged host or container"]
        browser["Browser / tool"] -->|"SOCKS5 127.0.0.1:1080"| gw
        svc["Local service :3000"]
        gw["ghostwire up --userspace<br/>in-process TCP/IP stack"] -->|"--expose 8080=127.0.0.1:3000"| svc
    end
    gw <-->|"WireGuard"| mesh(("Mesh"))
    peer["Mesh peer"] -->|"this node's mesh IP :8080"| mesh
```

```bash
ghostwire up -f --userspace --socks 127.0.0.1:1080 \
  --expose 5760 --expose udp:14550 --expose 8080=127.0.0.1:3000
```

| Flag | Meaning |
|---|---|
| `--socks ADDR` | SOCKS5 proxy (no auth, CONNECT) into the mesh. Default `127.0.0.1:1080`, empty to disable. It connects only to IP addresses inside the mesh subnet. |
| `--expose [tcp\|udp:]PORT[=HOST:PORT]` | Makes a local service reachable on this node's mesh IP. Target defaults to `127.0.0.1:PORT`. UDP forwards reply to whichever mesh peer sent last (one stream: telemetry, video). |

Relaying and certificate renewal behave as in kernel mode. Anything that needs an interface does not work: `ping` to a mesh IP from the host, and applications that cannot use a SOCKS proxy or a forwarded port.

## Port forwards

In kernel mode nothing needs forwarding: every node has a mesh IP, and any program reaches a service on another node at `mesh_ip:port`. A ground station connects to `10.100.0.2:5760` or opens `rtsp://10.100.0.2:8554/...` directly.

A forward copies a local TCP or UDP port to any `host:port`. It is for the cases the mesh IP does not cover:

| Case | Forward |
|---|---|
| A node in userspace mode, where programs cannot route to mesh IPs | `ghostwire forward add telemetry --to 10.100.0.2:5760`, then connect to `127.0.0.1:5760` |
| A device on a node's own LAN (camera, autopilot, payload) that other nodes should reach | On that node: `ghostwire forward add camera --listen 10.100.0.2:8554 --to 192.168.144.25:8554` |
| A program that only connects to localhost | `ghostwire forward add name --to mesh_ip:port` |

```bash
ghostwire forward add NAME --to HOST:PORT [--listen ADDR|PORT] [--udp]
ghostwire forward list
ghostwire forward remove NAME
```

`--listen` defaults to `127.0.0.1` and the target's port. Give an address to listen elsewhere, such as the node's mesh IP or `0.0.0.0`; anything that can reach that address can then use the forward. The web UI has the same controls under "Port forwards", and the API is `GET`, `POST` and `DELETE /api/forwards`.

Forwards belong to the running daemon and are gone when it stops. Bytes are copied as they are; no protocol is parsed. A UDP forward replies to whichever client sent last. A node in userspace mode has no interface, so it cannot listen on its mesh IP with a forward; use `up --expose` for that.

## GUI and chat

`ghostwire up` serves a web UI and API on `127.0.0.1:9999`. The UI provides peers, status, chat, port forwards, and a disconnect button that shuts the daemon down.

The browser signs in with a username and password. Set them with `ghostwire gui passwd` (prompts; `--user NAME`), which stores a bcrypt hash in `gui-auth` in the config directory. A running daemon uses a new login at the next sign-in. A headless daemon can instead be given `GHOSTWIRE_GUI_USER` and `GHOSTWIRE_GUI_PASSWORD` in its environment. Sessions last 12 hours. Five failed attempts lock sign-in for 30 seconds. Until a login is set, nobody can sign in.

Programs use the API token instead: the second line of `daemon-api` in the config directory, sent as `Authorization: Bearer <token>` or `?token=`. It is regenerated at each start.

`bash testdata/nat-test/demo.sh` starts a four-node mesh in Docker with the UI at `http://127.0.0.1:19999/` (login in `testdata/nat-test/demo.env`). Chat messages go to every member over gossip. They are authenticated with the mesh secret, shown with the gossip-level sender, and not encrypted on the underlay.

## Measurements

All figures are from one 16-core Apple Silicon laptop with every node on the same machine. They measure software cost, not what a link will deliver.

Kernel TUN, direct UDP: containers with real interfaces and NAT routers (`testdata/nat-test`), iperf3 over 6 seconds.

| Path | Measured |
|---|---|
| Node behind NAT to the relay | about 16 Gbit/s |
| Two NATed nodes, direct after hole punching (through both NAT routers) | about 16 Gbit/s |
| The same two nodes through the relay | about 8.5 Gbit/s |

In-process: Go benchmarks in `internal/tunnel`, which need no privileges.

| Path | Measured |
|---|---|
| Userspace mode, WireGuard over localhost UDP, TCP stream | 110 MB/s (~880 Mbit/s) |
| Two in-process nodes, direct | 207 MB/s (~1.6 Gbit/s) |
| The same two through a relay | 186 MB/s (~1.5 Gbit/s) |
| `https-mimic` transport alone (TLS + framing, loopback TCP) | 433 MB/s (~3.5 Gbit/s) |
| `https-mimic` with `obfuscate` | 365 MB/s (~2.9 Gbit/s) |

Through Cloudflare: one node reaching the admin only via a Cloudflare Tunnel hostname, from a home connection with 4.3 Mbit/s of uplink. Throughput was about 4 Mbit/s in each direction (uplink-limited), round-trip time 60-100 ms, no loss over 120 pings.

Per-transport latency and loss, with one node behind a NAT router connected to the relay over a link shaped with netem to 15 ms each way and loss applied in both directions, carrying a 4 Mbit/s UDP stream plus ping at 50 packets/s, and 720p30 2 Mbit/s RTP video:

| Transport | Link loss | RTT p50 | RTT p99 | Ping loss | UDP stream loss | H.264 decoder errors |
|---|---|---|---|---|---|---|
| `direct` | 0% | 30 ms | 41 ms | 0% | 0% | 0 |
| `direct` | 3% | 30 ms | 40 ms | 5.6% | 3.7% | 230 |
| `udp-obfs` | 0% | 30 ms | 39 ms | 0% | 0% | 0 |
| `udp-obfs` | 3% | 30 ms | 39 ms | 6.2% | 3.3% | 209 |
| `udp-obfs --fec 4` | 0% | 30 ms | 40 ms | 0% | 0% | 0 |
| `udp-obfs --fec 4` | 3% | 30 ms | 52 ms | 0.4% | 0.36% | 23 |
| `udp-obfs --fec 2` | 0% | 30 ms | 41 ms | 0% | 0% | 0 |
| `udp-obfs --fec 2` | 3% | 30 ms | 51 ms | 0.8% | 0.18% | 6 |
| `udp-obfs --fec 1` | 0% | 30 ms | 39 ms | 0% | 0% | 0 |
| `udp-obfs --fec 1` | 3% | 30 ms | 40 ms | 0% | 0.04% | 13 |
| `https-mimic` | 0% | 30 ms | 39 ms | 0% | 0% | 0 |
| `https-mimic` | 3% | 5.7 s | 9.6 s | 24% | 23% | 0 |

Ping loss counts a loss in either direction, so it is about twice the link loss. Decoder errors are error lines from ffmpeg decoding the 10-second H.264 stream. The H.265 stream decoded in every run except `https-mimic` at 3% loss, where it arrived too late to decode; ffmpeg's H.265 decoder logs too little for its error count to be useful.

- `udp-obfs` costs nothing measurable over `direct`.
- FEC removes most loss without changing the median round trip. `--fec 2` cut UDP loss from 3.3% to 0.18%, and `--fec 1` to 0.04%.
- A `quic` transport (WireGuard in QUIC DATAGRAM frames) was built and measured at a 132 ms median round trip and 32% loss on the same 3% link, because QUIC congestion control throttles datagrams. It was removed.
- `https-mimic` at 3% loss had a median round trip of 5.7 seconds.

RTSP was tested separately: an H.264 and an H.265 stream published over RTSP (RTP over UDP) through `udp-obfs --fec 2` at 3% link loss each decoded 300 of 300 frames.

Reproduce:

```bash
bash testdata/nat-test/run.sh                                       # needs Docker
bash testdata/nat-test/transports.sh                                # needs Docker; LOSS and DELAY override the link
go test ./internal/tunnel/ -run xxx -bench Throughput -benchtime 3s
```

## Files and settings

Config is YAML encrypted with age (scrypt work factor 2^18, about 256 MiB of RAM per encrypt or decrypt) and written atomically. Size container memory limits accordingly.

```
~/.config/gw/
  admin.enc     admin config, including the CA key
  config.enc    node config
  ca.crt        CA certificate
  daemon-api    loopback API URL and token for the CLI and scripts, written by `up`
  gui-auth      web UI username and password hash, written by `gui passwd`
```

| Setting | Purpose |
|---|---|
| `transport.active` | `udp-obfs`, `direct` or `https-mimic` (`init --transport`) |
| `transport.direct.listen_port` | mesh-wide WireGuard UDP port (`init --wg-port`) |
| `transport.direct.fec` | `udp-obfs` parity interval (`init --fec`) |
| `transport.https.server_name` | TLS SNI for `https-mimic` (`init --server-name`) |
| `transport.https.host_header` | HTTP Host when it differs from the SNI (`init --host-header`) |
| `transport.https.listen_addr` | enrollment server address (`init --listen`) |
| `transport.https.transport_listen_addr` | `https-mimic` tunnel listener (default `:8444`) |
| `transport.https.advertise_endpoint` | address joining nodes dial for the admin's transport (`init --advertise`) |
| `transport.https.obfuscate` | pad frames to common HTTPS sizes; must match on all nodes (`init --obfuscate`) |

| Environment variable | Purpose |
|---|---|
| `GHOSTWIRE_PASSPHRASE`, `GHOSTWIRE_PASSPHRASE_FILE` | non-interactive config passphrase |
| `GHOSTWIRE_ADVERTISE_IP` | underlay address to announce (`up --advertise-ip`) |
| `GHOSTWIRE_USERSPACE=1` | userspace mode (`up --userspace`) |
| `GHOSTWIRE_GUI_USER`, `GHOSTWIRE_GUI_PASSWORD` | web UI login for a headless daemon (otherwise `ghostwire gui passwd`) |
| `GHOSTWIRE_POLICY_ENFORCE=1` | drop policy-denied packets (default: observe-only) |
| `GHOSTWIRE_GOSSIP_CERTS=0` | accept gossip membership on the mesh secret alone |
| `GHOSTWIRE_CERT_VALIDITY` | lifetime of certificates an admin issues (default 24h) |
| `GHOSTWIRE_CERT_GRACE` | how long past expiry a certificate is honored (default 168h) |
| `GHOSTWIRE_CERT_RENEW_THRESHOLD` | overrides `cert_renewal_threshold`. A value longer than the certificate lifetime forces a renewal at startup. |

`ghostwire panic --wipe-config|--wipe-logs|--wipe-all --force` kills the daemon and overwrites, renames and deletes the files. Overwriting is not effective on copy-on-write filesystems or SSDs. Use full-disk encryption for those.

## Limits

- The mesh secret is shared by every node and never rotated. It authenticates gossip messages, keys the `udp-obfs` masking and the `https-mimic` knock. It does not decide who is a member.
- Revocations are held in memory on non-admin nodes. A node learns of them from the admin.
- A relay sees the traffic it relays.
- Policy is observe-only unless enabled, and cannot be configured beyond the built-in rules.
- Only IPv4 is carried.
- `ghostwire up` runs in the foreground only. `ghostwire status` reads the config and does not query the running daemon.
- The daemon binds fixed ports for gossip (7947/udp) and the GUI (9999/tcp), so one daemon runs per host.
- A mesh uses one transport. There is no automatic fallback from UDP to `https-mimic`.
- `https-mimic` stalls under packet loss because of TCP retransmission.
- Not tested: consumer or carrier-grade NATs, a real Kasm workspace, WebRTC, burst loss (the loss tests use independent random loss), Windows inbound ping to a native-mode node (blocked).
- Tested only in containers on one host: relay, hole punching, fallback, renewal, revocation and userspace mode. `https-mimic` has also been run through Cloudflare over the internet.

## Tests and deployment

`testdata/nat-test` needs Docker.

| Script | Covers |
|---|---|
| `run.sh` | Two nodes behind separate Linux NAT routers, a public relay and an unprivileged userspace node: enrollment, relay, hole punching, fallback, renewal, userspace. `TRANSPORT=https-mimic OBFUSCATE=1` runs the `https-mimic` variant. CI runs it as the `nat-test` job. |
| `lifecycle.sh` | 90-second certificates: renewal across lifetimes, restart inside and past the grace period, removal and revocation, re-enrollment, admin restart, policy enforcement. |
| `transports.sh` | Every transport on one netem-shaped link, with RTP video in H.264 and H.265. |
| `mavlink.sh` | MAVLink (pymavlink at both ends) through UDP and TCP port forwards, clean and with loss. |
| `demo.sh` | Not a test: a live four-node mesh with the web UI published on localhost. |

```bash
make test                                             # unit and in-process integration tests
bash testdata/nat-test/run.sh
bash testdata/nat-test/lifecycle.sh
bash testdata/nat-test/transports.sh
docker compose -f docker-compose.test.yml build       # older three-container mesh on one bridge
bash testdata/mesh-test/run-mesh-test.sh
```

`deploy/k8s/` has a Kubernetes manifest (ghostwire plus a Cloudflare `cloudflared` connector for enrollment) and a runbook. CI builds and tests on every push and pull request. Tagging `vX.Y.Z` publishes a multi-arch image to GHCR and release binaries.

## Requirements

- Go 1.26+
- Root or `NET_ADMIN` for the TUN device, or `--userspace` to run without either
- Linux, macOS or Windows
- Docker for the container tests
