# ghostwire

A WireGuard mesh VPN for small teams on hostile or awkward networks. Nodes find each other by gossip, prove who they are with short-lived certificates from the mesh's own CA, and reach each other directly where they can and through a relay where they cannot. The tunnel can run as plain WireGuard UDP for the lowest latency, or wrapped in a TLS WebSocket session where UDP or VPN traffic is blocked.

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

## What works today

| Area | State |
|---|---|
| WireGuard tunnel (wireguard-go), kernel TUN or in-process stack | Working |
| Transports: direct UDP, HTTPS-mimic (TLS + WebSocket), hybrid | Working; hybrid has no automatic fallback |
| Enrollment with one-time tokens, CA-pinned | Working |
| 24-hour certificates, renewed automatically over the mesh | Working |
| Gossip membership bound to certificates, failure detection | Working |
| Relay through a reachable node, hole punching | Working; tested across Linux NAT routers in containers |
| Policy engine (CEL) | Working, **observe-only by default**; only the built-in rules are loaded |
| Userspace mode (no TUN, no root) | Working |
| MAVLink / port forwarder, chat, local web GUI | Working |
| Behind a CDN (Cloudflare Tunnel), domain fronting | Working through Cloudflare; fronting only within one zone |
| QUIC, DNS-over-HTTPS, standalone fronting transport | Code exists, not used by the daemon |
| Post-quantum key exchange, attestation, canary, encrypted logging, secure memory, STUN | Code exists, not used by the daemon |

## Quick start

Go 1.26+ (go.mod pins the toolchain; `go` downloads it).

```bash
make build          # current platform
make release        # linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64
make test           # tests with the race detector
```

```bash
# 1. On the node that will be the admin: create the mesh (CA, admin identity, encrypted config)
ghostwire init --mesh-name ops --server-name vpn.example.com --listen :8443

# 2. Start it
ghostwire up -f

# 3. Mint a one-time enrollment token against the running daemon
ghostwire token create --role operator --expires 1h

# 4. On another machine: join, then start
ghostwire join --token gw_enroll_... --endpoint vpn.example.com:8443
ghostwire up -f

# Emergency: stop the daemon and overwrite + delete config
ghostwire panic --wipe-all --force
```

`init`, `up`, `join`, `enroll`, `status` and `token` read the config passphrase from `GHOSTWIRE_PASSPHRASE` or `GHOSTWIRE_PASSPHRASE_FILE` before prompting, so they run without a TTY.

### Choosing how nodes connect

The transport is chosen once, at `init`, and every node that joins inherits it.

| `init --transport` | Wire format | Use when |
|---|---|---|
| `direct` | Plain WireGuard UDP on one mesh-wide port (`--wg-port`, default 51820) | UDP is allowed. Lowest latency; the right choice for live video. |
| `https-mimic` (default) | WireGuard inside a TLS 1.3 WebSocket session over TCP | UDP or VPN traffic is blocked or watched. |
| `hybrid` | Sends over direct UDP, also accepts HTTPS-mimic connections | Mixed; there is no automatic fallback between the two yet. |

Useful additions:

| Flag | Purpose |
|---|---|
| `init --advertise host:port` | Address joining nodes dial for the admin's transport, when it differs from the listen address (behind NAT or a tunnel). |
| `init --host-header name` | HTTP Host for the HTTPS-mimic upgrade when it differs from `--server-name` (domain fronting, below). |
| `up --advertise-ip IP` | Underlay address this node announces to peers (`GHOSTWIRE_ADVERTISE_IP`). Set it on a VPS behind 1:1 NAT, or when the mesh rides another overlay such as Cloudflare Mesh or a site VPN. |
| `up --userspace` | Run without a TUN device or privileges (below). |

## How a node is put together

```mermaid
flowchart TB
    apps["Applications on the host"]
    subgraph daemon["ghostwire up"]
        direction TB
        tun["TUN interface<br/>or in-process TCP/IP stack"]
        filter["Packet filter<br/>policy verdict per flow, relay turn-around"]
        wg["WireGuard<br/>Noise IK, per-peer sessions"]
        bind{"Transport"}
        udp["Direct UDP"]
        https["HTTPS-mimic<br/>TLS 1.3 + WebSocket frames"]
        gossip["Gossip<br/>membership, liveness, relay hints"]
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

Every packet takes the same path: from the TUN, through the filter, into WireGuard, and out over the mesh's transport. Gossip decides who the peers are; the route monitor decides whether each one is reached over its own WireGuard session or a relay's.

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

A node has one 32-byte seed. It yields an Ed25519 key (signatures, certificate) and, from the same seed, an X25519 key (WireGuard):

```
seed (32 random bytes)
Ed25519 private key = ed25519.NewKeyFromSeed(seed)
h = SHA-512(seed); clamp h[0:32] per RFC 7748
X25519 private key  = h[0:32]            (WireGuard, Noise IK)
X25519 public key   = ScalarBaseMult(private)
```

The CA private key lives in the admin's encrypted config and is loaded by the running admin daemon; it is not offline.

### Enrollment

A token is a CA-signed blob naming the mesh ID, allowed roles, expiry, use count and optionally a node name. Because it contains the mesh ID, the joining node can authenticate the admin before it sends anything.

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
    Note over A: token signature, expiry and use count<br/>name valid and not taken<br/>allocate mesh IP, issue 24 h certificate
    A-->>N: certificate, CA certificate, mesh secret, transport config, peer list
    Note over N: verify the certificate chains to the pinned CA<br/>save encrypted config
```

- Node names are 1-63 characters of letters, digits, `.`, `_`, `-`, and unique. A name already in use is refused unless the token was created for exactly that name (`token create --name node-7`); that is how a node re-enrolls and keeps its mesh IP. The admin's own name can never be re-issued.
- A failed enrollment does not consume a token use.
- `token create` talks to the running daemon and is honored at once. `enroll create|list|revoke` edit the encrypted config offline and are for when the daemon is stopped (a running daemon holds its own copy and overwrites the file).

### Renewal

Certificates live 24 hours and are renewed when fewer than `cert_renewal_threshold` (default 6 h) remain. Nodes ask the admin through the tunnel; the admin, holding the CA, reissues its own at startup and hourly.

```mermaid
sequenceDiagram
    participant N as Node
    participant A as Admin, reached at its mesh IP
    N->>A: TLS pinned to the mesh CA
    N->>A: POST /renew {current certificate, nonce, timestamp,<br/>signature by the certificate's key}
    Note over A: certificate from this CA, expired by at most 7 days<br/>signature valid, timestamp within 5 min, nonce unused<br/>node still in the peer list with the same WireGuard key
    A-->>N: new certificate (same key, roles, mesh IP)
    Note over N: install only if it verifies for its own ID and key<br/>announce it in gossip
```

The server keeps no per-node renewal state. The membership check is what makes removal stick: a node dropped from the admin's peer list, or re-enrolled under a new key, cannot renew its old certificate. A certificate up to 7 days past expiry is still accepted for renewal and as gossip identity, so a node that was offline is not locked out; past that it must re-enroll. There is no revocation list, so a removed node's last certificate remains usable as gossip identity until it ages out of that window.

## Gossip

SWIM-style gossip over UDP port 7947 on the underlay, as JSON datagrams. Every message carries an HMAC-SHA256 tag (truncated to 16 bytes) keyed with the mesh secret, a timestamp checked to within 30 seconds, and is deduplicated against replay. Messages are authenticated but **not encrypted**; that includes chat.

### Who is a member

The HMAC only proves the sender holds the mesh secret, which every enrolled node does. Identity therefore comes from certificates:

```mermaid
flowchart TD
    rec["Member record arrives"] --> hascert{"Carries a certificate?"}
    hascert -->|yes| verify{"Issued by the mesh CA, and names exactly this<br/>node ID, WireGuard key, mesh IP and roles?"}
    verify -->|no| drop["Reject"]
    verify -->|yes| newer{"Changes an established identity?"}
    newer -->|"no"| accept["Accept; peer is added to WireGuard and policy"]
    newer -->|"yes, and the certificate is newer"| accept
    newer -->|"yes, but the certificate is older"| drop
    hascert -->|no| known{"Restates an identity already established?"}
    known -->|yes| state["Accept state and endpoint changes only"]
    known -->|no| fetch["Reject, and ask the sender for certificates"]
```

- Gossip is sent both to a member's underlay address and, through the tunnel, to its mesh IP, so it keeps working when no underlay UDP path exists (behind a CDN, or when two nodes only reach each other through a relay).
- Certificates travel in sync messages, not in pings. A node that hears from a peer it has no trusted record for asks for a sync, and both sides exchange certificates.
- A node's identity changes only by re-enrollment, which issues a newer certificate. Peers follow it and re-key the tunnel.
- Peers listed in a node's own config (delivered over the pinned enrollment channel) are trusted until their certificate arrives.
- What the mesh secret alone still allows: reporting a node suspect or dead (which it refutes), and advertising a wrong underlay endpoint for it (a nuisance; WireGuard still authenticates the peer).
- `GHOSTWIRE_GOSSIP_CERTS=0` turns the binding off, for a mesh that still has nodes on a build that does not send certificates.

### Failure detection

```mermaid
stateDiagram-v2
    [*] --> Alive: admitted
    Alive --> Suspect: direct and indirect probes all fail
    Suspect --> Alive: answers, is reached by a helper, or refutes
    Suspect --> Dead: 15 s without refutation
    Dead --> Alive: refutes with a higher incarnation
```

Each node probes a random member every 2 seconds, and every third round re-probes one it holds as suspect or dead. If the probe times out it asks up to three other members to try; only if none of them reaches the target is it suspected. A node that learns it is suspected or declared dead raises its incarnation number, which overrides the rumor everywhere. Replies and broadcasts go to the address a member was last heard from rather than the one it advertises, so a node behind NAT stays reachable for gossip as long as it keeps talking to a public one.

## Transports

### Direct UDP

Standard WireGuard datagrams between peers, with the kernel's batching and segmentation offloads where available. Every node listens on the same mesh-wide port, so a peer's tunnel endpoint is its underlay address plus that port.

### HTTPS-mimic

WireGuard packets carried as WebSocket binary frames inside TLS 1.3 over TCP. To a network observer it is a TLS connection to `server_name`; inside it is a standard WebSocket upgrade followed by binary frames.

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

The tag is the "knock" that tells a real peer from a prober:

```
nonce          = 16 random bytes per attempt, sent as Sec-WebSocket-Key
window         = floor(unix_time / 30)
material       = HKDF-SHA256(secret = mesh_secret, salt = "ghostwire-knock-v2",
                             info = client_wireguard_pubkey || window || nonce, 64 bytes)

material[0:16]   -> URL path          material[32:48] -> X-Client-Token
material[16:32]  -> X-Request-ID      material[48:50] -> frame length mask (never sent)
```

The server recomputes it for each known peer across windows W-1, W, W+1, compares in constant time, and remembers accepted knocks for three windows so a captured one cannot be replayed. Because every attempt has its own nonce, a node can reconnect immediately. This is knock **v2**; every node in a mesh must run a build that speaks it.

Frame layout, client to server (server frames omit the mask):

| Field | Size | Contents |
|---|---|---|
| Opcode | 1 | `0x82` (final, binary) |
| Length | 1, 3 or 9 | RFC 6455 payload length, MASK bit set |
| Mask key | 4 | random per frame |
| Real length | 2 | length of the WireGuard packet, XORed with the length mask |
| Packet | n | one WireGuard packet |
| Padding | 4-64 | random bytes, random length |

With `transport.https.obfuscate` set (it must match on every node) frames are additionally padded up to common HTTPS response sizes. Timing is not altered and no decoy traffic is sent.

What this transport does not do: the client does not verify the server's TLS certificate (the WireGuard handshake inside authenticates the peer, but an active attacker who intercepts TLS can see that the session carries a tunnel); the TLS ClientHello is Go's, not a browser's; and a rejected knock gets a fixed page rather than a real site.

### Behind a CDN

Because the handshake is a genuine WebSocket upgrade and everything after it is well-formed frames, the HTTPS-mimic transport passes through an HTTP intermediary that proxies WebSockets. Tested through Cloudflare: a node whose only path to the admin was a Cloudflare Tunnel hostname enrolled, brought the tunnel up, gossiped, renewed its certificate and carried traffic, with the admin's transport port and all underlay UDP blocked.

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

Point the CDN (for Cloudflare Tunnel: an ingress rule for `gw.example.com` to `https://<admin>:8444` with origin certificate verification off) at the admin's transport listener. Things that make this work, and that the test turned up:

- The client offers only HTTP/1.1 in TLS. Offered HTTP/2, an edge selects it and the upgrade request is no longer valid.
- A node is admitted to the admin's tunnel the moment it enrolls, not when gossip first hears from it. Behind a CDN there is no UDP path for gossip until the tunnel exists.
- Gossip is sent to a member's mesh IP through the tunnel as well as to its underlay address, so membership, liveness and certificate renewal all work with no direct path at all.
- Enrollment itself (`join --endpoint`) is a plain HTTPS request to the admin's enrollment port and needs its own route: a second hostname on the CDN, or direct access during provisioning.
- The CDN terminates the outer TLS, so it can see that the session is a WebSocket carrying opaque binary frames. The WireGuard packets inside remain end to end.

**Domain fronting.** `transport.https.server_name` is the TLS SNI and `transport.https.host_header` (`init --host-header`) is the HTTP Host, so they can differ. On Cloudflare this works between hostnames of the same zone (a request with SNI `docs.example.com` and Host `gw.example.com` reached the origin) and is refused with 403 across zones. It hides which hostname is being used, not which domain.

## Relay and NAT

Two nodes that are both behind NAT cannot open a connection to each other. A node with the `relay` or `admin` role on a reachable address solves that twice over.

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

**Relaying.** Each node watches the direct WireGuard link to every peer. A link is up if a handshake has completed and something was received in the last 60 seconds (peers send a keepalive every 25). When a link is down, that peer's mesh IP is routed through a relay's session instead, and moved back as soon as the direct link returns. The relay forwards inside the tunnel layer, so its host needs no IP forwarding or routing setup.

- The relay terminates both sessions and so **sees relayed traffic in the clear**. Only members whose certificate carries the relay or admin role are used.
- A relay never routes through another relay; it must reach the nodes it serves directly. Forwarded packets have their TTL decremented.
- Under policy enforcement, transit is judged as the sender's egress to the destination, so relaying cannot reach anything the sender could not reach directly.
- Both ends decide from their own link state. During a one-way failure one side may relay while the other does not, and packets drop until both have noticed.
- Works over every transport.

**Hole punching** (`direct` and `hybrid`). A relay publishes the underlay address it sees each peer's WireGuard socket at. A node with no direct link to a peer alternates that address with the one the peer advertises, every 30 seconds. It does not work when a NAT assigns a different port per destination (symmetric NAT); those pairs stay on the relay. It can also fail against a router that accepts unsolicited packets on its WAN side instead of dropping them: the far node's first packet then occupies the port mapping the real flow needs. Routers with an ordinary inbound firewall are unaffected.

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

Verdicts are cached per flow (direction, addresses, protocol, destination port) and dropped whenever peers or policies change, so a steady stream is not re-evaluated per packet.

**Enforcement is observe-only by default**: denied flows are logged once and still pass. Set `GHOSTWIRE_POLICY_ENFORCE=1` to drop them. Before doing so, note that only the built-in rules below are loaded (there is no policy file yet), and they deny some things you may want, such as ICMP between operators.

| Rule | Who | May reach |
|---|---|---|
| admin-full-access | `admin` | everything |
| relay-forward | `relay` | everything |
| operator-mesh-access | `operator` | TCP/UDP to operators, relays, admins |
| sensor-egress-only | `sensor` | TCP/UDP out to collectors and admins |
| default-deny | everyone | nothing else |

CEL variables: `source_node_id`, `source_roles`, `source_compartment`, `source_ip`, `dest_node_id`, `dest_roles`, `dest_compartment`, `dest_ip`, `dest_port`, `protocol`, `direction`, `metadata`.

```yaml
- name: operators-mesh-access
  priority: 50
  subjects: { roles: [operator] }
  resources: { nodes: ["*"], protocols: [tcp, udp] }
  condition: 'dest_roles.exists(r, r == "operator" || r == "relay")'
  effect: allow
```

Roles, as signed into certificates: `admin` (CA, enrollment, relays), `relay` (forwards for others), `operator`, `sensor`, `endpoint`.

## Userspace mode

`ghostwire up` normally creates a kernel TUN interface, which needs root or `NET_ADMIN` and `/dev/net/tun`. Where those are not available — a Kasm workspace, an unprivileged container or pod — run it with `--userspace` (or `GHOSTWIRE_USERSPACE=1`). The tunnel then ends in a TCP/IP stack inside the ghostwire process: nothing privileged, no change to the host's network.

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

| | |
|---|---|
| `--socks ADDR` | SOCKS5 proxy (no auth, CONNECT) into the mesh; default `127.0.0.1:1080`, empty to disable. It only connects to IP addresses inside the mesh subnet. |
| `--expose [tcp\|udp:]PORT[=HOST:PORT]` | Makes a local service reachable on this node's mesh IP. Target defaults to `127.0.0.1:PORT`. UDP forwards reply to whichever mesh peer sent last (one stream: telemetry, video). |

Everything else behaves the same, including relaying and certificate renewal. What does not work is anything that needs an interface: `ping` to a mesh IP from the host, or applications that cannot use a SOCKS proxy or a forwarded port.

## Port forwarder (MAVLink)

A TCP/UDP forwarder for connecting a ground control station to a flight controller on another mesh node, managed from the GUI or its API. Nothing is configured on the flight-controller side; the tunnel makes it reachable.

```mermaid
flowchart LR
    gcs["QGroundControl"] -->|"localhost:14550"| link["Forwarder link<br/>on the GCS node"]
    link -->|"mesh tunnel"| fc["Flight controller<br/>mesh_ip:5760 on the drone node"]
```

```bash
curl -X POST "http://127.0.0.1:9999/api/mavlink/links?token=..." \
  -H 'Content-Type: application/json' \
  -d '{"name":"drone-1","protocol":"tcp","listen_addr":"127.0.0.1:14550","target_addr":"10.100.0.2:5760"}'
curl "http://127.0.0.1:9999/api/mavlink/links?token=..."
curl -X DELETE "http://127.0.0.1:9999/api/mavlink/links?token=...&name=drone-1"
```

It forwards bytes and does not parse or validate MAVLink. The GUI's "Connect to Flight Controller" form listens on `0.0.0.0`, so anything that can reach that port on the GCS host can talk to the flight controller; use the API with a loopback `listen_addr` if that is not what you want. UDP links reply to whichever client sent last.

## GUI and chat

`ghostwire up` serves a web UI and API on `127.0.0.1:9999`, guarded by a token printed at startup: peers, status, chat, forwarder links, enrollment tokens, and a disconnect button that shuts the daemon down. Chat messages go to every member over gossip; they are authenticated with the mesh secret and shown with the gossip-level sender, but they are **not encrypted** on the underlay.

## Throughput

All figures are from one 16-core Apple Silicon laptop, with every node on the same machine. They show what the software costs, not what a link will deliver: on a real path the underlay is almost always the limit.

**Kernel TUN, direct UDP** — containers with real interfaces and NAT routers (`testdata/nat-test`), measured with iperf3 over 6 seconds:

| Path | Measured |
|---|---|
| Node behind NAT to the relay | about 16 Gbit/s |
| Two NATed nodes, direct after hole punching (through both NAT routers) | about 16 Gbit/s |
| The same two nodes through the relay | about 8.5 Gbit/s |

**In-process** — Go benchmarks in `internal/tunnel`, which need no privileges:

| Path | Measured |
|---|---|
| Userspace mode, WireGuard over localhost UDP, TCP stream | 110 MB/s (~880 Mbit/s) |
| Two in-process nodes, direct | 207 MB/s (~1.6 Gbit/s) |
| The same two through a relay | 186 MB/s (~1.5 Gbit/s) |
| HTTPS-mimic transport alone (TLS + framing, loopback TCP) | 433 MB/s (~3.5 Gbit/s) |
| HTTPS-mimic with `obfuscate` | 365 MB/s (~2.9 Gbit/s) |

**Through Cloudflare** — one node reaching the admin only via a Cloudflare Tunnel hostname, from a home connection with 4.3 Mbit/s of uplink: about 4 Mbit/s in each direction (the uplink was the limit), round-trip times of 60-100 ms, no loss over 120 pings.

What to take from it: with a kernel TUN the tunnel is far faster than any link it will run over, relaying roughly halves the ceiling, and userspace mode is the slow configuration at a little under 1 Gbit/s. For live video the number that matters is not throughput but loss behavior: over `direct`, a lost packet is just lost; over `https-mimic` (TCP), one lost segment stalls everything behind it until it is retransmitted.

```bash
bash testdata/nat-test/run.sh                                       # needs Docker
go test ./internal/tunnel/ -run xxx -bench Throughput -benchtime 3s
```

## Files and settings

Config is YAML encrypted with age (scrypt work factor 2^18, about 256 MiB of RAM per encrypt or decrypt; size container limits accordingly) and written atomically.

```
~/.config/gw/
  admin.enc     admin config, including the CA key
  config.enc    node config
  ca.crt        CA certificate
  daemon-api    loopback API URL and token, written by `up` for `token create`
```

| Setting | Purpose |
|---|---|
| `transport.active` | `direct`, `https-mimic` or `hybrid` (`init --transport`) |
| `transport.direct.listen_port` | mesh-wide WireGuard UDP port (`init --wg-port`) |
| `transport.https.server_name` | TLS SNI for HTTPS-mimic (`init --server-name`) |
| `transport.https.host_header` | HTTP Host when it differs from the SNI (`init --host-header`) |
| `transport.https.listen_addr` | enrollment server address (`init --listen`) |
| `transport.https.transport_listen_addr` | HTTPS-mimic tunnel listener (default `:8444`) |
| `transport.https.advertise_endpoint` | address joining nodes dial for the admin's transport (`init --advertise`) |
| `transport.https.obfuscate` | pad frames to common HTTPS sizes; must match on all nodes |
| `GHOSTWIRE_PASSPHRASE`, `GHOSTWIRE_PASSPHRASE_FILE` | non-interactive config passphrase |
| `GHOSTWIRE_ADVERTISE_IP` | underlay address to announce (`up --advertise-ip`) |
| `GHOSTWIRE_USERSPACE=1` | userspace mode (`up --userspace`) |
| `GHOSTWIRE_POLICY_ENFORCE=1` | drop policy-denied packets (default: observe-only) |
| `GHOSTWIRE_GOSSIP_CERTS=0` | accept gossip membership on the mesh secret alone |
| `GHOSTWIRE_CERT_RENEW_THRESHOLD` | override `cert_renewal_threshold` (a duration; longer than 24h forces a renewal at startup, used by the tests) |

`ghostwire panic --wipe-config|--wipe-logs|--wipe-all --force` kills the daemon and overwrites, renames and deletes the files. Overwriting is not effective on copy-on-write filesystems or SSDs; rely on full-disk encryption for that.

## Limits worth knowing

- The mesh secret is shared by every node and never rotated. It authenticates gossip messages and the HTTPS-mimic knock; it no longer decides who is a member.
- No revocation list. Removing a node from the admin's peer list stops its renewals; its last certificate is honored as gossip identity for up to 7 days past expiry.
- A relay sees the traffic it relays.
- Policy is observe-only unless switched on, and cannot yet be configured beyond the built-in rules. Only IPv4 is carried.
- `ghostwire up` runs in the foreground only. `ghostwire status` reads the config; it does not query the running daemon.
- The daemon binds fixed ports for gossip (7947/udp) and the GUI (9999/tcp), so one daemon per host.
- Relay, hole punching, fallback, renewal and userspace mode are exercised in containers behind Linux NAT routers (`testdata/nat-test`), all on one host. The HTTPS-mimic transport has been run through Cloudflare over the internet. Not yet exercised against consumer or carrier-grade NATs, or inside a real Kasm workspace.

## Deployment and testing

`deploy/k8s/` has a Kubernetes manifest (ghostwire plus a Cloudflare `cloudflared` connector for enrollment) and a runbook. CI builds and tests on every push and pull request; tagging `vX.Y.Z` publishes a multi-arch image to GHCR and release binaries.

```bash
make test                                             # unit and in-process integration tests
bash testdata/nat-test/run.sh                         # NAT routers, relay, hole punching, userspace (Docker)
docker compose -f docker-compose.test.yml build       # older three-container mesh on one bridge
bash testdata/mesh-test/run-mesh-test.sh
```

## Requirements

- Go 1.26+
- Root or `NET_ADMIN` for the TUN device, or `--userspace` to run without either
- macOS, Linux or Windows
- Docker, optionally, for the container mesh test
