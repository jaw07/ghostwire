package tunnel

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LinkStat is what WireGuard reports about one peer's direct link.
type LinkStat struct {
	LastHandshake time.Time // zero if no handshake has ever completed
	RxBytes       uint64
	Endpoint      string // where WireGuard currently sends, and last heard from
}

// parseLinkStats extracts per-peer link state from a wireguard-go IPC dump,
// keyed by hex public key.
func parseLinkStats(ipc string) map[string]LinkStat {
	stats := make(map[string]LinkStat)
	var key string
	var cur LinkStat
	flush := func() {
		if key != "" {
			stats[key] = cur
		}
	}
	for _, line := range strings.Split(ipc, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			key, cur = v, LinkStat{}
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				cur.LastHandshake = time.Unix(sec, 0)
			}
		case "rx_bytes":
			cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
		case "endpoint":
			cur.Endpoint = v
		}
	}
	flush()
	return stats
}

// LinkStats returns the direct-link state of every configured peer, keyed by
// node ID.
func (d *Device) LinkStats() (map[string]LinkStat, error) {
	ipc, err := d.wgDevice.IpcGet()
	if err != nil {
		return nil, err
	}
	byKey := parseLinkStats(ipc)

	d.peersMu.RLock()
	defer d.peersMu.RUnlock()
	out := make(map[string]LinkStat, len(d.peers))
	for id, p := range d.peers {
		if st, ok := byKey[hex.EncodeToString(p.PublicKey[:])]; ok {
			out[id] = st
		}
	}
	return out, nil
}

// SetPeerRoute chooses how traffic for a peer's mesh IP leaves this node:
// through the peer's own WireGuard session (via == "") or through a relay
// peer's. WireGuard keeps each address under exactly one peer, so assigning it
// to one takes it from the other. The peer itself stays configured either
// way, so it keeps trying to reach the peer directly.
func (d *Device) SetPeerRoute(nodeID, via string) error {
	d.peersMu.Lock()
	defer d.peersMu.Unlock()

	peer, ok := d.peers[nodeID]
	if !ok {
		return fmt.Errorf("peer %s not found", nodeID)
	}
	carrier := peer
	if via != "" {
		if carrier, ok = d.peers[via]; !ok {
			return fmt.Errorf("relay %s not found", via)
		}
	}
	ipc := fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", keyToHex(carrier.PublicKey[:]), peer.MeshIP)
	if err := d.wgDevice.IpcSet(ipc); err != nil {
		return fmt.Errorf("route %s via %q: %w", nodeID, via, err)
	}
	peer.Via = via
	return nil
}

// SetPeerEndpoint points a peer's direct link at addr ("host:port").
func (d *Device) SetPeerEndpoint(nodeID, addr string) error {
	d.peersMu.RLock()
	peer, ok := d.peers[nodeID]
	d.peersMu.RUnlock()
	if !ok {
		return fmt.Errorf("peer %s not found", nodeID)
	}
	// Now that there is somewhere to send, keep the path alive.
	return d.wgDevice.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=%s\npersistent_keepalive_interval=%d\n", keyToHex(peer.PublicKey[:]), addr, PeerKeepalive))
}

// PeerKeepalive is the WireGuard keepalive interval, in seconds, for every
// peer with a known address. It is short because it sets how quickly a dead
// path is detected (see linkAliveWindow); the cost is one 32-byte packet per
// peer every five seconds.
const PeerKeepalive = 5

// SetPeerKeepalive turns on keepalives towards a peer.
func (d *Device) SetPeerKeepalive(nodeID string) error {
	d.peersMu.RLock()
	peer, ok := d.peers[nodeID]
	d.peersMu.RUnlock()
	if !ok {
		return fmt.Errorf("peer %s not found", nodeID)
	}
	return d.wgDevice.IpcSet(fmt.Sprintf("public_key=%s\npersistent_keepalive_interval=%d\n", keyToHex(peer.PublicKey[:]), PeerKeepalive))
}

// Timing of the route monitor.
const (
	// linkAliveWindow is how recently a direct link must have received
	// something to count as up. Peers send a keepalive every
	// PeerKeepalive seconds, so a working link is never quiet for this long;
	// a dead one is noticed, and its traffic moved to a relay, within it.
	linkAliveWindow = 15 * time.Second
	// linkGrace is how long a newly added peer gets to complete its first
	// direct handshake before its traffic is sent through a relay.
	linkGrace = 10 * time.Second
	// candidateRotate is how often a peer with no direct link is pointed at
	// its next candidate endpoint.
	candidateRotate = 30 * time.Second
)

// routePeer is the planner's view of one peer.
type routePeer struct {
	NodeID  string
	Alive   bool   // direct link is up
	Pending bool   // newly added, still inside linkGrace
	IsRelay bool   // holds the relay or admin role
	Via     string // current route ("" = direct)
}

// planRoutes decides, for every peer, whether its traffic goes direct ("") or
// through a relay (that relay's node ID).
//
//   - A peer whose direct link is up, or which is still inside its grace
//     period, is reached directly.
//   - Otherwise it is reached through a relay whose own direct link is up.
//     The relay already in use is kept while it stays up, so routes do not
//     flap between equally good relays.
//   - A relay node never routes through another relay. Relays must reach the
//     nodes they serve directly; chaining them could loop.
func planRoutes(peers []routePeer, selfIsRelay bool) map[string]string {
	var relays []string
	alive := make(map[string]bool, len(peers))
	for _, p := range peers {
		alive[p.NodeID] = p.Alive
		if p.IsRelay && p.Alive {
			relays = append(relays, p.NodeID)
		}
	}
	sort.Strings(relays)

	plan := make(map[string]string, len(peers))
	for _, p := range peers {
		plan[p.NodeID] = ""
		if p.Alive || p.Pending || selfIsRelay {
			continue
		}
		if p.Via != "" && p.Via != p.NodeID && alive[p.Via] {
			keep := false
			for _, r := range relays {
				if r == p.Via {
					keep = true
				}
			}
			if keep {
				plan[p.NodeID] = p.Via
				continue
			}
		}
		for _, r := range relays {
			if r != p.NodeID {
				plan[p.NodeID] = r
				break
			}
		}
	}
	return plan
}

// RouteMonitor keeps each peer reachable by the best available path. It
// watches the direct WireGuard link to every peer; when one is down it sends
// that peer's traffic through a relay, keeps trying candidate endpoints for a
// direct link (including the address a relay observes the peer at, which is
// what lets two nodes behind NAT find each other), and moves back to the
// direct path as soon as it comes up.
type RouteMonitor struct {
	dev         *Device
	selfIsRelay bool
	relays      func() map[string]bool // node IDs currently holding a relay role
	punch       bool                   // rotate endpoint candidates (UDP transports only)
	now         func() time.Time
	OnChange    func(nodeID, via string)

	mu    sync.Mutex
	links map[string]*linkTrack
}

type linkTrack struct {
	firstSeen  time.Time
	rx         uint64
	lastRx     time.Time
	keepalive  bool     // keepalives have been turned on for this peer
	candidates []string // endpoints to try while the direct link is down
	next       int
	lastRotate time.Time
	alive      bool
}

// NewRouteMonitor creates a monitor for dev. relays reports which node IDs
// may be used as relays. punch enables endpoint-candidate rotation and should
// be set only when peers are reached over UDP.
func NewRouteMonitor(dev *Device, selfIsRelay bool, relays func() map[string]bool, punch bool) *RouteMonitor {
	return &RouteMonitor{
		dev: dev, selfIsRelay: selfIsRelay, relays: relays, punch: punch,
		now: time.Now, links: make(map[string]*linkTrack),
	}
}

// AddCandidate records an endpoint at which a peer might be reachable
// directly. Candidates are tried in turn while the peer has no direct link.
func (m *RouteMonitor) AddCandidate(nodeID, addr string) {
	if addr == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	lt := m.track(nodeID)
	for _, c := range lt.candidates {
		if c == addr {
			return
		}
	}
	// Keep the list short: the first entry (the advertised address) and the
	// most recent observations.
	if len(lt.candidates) >= 4 {
		lt.candidates = append(lt.candidates[:1], lt.candidates[2:]...)
	}
	lt.candidates = append(lt.candidates, addr)
}

// DirectAlive reports whether the direct link to a peer is currently up.
func (m *RouteMonitor) DirectAlive(nodeID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	lt, ok := m.links[nodeID]
	return ok && lt.alive
}

func (m *RouteMonitor) track(nodeID string) *linkTrack {
	lt, ok := m.links[nodeID]
	if !ok {
		lt = &linkTrack{firstSeen: m.now()}
		m.links[nodeID] = lt
	}
	return lt
}

// Tick takes one look at every link and applies any route change.
func (m *RouteMonitor) Tick() {
	stats, err := m.dev.LinkStats()
	if err != nil {
		return
	}
	relays := m.relays()
	now := m.now()

	m.mu.Lock()
	for id := range m.links {
		if _, ok := stats[id]; !ok {
			delete(m.links, id) // peer was removed
		}
	}
	peers := make([]routePeer, 0, len(stats))
	type rotate struct{ id, addr string }
	var rotations []rotate
	var startKeepalive []string
	for id, st := range stats {
		lt := m.track(id)
		// A peer admitted without an address (it connects to us) starts with
		// keepalives off. Once WireGuard knows where it is, turn them on:
		// the peer judges this link by what it receives from us.
		if !lt.keepalive && st.Endpoint != "" {
			lt.keepalive = true
			startKeepalive = append(startKeepalive, id)
		}
		if st.RxBytes != lt.rx {
			lt.rx, lt.lastRx = st.RxBytes, now
		}
		heard := lt.lastRx
		if st.LastHandshake.After(heard) {
			heard = st.LastHandshake
		}
		lt.alive = !st.LastHandshake.IsZero() && now.Sub(heard) <= linkAliveWindow

		if m.punch && !lt.alive && len(lt.candidates) > 0 && now.Sub(lt.lastRotate) >= candidateRotate {
			lt.lastRotate = now
			rotations = append(rotations, rotate{id, lt.candidates[lt.next%len(lt.candidates)]})
			lt.next++
		}

		var via string
		if p, ok := m.dev.GetPeer(id); ok {
			via = p.Via
		}
		peers = append(peers, routePeer{
			NodeID: id, Alive: lt.alive, Pending: now.Sub(lt.firstSeen) < linkGrace,
			IsRelay: relays[id], Via: via,
		})
	}
	m.mu.Unlock()

	for _, id := range startKeepalive {
		m.dev.SetPeerKeepalive(id)
	}
	for _, r := range rotations {
		m.dev.SetPeerEndpoint(r.id, r.addr)
	}

	plan := planRoutes(peers, m.selfIsRelay)
	for _, p := range peers {
		want := plan[p.NodeID]
		if want == p.Via {
			continue
		}
		if err := m.dev.SetPeerRoute(p.NodeID, want); err == nil && m.OnChange != nil {
			m.OnChange(p.NodeID, want)
		}
	}
}

// ObservedEndpoints returns, for every peer with a live direct link, the
// address this node sees it at. A relay publishes these so that two nodes
// behind NAT can aim at each other's public address.
func (m *RouteMonitor) ObservedEndpoints() map[string]string {
	stats, err := m.dev.LinkStats()
	if err != nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string)
	for id, st := range stats {
		if lt, ok := m.links[id]; ok && lt.alive && st.Endpoint != "" {
			out[id] = st.Endpoint
		}
	}
	return out
}
