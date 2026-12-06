package policy

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// PacketVerdict is the result of packet inspection
type PacketVerdict uint8

const (
	VerdictAllow PacketVerdict = iota
	VerdictDrop
	VerdictLog
)

// Stats tracks policy enforcement statistics
type Stats struct {
	Allowed   uint64
	Denied    uint64
	Evaluated uint64
}

// Enforcer inspects packets and enforces policies
type Enforcer struct {
	engine     *Engine
	localID    string
	localRoles []string
	localComp  string

	// Peer information cache. peerByIP indexes the same records by mesh IP for
	// the per-packet lookup; when two node IDs claim one IP the first one
	// registered keeps it, so a later claimant cannot take over an address
	// (and lookups are deterministic).
	peerInfo   map[string]*PeerInfo
	peerByIP   map[netip.Addr]*PeerInfo
	peerInfoMu sync.RWMutex

	// Verdict cache for the data path. A verdict is a pure function of the
	// flow key, the registered peers and the loaded policies, so it is cached
	// per flow and dropped whenever peers or policies change. This keeps a
	// steady flow (video, telemetry) off the rule/CEL evaluation path.
	flowMu    sync.RWMutex
	flows     map[flowKey]PacketVerdict
	flowsAt   cacheStamp    // state the cached verdicts were computed against
	peerEpoch atomic.Uint64 // bumped on every peer registration/removal

	// Statistics
	stats Stats

	// Logging
	logDenied bool
	onDeny    func(*Request, *Decision)
}

// flowKey identifies a flow for the verdict cache.
type flowKey struct {
	dir      uint8 // 0 egress, 1 ingress, 2 forward
	src, dst netip.Addr
	proto    uint8
	dstPort  uint16
}

// cacheStamp captures the inputs a verdict depends on besides the flow key:
// the loaded policy set and the registered peers.
type cacheStamp struct {
	policyGen uint64
	peerEpoch uint64
}

// maxCachedFlows bounds the verdict cache; when it fills (e.g. a port scan)
// the cache is simply dropped and rebuilt.
const maxCachedFlows = 8192

// PeerInfo caches information about a peer for policy evaluation
type PeerInfo struct {
	NodeID      string
	Roles       []string
	Compartment string
	MeshIP      netip.Addr
	LastUpdated time.Time
}

// NewEnforcer creates a new policy enforcer
func NewEnforcer(engine *Engine, localID string, localRoles []string, localComp string) *Enforcer {
	return &Enforcer{
		engine:     engine,
		localID:    localID,
		localRoles: localRoles,
		localComp:  localComp,
		peerInfo:   make(map[string]*PeerInfo),
		peerByIP:   make(map[netip.Addr]*PeerInfo),
		flows:      make(map[flowKey]PacketVerdict),
		logDenied:  true,
	}
}

// SetOnDeny sets a callback for denied packets
func (e *Enforcer) SetOnDeny(fn func(*Request, *Decision)) {
	e.onDeny = fn
}

// RegisterPeer adds or updates peer information
func (e *Enforcer) RegisterPeer(info *PeerInfo) {
	e.peerInfoMu.Lock()
	info.LastUpdated = time.Now()
	if old := e.peerInfo[info.NodeID]; old != nil && e.peerByIP[old.MeshIP] == old {
		delete(e.peerByIP, old.MeshIP)
	}
	e.peerInfo[info.NodeID] = info
	if _, taken := e.peerByIP[info.MeshIP]; !taken && info.MeshIP.IsValid() {
		e.peerByIP[info.MeshIP] = info
	}
	e.peerInfoMu.Unlock()
	e.peerEpoch.Add(1)
}

// RemovePeer removes a peer
func (e *Enforcer) RemovePeer(nodeID string) {
	e.peerInfoMu.Lock()
	if old := e.peerInfo[nodeID]; old != nil && e.peerByIP[old.MeshIP] == old {
		delete(e.peerByIP, old.MeshIP)
	}
	delete(e.peerInfo, nodeID)
	e.peerInfoMu.Unlock()
	e.peerEpoch.Add(1)
}

// GetPeerByIP looks up a peer by mesh IP
func (e *Enforcer) GetPeerByIP(ip netip.Addr) *PeerInfo {
	e.peerInfoMu.RLock()
	defer e.peerInfoMu.RUnlock()
	return e.peerByIP[ip]
}

// CheckPacket evaluates a packet against policies
// Returns allow/deny verdict
func (e *Enforcer) CheckPacket(packet []byte, direction string) PacketVerdict {
	atomic.AddUint64(&e.stats.Evaluated, 1)

	// Parse IP header
	if len(packet) < 20 {
		atomic.AddUint64(&e.stats.Denied, 1)
		return VerdictDrop
	}

	version := packet[0] >> 4
	if version != 4 {
		// For now, only support IPv4 in mesh
		atomic.AddUint64(&e.stats.Denied, 1)
		return VerdictDrop
	}

	// Extract addresses
	srcIP, _ := netip.AddrFromSlice(packet[12:16])
	dstIP, _ := netip.AddrFromSlice(packet[16:20])

	// Extract protocol
	protocol := packet[9]
	protoStr := protocolToString(protocol)

	// Extract port (for TCP/UDP)
	var dstPort uint16
	ihl := int(packet[0]&0x0F) * 4
	if (protocol == 6 || protocol == 17) && len(packet) >= ihl+4 {
		dstPort = binary.BigEndian.Uint16(packet[ihl+2 : ihl+4])
	}

	// Fast path: a flow whose verdict is already known skips rule and CEL
	// evaluation entirely. Denials are reported through onDeny only when the
	// verdict is first computed, so a denied flow logs once rather than once
	// per packet on the data path.
	dir := uint8(1)
	switch direction {
	case "egress":
		dir = 0
	case "forward":
		dir = 2
	}
	key := flowKey{dir: dir, src: srcIP, dst: dstIP, proto: protocol, dstPort: dstPort}
	// The stamp is read before evaluating, so a verdict computed while peers
	// or policies were changing is stored under the old stamp and never served.
	stamp := cacheStamp{policyGen: e.engine.Generation(), peerEpoch: e.peerEpoch.Load()}
	e.flowMu.RLock()
	verdict, cached := e.flows[key]
	cached = cached && e.flowsAt == stamp
	e.flowMu.RUnlock()
	if cached {
		if verdict == VerdictAllow {
			atomic.AddUint64(&e.stats.Allowed, 1)
		} else {
			atomic.AddUint64(&e.stats.Denied, 1)
		}
		return verdict
	}

	// Build request
	req := &Request{
		Protocol:  protoStr,
		Direction: direction,
	}

	if direction == "forward" {
		// Transit through this relay: neither end is us. The packet is
		// allowed if the sending peer would be allowed to send it to the
		// destination peer, so it is evaluated as the source's egress.
		req.Direction = "egress"
		if srcPeer := e.GetPeerByIP(srcIP); srcPeer != nil {
			req.SourceNodeID = srcPeer.NodeID
			req.SourceRoles = srcPeer.Roles
			req.SourceCompartment = srcPeer.Compartment
		}
		req.SourceIP = srcIP
		if destPeer := e.GetPeerByIP(dstIP); destPeer != nil {
			req.DestNodeID = destPeer.NodeID
			req.DestRoles = destPeer.Roles
			req.DestCompartment = destPeer.Compartment
		}
		req.DestIP = dstIP
		req.DestPort = dstPort
	} else if direction == "egress" {
		// Outbound: we are source
		req.SourceNodeID = e.localID
		req.SourceRoles = e.localRoles
		req.SourceCompartment = e.localComp
		req.SourceIP = srcIP

		// Look up destination peer
		destPeer := e.GetPeerByIP(dstIP)
		if destPeer != nil {
			req.DestNodeID = destPeer.NodeID
			req.DestRoles = destPeer.Roles
			req.DestCompartment = destPeer.Compartment
		}
		req.DestIP = dstIP
		req.DestPort = dstPort
	} else {
		// Inbound: peer is source
		srcPeer := e.GetPeerByIP(srcIP)
		if srcPeer != nil {
			req.SourceNodeID = srcPeer.NodeID
			req.SourceRoles = srcPeer.Roles
			req.SourceCompartment = srcPeer.Compartment
		}
		req.SourceIP = srcIP

		req.DestNodeID = e.localID
		req.DestRoles = e.localRoles
		req.DestCompartment = e.localComp
		req.DestIP = dstIP
		req.DestPort = dstPort
	}

	// Evaluate policy
	decision := e.engine.Evaluate(req)

	verdict = VerdictDrop
	if decision.Effect == EffectAllow {
		verdict = VerdictAllow
	}

	e.flowMu.Lock()
	switch {
	case e.flowsAt == stamp:
		if len(e.flows) >= maxCachedFlows {
			e.flows = make(map[flowKey]PacketVerdict)
		}
		e.flows[key] = verdict
	case stamp.policyGen >= e.flowsAt.policyGen && stamp.peerEpoch >= e.flowsAt.peerEpoch:
		// Our view is newer than the cache: start a fresh one.
		e.flows = map[flowKey]PacketVerdict{key: verdict}
		e.flowsAt = stamp
	}
	// Otherwise the cache already moved past our (stale) view: don't store.
	e.flowMu.Unlock()

	if verdict == VerdictAllow {
		atomic.AddUint64(&e.stats.Allowed, 1)
		return VerdictAllow
	}

	atomic.AddUint64(&e.stats.Denied, 1)

	if e.logDenied && e.onDeny != nil {
		e.onDeny(req, decision)
	}

	return VerdictDrop
}

// CheckConnection evaluates a connection attempt (higher level than packet)
func (e *Enforcer) CheckConnection(srcNodeID string, dstNodeID string, dstPort uint16, protocol string) *Decision {
	e.peerInfoMu.RLock()
	srcPeer := e.peerInfo[srcNodeID]
	dstPeer := e.peerInfo[dstNodeID]
	e.peerInfoMu.RUnlock()

	req := &Request{
		SourceNodeID: srcNodeID,
		DestNodeID:   dstNodeID,
		DestPort:     dstPort,
		Protocol:     protocol,
		Direction:    "egress",
	}

	if srcPeer != nil {
		req.SourceRoles = srcPeer.Roles
		req.SourceCompartment = srcPeer.Compartment
		req.SourceIP = srcPeer.MeshIP
	}

	if dstPeer != nil {
		req.DestRoles = dstPeer.Roles
		req.DestCompartment = dstPeer.Compartment
		req.DestIP = dstPeer.MeshIP
	}

	return e.engine.Evaluate(req)
}

// Stats returns current statistics
func (e *Enforcer) Stats() Stats {
	return Stats{
		Allowed:   atomic.LoadUint64(&e.stats.Allowed),
		Denied:    atomic.LoadUint64(&e.stats.Denied),
		Evaluated: atomic.LoadUint64(&e.stats.Evaluated),
	}
}

// ResetStats resets the statistics counters
func (e *Enforcer) ResetStats() {
	atomic.StoreUint64(&e.stats.Allowed, 0)
	atomic.StoreUint64(&e.stats.Denied, 0)
	atomic.StoreUint64(&e.stats.Evaluated, 0)
}

func protocolToString(proto uint8) string {
	switch proto {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	default:
		return "unknown"
	}
}

// ConnectionTracker tracks active connections for stateful filtering
type ConnectionTracker struct {
	mu    sync.RWMutex
	conns map[string]*trackedConn
	ttl   time.Duration
}

type trackedConn struct {
	srcIP    netip.Addr
	dstIP    netip.Addr
	srcPort  uint16
	dstPort  uint16
	protocol string
	created  time.Time
	lastSeen time.Time
	packets  uint64
	bytes    uint64
}

// NewConnectionTracker creates a connection tracker
func NewConnectionTracker(ttl time.Duration) *ConnectionTracker {
	ct := &ConnectionTracker{
		conns: make(map[string]*trackedConn),
		ttl:   ttl,
	}

	// Start cleanup goroutine
	go ct.cleanup()

	return ct
}

// Track records a connection
func (ct *ConnectionTracker) Track(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, protocol string, bytes int) {
	key := connKey(srcIP, dstIP, srcPort, dstPort, protocol)

	ct.mu.Lock()
	defer ct.mu.Unlock()

	conn, exists := ct.conns[key]
	if !exists {
		conn = &trackedConn{
			srcIP:    srcIP,
			dstIP:    dstIP,
			srcPort:  srcPort,
			dstPort:  dstPort,
			protocol: protocol,
			created:  time.Now(),
		}
		ct.conns[key] = conn
	}

	conn.lastSeen = time.Now()
	conn.packets++
	conn.bytes += uint64(bytes)
}

// IsTracked checks if a reverse connection is tracked (for stateful allow)
func (ct *ConnectionTracker) IsTracked(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, protocol string) bool {
	// Check reverse direction
	key := connKey(dstIP, srcIP, dstPort, srcPort, protocol)

	ct.mu.RLock()
	defer ct.mu.RUnlock()

	conn, exists := ct.conns[key]
	if !exists {
		return false
	}

	// Check if still valid
	return time.Since(conn.lastSeen) < ct.ttl
}

func (ct *ConnectionTracker) cleanup() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		ct.mu.Lock()
		now := time.Now()
		for key, conn := range ct.conns {
			if now.Sub(conn.lastSeen) > ct.ttl {
				delete(ct.conns, key)
			}
		}
		ct.mu.Unlock()
	}
}

func connKey(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, protocol string) string {
	// strconv.Itoa, not string(rune(port)): a rune conversion turns ports >127
	// into multi-byte UTF-8 and lets distinct ports collide, corrupting the
	// connection-tracking key.
	return srcIP.String() + ":" + strconv.Itoa(int(srcPort)) + "->" +
		dstIP.String() + ":" + strconv.Itoa(int(dstPort)) + "/" + protocol
}
