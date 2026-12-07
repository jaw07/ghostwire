package gossip

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Config holds gossip protocol configuration
type Config struct {
	// BindAddr is the address to bind the gossip listener
	BindAddr string

	// GossipInterval is how often to run the gossip cycle
	GossipInterval time.Duration

	// ProbeInterval is how often to probe a random member
	ProbeInterval time.Duration

	// ProbeTimeout is how long to wait for a probe response
	ProbeTimeout time.Duration

	// IndirectChecks is the number of indirect probes to use
	IndirectChecks int

	// SuspicionTimeout is how long before suspect -> dead
	SuspicionTimeout time.Duration

	// RetransmitMult affects how many times messages are retransmitted
	RetransmitMult int

	// MeshSecret is used to authenticate gossip messages
	MeshSecret []byte

	// MeshConn, when set, is a second socket whose packets travel through
	// the tunnel (a daemon in userspace mode passes one from its in-process
	// stack; with a kernel TUN the ordinary socket already reaches mesh
	// addresses). MeshPrefix is the mesh subnet: addresses inside it are sent
	// on MeshConn when there is one.
	MeshConn   net.PacketConn
	MeshPrefix netip.Prefix

	// VerifyMember, when set, enables certificate-bound membership: a
	// member's identity (node ID, WireGuard key, mesh IP, roles) is accepted
	// only when backed by a certificate this function approves. It must check
	// that m.Certificate is a valid mesh certificate and that its contents
	// match m, and return the certificate's issue time. Nil leaves membership
	// authenticated by the mesh secret alone.
	VerifyMember func(m *Member) (issued time.Time, err error)
}

// DefaultConfig returns default gossip configuration
func DefaultConfig() *Config {
	return &Config{
		BindAddr:         ":7947",
		GossipInterval:   1 * time.Second,
		ProbeInterval:    500 * time.Millisecond,
		ProbeTimeout:     500 * time.Millisecond,
		IndirectChecks:   3,
		SuspicionTimeout: 5 * time.Second,
		RetransmitMult:   4,
	}
}

// MessageType identifies the type of gossip message
type MessageType uint8

const (
	MsgPing MessageType = iota
	MsgPingReq
	MsgAck
	MsgNack
	MsgSync
	MsgSyncResp
	MsgBroadcast
	MsgChat
	// MsgEndpoints carries, from a relay, the underlay address it observes
	// each peer's tunnel at. Peers behind NAT use it to aim at each other.
	MsgEndpoints
	// MsgRevocations carries the admin's CA-signed revocations of removed
	// nodes' certificates.
	MsgRevocations
)

// Message is a gossip protocol message
type Message struct {
	Type      MessageType     `json:"type"`
	SeqNo     uint64          `json:"seq"`
	From      string          `json:"from"`
	Target    string          `json:"target,omitempty"`
	Members   []*Member       `json:"members,omitempty"`
	Digest    []byte          `json:"digest,omitempty"`
	Timestamp int64           `json:"ts"`
	HMAC      []byte          `json:"hmac,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`

	// withCerts keeps member certificates on the outgoing message (sync
	// messages only); it is not part of the wire format.
	withCerts bool
}

// Gossip implements the SWIM gossip protocol
type Gossip struct {
	cfg     *Config
	members *MemberList
	self    *Member

	conn     net.PacketConn
	seqNo    uint64
	seqMu    sync.Mutex
	shutdown chan struct{}
	wg       sync.WaitGroup

	// Pending probe acks
	ackCh map[uint64]chan *Message
	ackMu sync.Mutex

	// Broadcast queue for disseminating updates
	broadcasts   []broadcastItem
	broadcastsMu sync.Mutex

	// Suspicion timers
	suspicion   map[string]*time.Timer
	suspicionMu sync.Mutex

	// Replay deduplication: seen message hashes with expiry
	seenMsgs   map[uint64]int64 // hash -> expiry unix nano
	seenMsgsMu sync.Mutex

	// port is the gossip UDP port, used to address members by mesh IP.
	port string

	// seenAt is the address each member's messages last arrived from. A node
	// behind NAT advertises an address nobody else can reach; replies and
	// broadcasts to it have to go to where it was actually heard from.
	seenAt   map[string]seenAddr
	seenAtMu sync.RWMutex

	// certSyncs rate-limits certificate fetches per source address.
	certSyncs   map[string]time.Time
	certSyncsMu sync.Mutex

	stopOnce   sync.Once
	probeTicks uint64 // probe rounds so far; every few rounds re-check a non-alive member

	// Custom message handler
	onCustomMessage   func(msgType MessageType, from string, payload []byte)
	onCustomMessageMu sync.RWMutex
}

type broadcastItem struct {
	msg        *Message
	retransmit int
}

// New creates a new gossip instance
func New(cfg *Config, self *Member) (*Gossip, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}

	ml := NewMemberList(self)

	g := &Gossip{
		cfg:       cfg,
		members:   ml,
		self:      self,
		shutdown:  make(chan struct{}),
		ackCh:     make(map[uint64]chan *Message),
		suspicion: make(map[string]*time.Timer),
		seenMsgs:  make(map[uint64]int64),
	}

	g.seenAt = make(map[string]seenAddr)

	// Certificate-bound membership (see MemberList.merge).
	if cfg.VerifyMember != nil {
		ml.verify = cfg.VerifyMember
		g.certSyncs = make(map[string]time.Time)
	}

	// When we refute a rumor about ourselves, push the new incarnation out
	// promptly instead of waiting for it to ride along on the next ping.
	ml.onRefute = func(self *Member) {
		g.Broadcast([]*Member{self})
	}

	return g, nil
}

// Start begins the gossip protocol
func (g *Gossip) Start() error {
	var err error
	g.conn, err = net.ListenPacket("udp4", g.cfg.BindAddr)
	if err != nil {
		return fmt.Errorf("bind gossip: %w", err)
	}

	if _, portStr, perr := net.SplitHostPort(g.conn.LocalAddr().String()); perr == nil {
		g.port = portStr
	}
	if g.cfg.MeshConn != nil {
		g.wg.Add(1)
		go g.receiveLoop(g.cfg.MeshConn)
	}

	g.wg.Add(3)
	go g.receiveLoop(g.conn)
	go g.probeLoop()
	go g.gossipLoop()

	return nil
}

// Stop shuts down the gossip protocol
func (g *Gossip) Stop() error {
	g.stopOnce.Do(func() {
		close(g.shutdown)
		if g.cfg.MeshConn != nil {
			g.cfg.MeshConn.Close()
		}
		if g.conn != nil {
			g.conn.Close()
		}
		g.suspicionMu.Lock()
		for id, timer := range g.suspicion {
			timer.Stop()
			delete(g.suspicion, id)
		}
		g.suspicionMu.Unlock()
	})
	g.wg.Wait()
	return nil
}

// Members returns the member list
func (g *Gossip) Members() *MemberList {
	return g.members
}

// Join adds bootstrap peers to the member list
func (g *Gossip) Join(peers []*Member) error {
	for _, peer := range peers {
		g.members.MergeTrusted(peer)
	}

	// Sync with each peer
	for _, peer := range peers {
		g.syncMember(peer)
	}

	return nil
}

// Broadcast queues a message for dissemination to all members
func (g *Gossip) Broadcast(members []*Member) {
	msg := &Message{
		Type:      MsgBroadcast,
		From:      g.self.NodeID,
		Members:   members,
		Timestamp: time.Now().UnixNano(),
	}

	g.queueBroadcast(msg)
}

// BroadcastPayload sends a custom typed message with an arbitrary payload
// directly to all alive members. Unlike member broadcasts which are piggybacked
// on pings, payload messages are sent as standalone UDP messages.
func (g *Gossip) BroadcastPayload(msgType MessageType, payload []byte) {
	msg := &Message{
		Type:      msgType,
		From:      g.self.NodeID,
		Payload:   json.RawMessage(payload),
		Timestamp: time.Now().UnixNano(),
	}

	// Send directly to all alive members
	members := g.members.AliveMembers()
	for _, m := range members {
		g.sendToMember(msg, m)
	}
}

// SetCustomHandler registers a callback that is invoked whenever a custom
// message (e.g. MsgChat) is received. It is safe to call concurrently.
func (g *Gossip) SetCustomHandler(handler func(msgType MessageType, from string, payload []byte)) {
	g.onCustomMessageMu.Lock()
	defer g.onCustomMessageMu.Unlock()
	g.onCustomMessage = handler
}

func (g *Gossip) handleCustomBroadcast(msg *Message) {
	// Invoke handler if registered.
	g.onCustomMessageMu.RLock()
	h := g.onCustomMessage
	g.onCustomMessageMu.RUnlock()

	if h != nil {
		h(msg.Type, msg.From, []byte(msg.Payload))
	}

	// Payload messages are delivered directly to every member by
	// BroadcastPayload. They are not re-queued: the broadcast queue only
	// piggybacks member records, so a queued payload propagated nothing and
	// just delayed real membership updates.
}

func (g *Gossip) queueBroadcast(msg *Message) {
	g.broadcastsMu.Lock()
	defer g.broadcastsMu.Unlock()

	g.broadcasts = append(g.broadcasts, broadcastItem{
		msg:        msg,
		retransmit: g.retransmitLimit(),
	})
}

func (g *Gossip) retransmitLimit() int {
	return g.cfg.RetransmitMult * (g.members.Size() + 1)
}

func (g *Gossip) getBroadcasts(limit int) []*Message {
	g.broadcastsMu.Lock()
	defer g.broadcastsMu.Unlock()

	var result []*Message
	var remaining []broadcastItem

	for _, item := range g.broadcasts {
		if len(result) < limit {
			result = append(result, item.msg)
			item.retransmit--
			if item.retransmit > 0 {
				remaining = append(remaining, item)
			}
		} else {
			remaining = append(remaining, item)
		}
	}

	g.broadcasts = remaining
	return result
}

func (g *Gossip) nextSeqNo() uint64 {
	g.seqMu.Lock()
	defer g.seqMu.Unlock()
	g.seqNo++
	return g.seqNo
}

// receiveLoop handles incoming gossip messages
func (g *Gossip) receiveLoop(conn net.PacketConn) {
	defer g.wg.Done()

	buf := make([]byte, 65536)
	for {
		select {
		case <-g.shutdown:
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Non-timeout error (e.g. an ICMP port-unreachable surfacing on the
			// UDP socket) can return immediately; back off so a persistent one
			// can't spin the CPU. Still honor shutdown.
			select {
			case <-g.shutdown:
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}

		var msg Message
		if err := json.Unmarshal(buf[:n], &msg); err != nil {
			continue
		}

		// Verify HMAC if mesh secret is set
		if len(g.cfg.MeshSecret) > 0 && !g.verifyHMAC(&msg) {
			continue
		}

		g.handleMessage(&msg, addr)
	}
}

type seenAddr struct {
	addr net.Addr
	at   time.Time
}

// seenAddrTTL is how long an observed source address is preferred over the
// advertised one. Members probe each other every few seconds, so a live
// member's entry is always much fresher than this.
const seenAddrTTL = 90 * time.Second

// addrsOf returns where to send a message for member m. If it was heard from
// recently, that address alone. Otherwise both ways it might be reached: its
// advertised underlay endpoint, and its mesh IP through the tunnel. The
// underlay path is what lets nodes find each other before any tunnel exists;
// the mesh path is the only one that works when the underlay address is not
// reachable by UDP at all — a node behind a CDN or an HTTP-only front, say.
// Sending to both is harmless: the receiver drops the duplicate.
func (g *Gossip) addrsOf(m *Member) []net.Addr {
	g.seenAtMu.RLock()
	seen, ok := g.seenAt[m.NodeID]
	g.seenAtMu.RUnlock()
	if ok && time.Since(seen.at) < seenAddrTTL {
		return []net.Addr{seen.addr}
	}
	var addrs []net.Addr
	if len(m.Endpoints) > 0 {
		if addr, err := net.ResolveUDPAddr("udp", m.Endpoints[0]); err == nil {
			addrs = append(addrs, addr)
		}
	}
	if m.MeshIP.IsValid() && g.port != "" {
		if addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(m.MeshIP.String(), g.port)); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// sendToMember sends msg to every address addrsOf gives for m and reports
// whether there was anywhere to send it.
func (g *Gossip) sendToMember(msg *Message, m *Member) bool {
	addrs := g.addrsOf(m)
	for _, addr := range addrs {
		g.sendTo(msg, addr)
	}
	return len(addrs) > 0
}

// connFor picks the socket for a destination: the mesh socket for mesh
// addresses when one was provided, the underlay socket otherwise.
func (g *Gossip) connFor(addr net.Addr) net.PacketConn {
	if g.cfg.MeshConn != nil && g.cfg.MeshPrefix.IsValid() {
		if ua, ok := addr.(*net.UDPAddr); ok {
			if ip, ok := netip.AddrFromSlice(ua.IP); ok && g.cfg.MeshPrefix.Contains(ip.Unmap()) {
				return g.cfg.MeshConn
			}
		}
	}
	return g.conn
}

func (g *Gossip) handleMessage(msg *Message, from net.Addr) {
	if msg.From != "" && msg.From != g.self.NodeID {
		g.seenAtMu.Lock()
		if len(g.seenAt) > 4096 {
			g.seenAt = make(map[string]seenAddr)
		}
		g.seenAt[msg.From] = seenAddr{addr: from, at: time.Now()}
		g.seenAtMu.Unlock()
	}
	// A record in this message was refused for want of a certificate: the
	// sender knows that node, so ask it for certificates once we are done.
	defer func() {
		if g.certSyncs != nil && g.members.needCert.Swap(false) {
			g.requestCertificates(from)
		}
	}()

	// With certificate-bound membership a node we have no trusted record for
	// cannot be admitted from a ping: ask it for a sync, which carries
	// certificates (and gives it ours).
	if g.certSyncs != nil && msg.Type != MsgSync && msg.Type != MsgSyncResp && msg.From != g.self.NodeID {
		if rec := g.members.Get(msg.From); rec == nil || !rec.trusted {
			g.requestCertificates(from)
		}
	}

	switch msg.Type {
	case MsgPing:
		g.handlePing(msg, from)
	case MsgPingReq:
		// Probing on a peer's behalf waits for an ack that only this receive
		// loop can deliver, so it must not run on the loop itself.
		go g.handlePingReq(msg, from)
	case MsgAck, MsgNack:
		g.handleAck(msg)
	case MsgSync:
		g.handleSync(msg, from)
	case MsgSyncResp:
		g.handleSyncResp(msg)
	case MsgBroadcast:
		g.handleBroadcast(msg)
	case MsgChat, MsgEndpoints, MsgRevocations:
		g.handleCustomBroadcast(msg)
	}
}

func (g *Gossip) handlePing(msg *Message, from net.Addr) {
	// Update member info if included
	for _, m := range msg.Members {
		g.members.Merge(m)
	}

	// Send ack with our state
	ack := &Message{
		Type:      MsgAck,
		SeqNo:     msg.SeqNo,
		From:      g.self.NodeID,
		Members:   []*Member{g.members.Self()},
		Timestamp: time.Now().UnixNano(),
	}

	// If we hold the sender as suspect or dead, tell it so it can refute.
	ack.Members = g.appendRumorAbout(ack.Members, msg.From)

	// Piggyback pending broadcasts (extract members from broadcast messages)
	for _, broadcast := range g.getBroadcasts(5) {
		ack.Members = append(ack.Members, broadcast.Members...)
	}

	g.sendTo(ack, from)
}

func (g *Gossip) handlePingReq(msg *Message, from net.Addr) {
	// Probe the target on behalf of the requester
	target := g.members.Get(msg.Target)
	if target == nil {
		// Send NACK
		nack := &Message{
			Type:      MsgNack,
			SeqNo:     msg.SeqNo,
			From:      g.self.NodeID,
			Target:    msg.Target,
			Timestamp: time.Now().UnixNano(),
		}
		g.sendTo(nack, from)
		return
	}

	// Probe the target
	ctx, cancel := context.WithTimeout(context.Background(), g.cfg.ProbeTimeout)
	defer cancel()

	if g.probe(ctx, target) {
		// Forward ack to requester
		ack := &Message{
			Type:      MsgAck,
			SeqNo:     msg.SeqNo,
			From:      g.self.NodeID,
			Target:    msg.Target,
			Timestamp: time.Now().UnixNano(),
		}
		g.sendTo(ack, from)
	} else {
		// Send NACK
		nack := &Message{
			Type:      MsgNack,
			SeqNo:     msg.SeqNo,
			From:      g.self.NodeID,
			Target:    msg.Target,
			Timestamp: time.Now().UnixNano(),
		}
		g.sendTo(nack, from)
	}
}

func (g *Gossip) handleAck(msg *Message) {
	g.ackMu.Lock()
	ch, ok := g.ackCh[msg.SeqNo]
	g.ackMu.Unlock()

	if ok {
		select {
		case ch <- msg:
		default:
		}
	}

	// Process piggybacked member updates
	for _, m := range msg.Members {
		g.members.Merge(m)
	}

	// A helper's ack means it reached the target: clear suspicion. A nack
	// means the opposite and must not.
	if msg.Type == MsgAck && msg.Target != "" {
		g.clearSuspicion(msg.Target)
	}
}

// requestCertificates sends a certificate-bearing sync to addr, at most once
// every few seconds per address.
func (g *Gossip) requestCertificates(addr net.Addr) {
	key := addr.String()
	now := time.Now()
	g.certSyncsMu.Lock()
	if last, ok := g.certSyncs[key]; ok && now.Sub(last) < 3*time.Second {
		g.certSyncsMu.Unlock()
		return
	}
	if len(g.certSyncs) > 4096 {
		g.certSyncs = make(map[string]time.Time)
	}
	g.certSyncs[key] = now
	g.certSyncsMu.Unlock()

	g.syncWith(key)
}

func (g *Gossip) handleSync(msg *Message, from net.Addr) {
	// A sync request introduces its sender (with its certificate).
	for _, m := range msg.Members {
		g.members.Merge(m)
	}

	// NOTE: a digest-based fast path (skip the member list when states agree)
	// is not possible with the current computeDigest, which hashes only the
	// LOCAL member set excluding self — so two nodes' digests never match even
	// when fully in sync. Making sync scale would require a canonical
	// cluster-state digest both sides can agree on. Until then, send full state.
	all := g.members.Members(nil)
	all = append(all, g.members.Self())

	resp := &Message{
		Type:      MsgSyncResp,
		SeqNo:     msg.SeqNo,
		From:      g.self.NodeID,
		Members:   all,
		Timestamp: time.Now().UnixNano(),
		// Certificates go out only in answer to an explicit sync (one that
		// carries the requester's own record), not to the every-second
		// digest round, to keep routine traffic small.
		withCerts: len(msg.Members) > 0,
	}

	g.sendTo(resp, from)
}

func (g *Gossip) handleSyncResp(msg *Message) {
	for _, m := range msg.Members {
		g.members.Merge(m)
	}
}

func (g *Gossip) handleBroadcast(msg *Message) {
	updated := false
	for _, m := range msg.Members {
		if g.members.Merge(m) {
			updated = true
		}
	}
	// Re-broadcast once if we learned anything.
	if updated {
		g.queueBroadcast(msg)
	}
}

// appendRumorAbout adds our record of nodeID to members when we hold that node
// as suspect or dead, so a message addressed to it carries the rumor it needs
// to refute.
func (g *Gossip) appendRumorAbout(members []*Member, nodeID string) []*Member {
	if rec := g.members.Get(nodeID); rec != nil && rec.State != StateAlive {
		members = append(members, rec)
	}
	return members
}

// probeLoop periodically probes random members
func (g *Gossip) probeLoop() {
	defer g.wg.Done()

	ticker := time.NewTicker(g.cfg.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-g.shutdown:
			return
		case <-ticker.C:
			g.probeRandom()
		}
	}
}

func (g *Gossip) probeRandom() {
	// Every third round, re-check a member we hold as suspect or dead. Alive
	// members are the only ones probed otherwise, so without this two nodes
	// that lost each other (a partition longer than the suspicion timeout)
	// would never speak again. The ping carries our record of the target; if
	// it is up it refutes and comes back alive.
	g.probeTicks++
	if g.probeTicks%3 == 0 {
		if down := g.members.NonAliveMembers(); len(down) > 0 {
			target := down[int(g.probeTicks/3)%len(down)]
			ctx, cancel := context.WithTimeout(context.Background(), g.cfg.ProbeTimeout)
			g.probe(ctx, target)
			cancel()
			return
		}
	}

	target := g.members.RandomMember()
	if target == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), g.cfg.ProbeTimeout)
	defer cancel()

	if !g.probe(ctx, target) {
		// Direct probe failed, try indirect
		g.indirectProbe(target)
	}
}

func (g *Gossip) probe(ctx context.Context, target *Member) bool {

	seqNo := g.nextSeqNo()
	ackCh := make(chan *Message, 1)

	g.ackMu.Lock()
	g.ackCh[seqNo] = ackCh
	g.ackMu.Unlock()

	defer func() {
		g.ackMu.Lock()
		delete(g.ackCh, seqNo)
		g.ackMu.Unlock()
	}()

	ping := &Message{
		Type:      MsgPing,
		SeqNo:     seqNo,
		From:      g.self.NodeID,
		Members:   []*Member{g.members.Self()},
		Timestamp: time.Now().UnixNano(),
	}

	// If we hold the target as suspect or dead, tell it so it can refute.
	ping.Members = g.appendRumorAbout(ping.Members, target.NodeID)

	// Piggyback broadcasts (extract members from broadcast messages)
	for _, broadcast := range g.getBroadcasts(3) {
		ping.Members = append(ping.Members, broadcast.Members...)
	}

	if len(g.addrsOf(target)) == 0 {
		return false
	}

	start := time.Now()
	g.sendToMember(ping, target)

	select {
	case <-ctx.Done():
		return false
	case ack := <-ackCh:
		// The target answered us directly: record the RTT and, if we only
		// suspected it, clear that. (A member already declared dead comes back
		// through refutation — the higher incarnation in its ack below.)
		g.members.Touch(target.NodeID, time.Since(start))
		g.clearSuspicion(target.NodeID)

		// Process ack payload
		for _, m := range ack.Members {
			g.members.Merge(m)
		}
		return true
	}
}

func (g *Gossip) indirectProbe(target *Member) {
	// Ask random members to probe the target
	helpers := g.members.RandomMembers(g.cfg.IndirectChecks, target.NodeID)
	if len(helpers) == 0 {
		g.suspect(target)
		return
	}

	seqNo := g.nextSeqNo()
	ackCh := make(chan *Message, len(helpers))

	g.ackMu.Lock()
	g.ackCh[seqNo] = ackCh
	g.ackMu.Unlock()

	defer func() {
		g.ackMu.Lock()
		delete(g.ackCh, seqNo)
		g.ackMu.Unlock()
	}()

	pingReq := &Message{
		Type:      MsgPingReq,
		SeqNo:     seqNo,
		From:      g.self.NodeID,
		Target:    target.NodeID,
		Timestamp: time.Now().UnixNano(),
	}

	for _, helper := range helpers {
		g.sendToMember(pingReq, helper)
	}

	// Wait for a helper to confirm it reached the target. Nacks arrive on the
	// same channel and mean the helper could not; once every helper has said
	// no there is nothing left to wait for.
	timeout := time.NewTimer(g.cfg.ProbeTimeout * 2)
	defer timeout.Stop()

	nacks := 0
	for {
		select {
		case <-timeout.C:
			g.suspect(target)
			return
		case reply := <-ackCh:
			if reply.Type == MsgAck {
				// Target is alive via indirect probe
				g.clearSuspicion(target.NodeID)
				return
			}
			nacks++
			if nacks >= len(helpers) {
				g.suspect(target)
				return
			}
		}
	}
}

func (g *Gossip) suspect(target *Member) {
	if !g.members.MarkSuspect(target.NodeID) {
		return
	}

	// Broadcast suspicion
	updated := g.members.Get(target.NodeID)
	if updated != nil {
		g.Broadcast([]*Member{updated})
	}

	// Start suspicion timer
	g.suspicionMu.Lock()
	defer g.suspicionMu.Unlock()

	if _, exists := g.suspicion[target.NodeID]; exists {
		return
	}

	g.suspicion[target.NodeID] = time.AfterFunc(g.cfg.SuspicionTimeout, func() {
		g.confirmDead(target.NodeID)
	})
}

func (g *Gossip) clearSuspicion(nodeID string) {
	g.suspicionMu.Lock()
	defer g.suspicionMu.Unlock()

	if timer, exists := g.suspicion[nodeID]; exists {
		timer.Stop()
		delete(g.suspicion, nodeID)
	}

	g.members.MarkAlive(nodeID)
}

func (g *Gossip) confirmDead(nodeID string) {
	g.suspicionMu.Lock()
	delete(g.suspicion, nodeID)
	g.suspicionMu.Unlock()

	// Only confirm death if still suspect — a node that refuted to Alive during
	// the suspicion window (higher incarnation via gossip) must not be killed.
	if g.members.MarkDeadIfSuspect(nodeID) {
		// Broadcast death
		dead := g.members.Get(nodeID)
		if dead != nil {
			g.Broadcast([]*Member{dead})
		}
	}
}

// gossipLoop periodically syncs state with random peers
func (g *Gossip) gossipLoop() {
	defer g.wg.Done()

	ticker := time.NewTicker(g.cfg.GossipInterval)
	defer ticker.Stop()

	for {
		select {
		case <-g.shutdown:
			return
		case <-ticker.C:
			g.gossipRound()
		}
	}
}

func (g *Gossip) gossipRound() {
	target := g.members.RandomMember()
	if target == nil {
		return
	}

	// Send state digest
	digest := g.computeDigest()
	sync := &Message{
		Type:      MsgSync,
		SeqNo:     g.nextSeqNo(),
		From:      g.self.NodeID,
		Digest:    digest,
		Timestamp: time.Now().UnixNano(),
	}

	g.sendToMember(sync, target)
}

// syncMember sends a certificate-bearing sync to a member by every address it
// might be reached at.
func (g *Gossip) syncMember(m *Member) {
	g.sendToMember(&Message{
		Type:      MsgSync,
		SeqNo:     g.nextSeqNo(),
		From:      g.self.NodeID,
		Members:   []*Member{g.members.Self()},
		Timestamp: time.Now().UnixNano(),
		withCerts: true,
	}, m)
}

func (g *Gossip) syncWith(endpoint string) {
	addr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return
	}

	sync := &Message{
		Type:      MsgSync,
		SeqNo:     g.nextSeqNo(),
		From:      g.self.NodeID,
		Members:   []*Member{g.members.Self()},
		Timestamp: time.Now().UnixNano(),
		withCerts: true,
	}

	g.sendTo(sync, addr)
}

func (g *Gossip) computeDigest() []byte {
	h := sha256.New()
	members := g.members.Members(nil)
	for _, m := range members {
		binary.Write(h, binary.BigEndian, m.Incarnation)
		h.Write([]byte(m.NodeID))
		h.Write([]byte{byte(m.State)})
	}
	return h.Sum(nil)
}

func (g *Gossip) sendTo(msg *Message, addr net.Addr) error {
	// Certificates ride only on sync messages. Everything else is sent with
	// them stripped so pings and acks stay within a single packet. (Work on a
	// copy: the same message may be queued for other recipients.)
	if !msg.withCerts {
		out := *msg
		out.Members = make([]*Member, len(msg.Members))
		for i, m := range msg.Members {
			if m != nil && m.Certificate != "" {
				c := m.Clone()
				c.Certificate = ""
				m = c
			}
			out.Members[i] = m
		}
		msg = &out
	}

	if len(g.cfg.MeshSecret) > 0 {
		g.signHMAC(msg)
	}

	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	_, err = g.connFor(addr).WriteTo(data, addr)
	return err
}

func (g *Gossip) hmacMessage(msg *Message) []byte {
	mac := hmac.New(sha256.New, g.cfg.MeshSecret)
	binary.Write(mac, binary.BigEndian, msg.Timestamp)
	mac.Write([]byte(msg.From))
	mac.Write([]byte{byte(msg.Type)})
	binary.Write(mac, binary.BigEndian, msg.SeqNo)
	mac.Write([]byte(msg.Target))
	mac.Write(msg.Digest)
	for _, m := range msg.Members {
		// Authenticate ALL routing-relevant fields, not just identity/state.
		// Previously Endpoints/PublicKey/MeshIP were unprotected, so an on-path
		// attacker could rewrite a peer's WireGuard pubkey or endpoint in a
		// validly-signed gossip message and have it accepted (peer/route
		// poisoning). NUL separators disambiguate the concatenation (these
		// fields never contain NUL).
		mac.Write([]byte(m.NodeID))
		mac.Write([]byte{0})
		mac.Write([]byte{byte(m.State)})
		binary.Write(mac, binary.BigEndian, m.Incarnation)
		mac.Write([]byte(m.PublicKey))
		mac.Write([]byte{0})
		mac.Write([]byte(m.MeshIP.String()))
		mac.Write([]byte{0})
		mac.Write([]byte(m.Transport))
		mac.Write([]byte{0})
		for _, ep := range m.Endpoints {
			mac.Write([]byte(ep))
			mac.Write([]byte{0})
		}
		mac.Write([]byte{1}) // section separator
		for _, r := range m.Roles {
			mac.Write([]byte(r))
			mac.Write([]byte{0})
		}
		mac.Write([]byte{2}) // member terminator
	}
	mac.Write(msg.Payload)
	return mac.Sum(nil)[:16]
}

func (g *Gossip) signHMAC(msg *Message) {
	msg.HMAC = g.hmacMessage(msg)
}

func (g *Gossip) verifyHMAC(msg *Message) bool {
	// Check timestamp freshness first (within 30 seconds)
	ts := time.Unix(0, msg.Timestamp)
	if time.Since(ts).Abs() > 30*time.Second {
		return false
	}

	expected := g.hmacMessage(msg)
	if subtle.ConstantTimeCompare(msg.HMAC, expected) != 1 {
		return false
	}

	// Reject replayed messages using a hash of (From, SeqNo, Timestamp)
	msgHash := g.messageHash(msg)
	now := time.Now().UnixNano()
	expiry := now + int64(30*time.Second)

	g.seenMsgsMu.Lock()
	// Prune expired entries (bounded to prevent unbounded growth)
	if len(g.seenMsgs) > 10000 {
		for k, exp := range g.seenMsgs {
			if now > exp {
				delete(g.seenMsgs, k)
			}
		}
	}
	if _, seen := g.seenMsgs[msgHash]; seen {
		g.seenMsgsMu.Unlock()
		return false // Replay rejected
	}
	g.seenMsgs[msgHash] = expiry
	g.seenMsgsMu.Unlock()

	return true
}

func (g *Gossip) messageHash(msg *Message) uint64 {
	h := sha256.New()
	h.Write([]byte(msg.From))
	binary.Write(h, binary.BigEndian, msg.SeqNo)
	binary.Write(h, binary.BigEndian, msg.Timestamp)
	sum := h.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}
