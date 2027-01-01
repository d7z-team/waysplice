package waysplice

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/netlisten"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/yamux"

	quic "github.com/quic-go/quic-go"
)

const (
	maxDirectPerFamily = 2 // per peer, transport and direction
	maxSessionStreams  = 64
)

type qStream struct {
	*quic.Stream
	q       *quic.Conn
	mu      sync.Mutex
	writers int
	closed  bool
}

func (s *qStream) LocalAddr() net.Addr  { return s.q.LocalAddr() }
func (s *qStream) RemoteAddr() net.Addr { return s.q.RemoteAddr() }

func (s *qStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	s.writers++
	s.mu.Unlock()

	n, err := s.Stream.Write(p)
	s.mu.Lock()
	s.writers--
	s.mu.Unlock()
	return n, err
}

func (s *qStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	writing := s.writers > 0
	s.mu.Unlock()

	s.CancelRead(0)
	// QUIC FIN preserves completed writes. A concurrent Write needs a reset
	// to unblock locally, even when the peer has stopped reading.
	if writing {
		s.CancelWrite(0)
		return nil
	}
	return s.Stream.Close()
}

type session struct {
	discloseToEndpoint bool // Explicit permission for this outbound TLS connection.

	localGrant, remoteGrant       []*x509.Certificate
	localNode                     []*x509.Certificate
	until                         time.Time // protected by n.mu
	n                             *Node
	ctx                           context.Context
	cancel                        context.CancelFunc
	lease                         *circuitLease
	peer                          PeerID
	instance                      InstanceID
	registeredAt                  time.Time
	udpSessionID                  uint64
	localIdentity, remoteIdentity pki.Identity
	firewallPeer                  firewall.Peer
	remoteIPLimit                 int
	localEndpoint                 netip.AddrPort
	forwardedContact              netip.AddrPort // Configured TCP contact when the host dialer remaps it.
	kind                          string
	webSocket                     *netlisten.WebSocket
	endpoint                      netip.AddrPort
	path                          []PeerID
	state                         tls.ConnectionState
	serials                       pathSerials // Lazily formatted under Node.mu.
	outgoing                      bool
	q                             *quic.Conn
	mux                           *yamux.Session
	closed                        atomic.Bool
	streamsExhausted              atomic.Bool
	ipStreamMu                    sync.Mutex
	ipStream                      net.Conn
	stripedStream                 net.Conn
	budget                        atomic.Int64
	overflow                      atomic.Uint64

	// Node.mu protects path activity, probe scheduling and measurements.
	helloSent, helloReceived    uint64
	sentRevision, ackedRevision uint64
	lastIPTraffic               time.Time
	traffic                     pathTraffic
	lastCircuitTraffic          time.Time // A direct leg also carries opaque traffic for other peers.
	lastProbe, lastHello        time.Time
	lastProbeSuccess            time.Time
	reportedEndpoint            netip.AddrPort // Remote UDP address reported in the last successful Hello.
	probing                     bool
	streamCheck                 streamCheck
	confirmProbe                bool // An instance collision requires a fresh ping.
	rtt, jitter                 time.Duration
	sample                      pathSample
	comparison                  pathComparison
	loadedCost                  time.Duration
	failures, poorRounds        int
	loss, windowLoss            float64
	sent, lost                  uint64
}

func (s *session) ipIdleSince() time.Time {
	return cmp.Or(s.lastIPTraffic, s.registeredAt)
}

func (s *session) remoteEndpoint() netip.AddrPort {
	if s.q != nil {
		return addrPort(s.q.RemoteAddr())
	}
	return s.endpoint
}

func (s *session) contactEndpoint() netip.AddrPort {
	if s.forwardedContact.IsValid() {
		return s.forwardedContact
	}
	return s.remoteEndpoint()
}

func (s *session) usesStaticEntry() bool {
	if !s.outgoing || s.lease != nil || len(s.path) != 0 {
		return false
	}
	if s.webSocket != nil {
		return true
	}
	ep := s.contactEndpoint()
	return (s.q == nil || ep == s.endpoint) && s.n.staticEndpoints[Endpoint{s.kind, ep}]
}

// DNS changes preserve a WebSocket contact. A QUIC migration onto a
// configured address does not establish a connection through that entry.
func (s *session) matchesContact(addr netip.AddrPort, ws *netlisten.WebSocket, static bool) bool {
	if ws != nil {
		return ws == s.webSocket
	}
	return s.contactEndpoint() == addr && (!static || s.q == nil || s.endpoint == addr)
}

func (s *session) open(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.q != nil {
		st, err := s.q.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		return &qStream{Stream: st, q: s.q}, nil
	}
	if s.streamsExhausted.Load() {
		return nil, yamux.ErrStreamsExhausted
	}
	stream, err := s.mux.OpenStreamWithContext(ctx)
	if err == nil {
		return stream, nil
	}
	if err == yamux.ErrStreamsExhausted {
		s.markStreamsExhausted()
	}
	return nil, err
}

func (s *session) markStreamsExhausted() {
	n := s.n
	n.mu.Lock()
	defer n.mu.Unlock()
	// Reuse probe recovery so existing streams can drain on the old path.
	if !s.streamsExhausted.Swap(true) && n.usableLocked(s) {
		n.requestProbeLocked(s, true)
	}
}

func (s *session) close() {
	// Both transports synchronize concurrent closes. An early return here
	// lets Node.Close tear down QUIC before CONNECTION_CLOSE is sent.
	s.closed.Store(true)
	if s.cancel != nil {
		s.cancel()
	}
	if s.q != nil {
		s.q.CloseWithError(0, "session closed")
	} else {
		s.mux.Close()
	}
	if s.lease != nil {
		s.lease.close()
	}
}

func (n *Node) attachQUIC(parent context.Context, q *quic.Conn, peer PeerID, outgoing bool, snapshot *credentials, discloseToEndpoint bool) (*session, error) {
	st := q.ConnectionState()
	if !st.SupportsDatagrams.Local || !st.SupportsDatagrams.Remote {
		q.CloseWithError(1, "datagrams required")
		return nil, ErrPathPolicy
	}
	s := &session{
		n: n, q: q, kind: "udp", state: st.TLS, peer: peer, outgoing: outgoing,
		endpoint: addrPort(q.RemoteAddr()), discloseToEndpoint: discloseToEndpoint,
	}
	deadline := n.exchangeDeadline(parent)
	ctx, cancel := s.grantContext(parent, deadline)
	defer cancel()
	var stream *quic.Stream
	var err error
	if s.outgoing {
		stream, err = q.OpenStreamSync(ctx)
	} else {
		stream, err = q.AcceptStream(ctx)
	}
	if err == nil {
		c := &qStream{Stream: stream, q: q}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		if err = c.SetDeadline(deadline); err == nil {
			err = s.exchangeGrants(ctx, c, snapshot)
		}
		stop()
		c.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
	}
	if err != nil {
		s.close()
		return nil, err
	}
	s.localEndpoint = addrPort(q.LocalAddr())
	return n.registerSession(s)
}

// exchangeDeadline caps a single exchange by both the caller and the node.
func (n *Node) exchangeDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(n.o.DialTimeout)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		return end
	}
	return deadline
}

// A peer can use our grant before we register the session. A competing dial
// must not interrupt that exchange, but its original deadline still applies.
func (s *session) grantContext(parent context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if s.outgoing && parent.Err() == nil {
		parent = s.n.ctx
		if s.lease != nil {
			parent = s.lease.ctx
		}
	}
	return context.WithDeadline(parent, deadline)
}

func (n *Node) attachTLS(parent context.Context, raw net.Conn, peer PeerID, path []PeerID, out bool, lease *circuitLease, dialAddress netip.AddrPort) (*session, error) {
	s := &session{n: n, kind: "tcp", peer: peer, outgoing: out, path: path, lease: lease}
	defer func() {
		if s.mux == nil {
			raw.Close()
		}
	}()
	deadline := n.exchangeDeadline(parent)
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	snapshot := n.cred.Load()
	cfg := n.tlsConfig(peer, out, snapshot)
	var t *tls.Conn
	if out {
		t = tls.Client(raw, cfg)
	} else {
		t = tls.Server(raw, cfg)
	}
	if err := t.HandshakeContext(parent); err != nil {
		return nil, err
	}
	s.state = t.ConnectionState()
	s.endpoint, s.localEndpoint = addrPort(raw.RemoteAddr()), addrPort(raw.LocalAddr())
	if ws, ok := raw.(*webSocketConn); ok {
		s.kind = "ws"
		if out {
			s.webSocket = ws.contact
			s.kind = ws.contact.Scheme
			s.discloseToEndpoint = true
		}
	} else if dialAddress.IsValid() {
		s.discloseToEndpoint = peer == (PeerID{}) && n.staticEndpoints[Endpoint{"tcp", dialAddress}]
		if dialAddress != s.endpoint {
			s.forwardedContact = dialAddress
		}
	}
	ctx, cancel := s.grantContext(parent, deadline)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	err := s.exchangeGrants(ctx, t, snapshot)
	if err == nil {
		err = raw.SetDeadline(time.Time{})
	}
	stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil {
		return nil, err
	}

	cfgMux := yamux.DefaultConfig()
	cfgMux.LogOutput = io.Discard
	cfgMux.EnableKeepAlive = false
	cfgMux.AcceptBacklog = maxSessionStreams
	// An unacknowledged yamux SYN closes the entire multiplexed session.
	// On a relay, individual requests can time out while other streams progress.
	if len(path) == 0 {
		cfgMux.StreamOpenTimeout = n.o.DialTimeout
	} else {
		cfgMux.StreamOpenTimeout = max(cfgMux.StreamOpenTimeout, n.o.DialTimeout)
	}
	cfgMux.ConnectionWriteTimeout = n.o.DialTimeout
	if out {
		s.mux, err = yamux.Client(t, cfgMux)
	} else {
		s.mux, err = yamux.Server(t, cfgMux)
	}
	if err != nil {
		return nil, err
	}
	if len(path) > 0 {
		s.kind = "relay"
		s.endpoint = netip.AddrPort{}
	}
	return n.registerSession(s)
}

func (n *Node) registerSession(s *session) (registered *session, err error) {
	defer func() {
		if registered != s {
			s.close()
		}
	}()
	if len(s.path) > 0 && (s.path[0] != n.id || s.path[len(s.path)-1] != s.peer) {
		return nil, ErrPathPolicy
	}
	// Bind conntrack to credentials and the remote run, independent of transport.
	local, remote := sha256.Sum256(s.localGrant[0].Raw), sha256.Sum256(s.remoteGrant[0].Raw)
	binding := sha256.New()
	binding.Write(s.peer[:])
	binding.Write(s.instance[:])
	binding.Write(local[:])
	binding.Write(remote[:])
	s.firewallPeer = firewall.Peer{
		ID: s.peer, Groups: s.remoteIdentity.Groups,
		Local: s.localIdentity.Addresses, LocalVIPs: s.localIdentity.AnycastIPs,
		Binding: [sha256.Size]byte(binding.Sum(nil)),
	}
	s.refreshBudget()
	ctx, cancel := context.WithTimeout(n.ctx, n.o.DialTimeout)
	defer cancel()
	for {
		if n.reviewing.Load() {
			return nil, ErrPolicyUpdating
		}
		p := n.policy.Load()
		end, err := s.authorizationDeadline(ctx, p)
		if err != nil {
			return nil, err
		}
		n.mu.Lock()
		if n.reviewing.Load() {
			n.mu.Unlock()
			return nil, ErrPolicyUpdating
		}
		if n.policy.Load() == p {
			s.until = end
			break
		}
		n.mu.Unlock()
	}
	if !n.cred.Load().coversGrant(s.localIdentity) {
		n.mu.Unlock()
		return nil, ErrPathPolicy
	}
	if l := s.lease; l != nil && l.trial && !l.acceptTrialLocked(s) {
		n.mu.Unlock()
		return nil, ErrPathPolicy
	}
	if err := n.admitSessionLocked(s); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	s.registeredAt = time.Now()
	s.lastProbe = s.registeredAt
	n.introductions.setRetry(s.peer, time.Time{})
	paths := n.peers[s.peer]
	firstPath := paths == nil
	if firstPath {
		paths = &peerPaths{lastAlternateProbe: s.registeredAt}
	}
	reuse, replaced, err := paths.matchSessionLocked(s)
	if err != nil || reuse != nil {
		n.mu.Unlock()
		return reuse, err
	}
	if replaced == nil && n.sessionCount >= n.o.MaxSessions {
		replaced = n.idleSessionLocked(s.registeredAt)
		if replaced == nil {
			n.mu.Unlock()
			return nil, ErrQueueFull
		}
	}
	if firstPath {
		n.peers[s.peer] = paths
	}
	s.ctx, s.cancel = context.WithCancel(n.ctx)
	failover := n.addSessionLocked(paths, s, replaced)
	if firstPath && (n.sessionCount == 1 || s.isEntrypoint()) {
		n.wakeKeepaliveLocked(n.o.KeepalivePeers...)
	}
	if n.pathRegistered != nil {
		close(n.pathRegistered)
		n.pathRegistered = nil
	}
	var cancelDial context.CancelFunc
	if a := n.attempts[s.peer]; a != nil {
		if s.outgoing {
			a.cancel()
		} else {
			// Wait for the peer to confirm the inbound path before
			// canceling any remaining transport dials.
			cancelDial = a.cancel
		}
		close(a.changed)
		a.changed = make(chan struct{})
	}
	// Publish the session and register its readers before Close can wait for them.
	n.wg.Go(func() { n.serveSession(s, cancelDial) })
	if s.q != nil {
		n.wg.Go(func() {
			for {
				packet, err := s.q.ReceiveDatagram(s.ctx)
				if err != nil {
					return
				}
				if len(packet) > 0 && packet[0] == byte(protocol.Op_STRIPED_IP) {
					n.receiveStripe(s, packet[1:])
				} else {
					n.receiveIP(s, packet, nil)
				}
			}
		})
	}
	n.requestProbeLocked(s, failover)
	port := n.port
	n.mu.Unlock()
	if port != nil {
		if firstPath {
			port.syncInstanceQueue(s.peer)
		} else if failover {
			port.handoffQueue(s.peer)
		}
	}
	if replaced != nil {
		replaced.close()
	}
	return s, nil
}

func (n *Node) serveSession(s *session, cancelDial context.CancelFunc) {
	slots := make(chan struct{}, maxSessionStreams)
	defer func() {
		s.close()
		n.mu.Lock()
		paths := n.peers[s.peer]
		n.removeSessionLocked(s)
		_, held := n.conflicts[s.peer]
		// A multiplexer's open timeout can close the last path along with
		// its recovery context. Only recent IP traffic earns a new node-owned
		// attempt. A replacement starts without traffic, so it cannot loop.
		if paths != nil && len(paths.sessions) == 0 && (s.failures > 0 || s.probing) &&
			time.Since(s.lastIPTraffic) < pathIdleAfter && !held && n.attempts[s.peer] == nil && n.ready(n.policy.Load()) {
			select {
			case n.alternateProbeSlots <- struct{}{}:
				n.startDialLocked(s.peer, n.alternateProbeSlots)
			default:
			}
		}
		port := n.port
		n.mu.Unlock()
		if held && port != nil {
			port.syncInstanceQueue(s.peer)
		}
	}()
	for {
		var c net.Conn
		var err error
		if s.q != nil {
			var st *quic.Stream
			st, err = s.q.AcceptStream(s.ctx)
			if err == nil {
				c = &qStream{Stream: st, q: s.q}
			}
		} else {
			c, err = s.mux.AcceptStreamWithContext(s.ctx)
		}
		if err != nil {
			return
		}
		if cancelDial != nil {
			cancelDial()
			cancelDial = nil
		}
		if !n.tryTask(slots, func() { n.handleStream(s, c) }) {
			c.Close()
		}
	}
}

func (s *session) request(ctx context.Context, op protocol.Op, body protocol.Message, limit int) ([]byte, error) {
	c, err := s.openRequest(ctx, op, body)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
	defer stop()
	return protocol.ReadFrame(c, limit)
}

func (s *session) openRequest(ctx context.Context, op protocol.Op, body protocol.Message) (net.Conn, error) {
	deadline := s.n.exchangeDeadline(ctx)
	if end, ok := ctx.Deadline(); !ok || deadline.Before(end) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	c, err := s.open(ctx)
	if err != nil {
		return nil, err
	}
	// Opening a stream may block while a policy update withdraws the session.
	if err = s.n.checkSession(s); err == nil {
		err = c.SetDeadline(deadline)
	}
	if err == nil {
		err = protocol.WriteFrame(c, op, body)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (n *Node) handleStream(s *session, c net.Conn) {
	owned := true
	defer func() {
		if owned {
			c.Close()
		}
	}()
	if err := c.SetDeadline(time.Now().Add(n.o.DialTimeout)); err != nil {
		return
	}
	var op [1]byte
	if _, err := io.ReadFull(c, op[:]); err != nil {
		return
	}
	if n.checkSession(s) != nil {
		return
	}
	read := func(limit int) ([]byte, bool) {
		b, err := protocol.ReadFrame(c, limit)
		return b, err == nil && n.checkSession(s) == nil
	}
	switch protocol.Op(op[0]) {
	case protocol.Op_IP, protocol.Op_STRIPED_IP:
		striped := protocol.Op(op[0]) == protocol.Op_STRIPED_IP
		limit := n.o.MaxIPSize
		if striped {
			limit += protocol.StripeHeaderSize
		}
		if err := c.SetDeadline(time.Time{}); err != nil {
			return
		}
		header := make([]byte, protocol.HeaderSize)
		buf := header
		for {
			b, err := protocol.ReadFrameInto(c, limit, buf)
			if err != nil {
				if err == protocol.ErrFrameTooLarge {
					n.mu.Lock()
					s.traffic.received.Dropped++
					port := n.port
					n.mu.Unlock()
					if port != nil {
						port.rejectInbound(ErrPacketTooLarge)
					}
				}
				return
			}
			if striped {
				buf = n.receiveStripe(s, b)
			} else {
				buf = n.receiveIP(s, b, nil)
			}
			if buf == nil || cap(buf) > maxReusableIPSize {
				buf = header
			}
		}
	case protocol.Op_PING:
		limit := maxPingFrame
		if s.q != nil {
			limit = streamProbeSize
		}
		b, ok := read(limit)
		if !ok || len(b) > maxPingFrame && len(b) != streamProbeSize {
			return
		}
		n.mu.Lock()
		pong := s.traffic.received
		if s.q != nil {
			pong.StreamProbe = protocol.Pong_SUPPORTED
			if !s.outgoing && s.streamCheck.failures >= streamFailureThreshold && time.Now().Before(s.streamCheck.avoidUntil) {
				pong.StreamProbe = protocol.Pong_REQUESTED
			}
		}
		pong.Preferred = s.pathModeLocked() == PreferStatic && s.usesStaticEntry()
		n.mu.Unlock()
		pong.Nonce = b
		_ = protocol.WriteFrame(c, 0, &pong)
	case protocol.Op_HELLO:
		b, ok := read(protocol.MaxControlFrame)
		if !ok {
			return
		}
		a, ok := parseHello(b)
		if !ok {
			return
		}
		n.receiveHello(s, a)
		reply := n.newHello(s)
		if n.checkSession(s) == nil {
			_ = protocol.WriteFrame(c, 0, reply.message())
		}
	case protocol.Op_LOOKUP:
		if b, ok := read(protocol.MaxControlFrame); ok {
			n.handleLookup(s, c, b)
		}
	case protocol.Op_TOPOLOGY:
		if len(s.path) > 0 {
			return
		}
		if b, ok := read(protocol.MaxControlFrame); ok {
			n.handleTopology(s, c, b)
		}
	case protocol.Op_CIRCUIT:
		if len(s.path) > 0 {
			return
		}
		if b, ok := read(maxCircuitFrame); ok {
			owned = !n.forwardCircuit(s, c, b)
		}
	case protocol.Op_CIRCUIT_PROBE:
		if len(s.path) > 0 {
			return
		}
		if b, ok := read(maxCircuitProbeFrame); ok {
			n.handleCircuitProbe(s, c, b)
		}
	}
}

// quic-go exposes its current directional limit on an oversize send. 64 KiB
// exceeds the UDP payload limit, so this local query never emits a packet.
func (s *session) refreshBudget() {
	if s.q != nil {
		if limit, ok := errors.AsType[*quic.DatagramTooLargeError](s.q.SendDatagram(s.n.sizeQuery)); ok {
			s.budget.Store(limit.MaxDatagramPayloadSize)
		}
	}
}
