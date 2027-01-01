// Package waysplice carries IP packets between authenticated peers over QUIC, TCP and WebSockets.
package waysplice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/internal/netlisten"
	"gopkg.d7z.net/waysplice/internal/revocation"
	"gopkg.d7z.net/waysplice/meshwire"
	"gopkg.d7z.net/waysplice/pki"

	quic "github.com/quic-go/quic-go"
	"golang.org/x/time/rate"
)

var (
	ErrNodeNotStarted     = errors.New("node not started")
	ErrNodeAlreadyStarted = errors.New("node already started")
	ErrNodeClosed         = errors.New("node closed")
	ErrInstanceConflict   = errors.New("peer instance conflict")
	ErrPeerUnavailable    = errors.New("peer unavailable")
	// ErrPolicyUpdating indicates that a handshake may be retried after a policy review.
	ErrPolicyUpdating      = errors.New("policy review in progress")
	ErrFirewallDenied      = errors.New("firewall denied packet")
	ErrPathPolicy          = errors.New("path denied")
	ErrHopLimitExceeded    = errors.New("relay hop limit exceeded")
	ErrPacketTooLarge      = errors.New("packet exceeds receive limit")
	ErrQueueFull           = errors.New("queue full")
	ErrPortClosed          = errors.New("IP port closed")
	ErrAddressUnauthorized = errors.New("address unauthorized")
	ErrNextHopRequired     = errors.New("next hop required")
)

// Node manages the transports and peer sessions for one mesh identity.
type Node struct {
	revocations            *revocation.Verifier
	clusterFingerprint     [sha256.Size]byte
	roots                  *x509.CertPool
	o                      Options
	id                     PeerID
	instance               InstanceID
	conflicts              map[PeerID]instanceConflict
	evidence               []claimObservation
	ctx                    context.Context
	cancel                 context.CancelFunc
	mu                     sync.Mutex
	udpWrites              sync.RWMutex
	state                  lifecycle
	wg                     sync.WaitGroup
	done                   chan struct{}
	cred                   atomic.Pointer[credentials]
	policy                 atomic.Pointer[topologyView]
	policyWriter           chan struct{}
	reviewing              atomic.Bool
	introSample            atomic.Uint64
	introMu                sync.Mutex
	introCache             cachedIntroduction
	transports             map[bool]*udpTransport
	staticEndpoints        map[Endpoint]bool
	webSockets             map[string]*netlisten.WebSocket
	peers                  map[PeerID]*peerPaths
	sessionCount           int
	peerPathOverrides      map[PeerID]PathMode
	pathPolicy             PathPolicy
	firewall               *firewall.Policy
	introductions          introductionIndex
	attempts               map[PeerID]*peerAttempt
	directDials            map[endpointDialKey]*endpointAttempt
	rendezvousCalls        map[PeerID]*rendezvousCall
	observations           map[observer]observation
	natSequence            uint64 // Orders UDP sessions and mapping changes even within one clock tick.
	uplinkIPv6             netip.Addr
	withdrawnIPv6          map[netip.Addr]time.Time
	uplinkChanged          chan struct{}
	keepalive              map[netip.Addr]*peerRetry
	keepaliveWake          chan struct{}
	deniedUDP              map[netip.AddrPort]deniedEndpoint
	resolutions            map[netip.Addr]*ipResolution
	recentLookups          map[queryKey]seenLookup
	lookupMisses           map[netip.Addr]lookupMiss
	lookupTimeouts         atomic.Uint64
	discoveryTimeDrops     atomic.Uint64
	lookupLimitDrops       uint64
	topologyQueries        topologyQueries
	alternateProbeSlots    chan struct{}
	neighborDialSlots      chan struct{}
	sharedAddressDialSlots chan struct{}
	pathRegistered         chan struct{} // lazy notification for callers waiting for a cold-dial slot
	port                   *IPPort
	nextStripeID           uint64
	handshakeSlots         chan struct{}
	handshakeRejections    uint64                     // Protected by mu.
	grantWrites            map[chan struct{}]struct{} // in-flight grant frames, protected by mu
	sizeQuery              []byte
	routeCursors           map[PeerID]*routeCursor
	probes                 probeBatch
	circuits               map[*circuitLease]struct{}
	circuitProbeSlots      chan struct{}
	circuitProbeRate       *rate.Limiter
	relay                  RelayStatus
	shaper                 fairShaper
	dialFailures           atomic.Uint64
	lastConnectError       string
	listenerErrors         map[string]string
}

type lifecycle uint8

const (
	created lifecycle = iota
	running
	closed
)

func (s lifecycle) runningError() error {
	switch s {
	case created:
		return ErrNodeNotStarted
	case closed:
		return ErrNodeClosed
	default:
		return nil
	}
}

// New creates a node with the supplied credentials and topology. On success,
// the node owns the supplied sockets and listeners. Close releases them even before Start.
// With no sockets or listeners the node can still dial TCP and WebSocket contacts.
// Structurally valid expired credentials allow recovery; ControlStatus().Ready reports authorization.
// Canceling parent shuts down a started node.
func New(parent context.Context, o Options) (*Node, error) {
	if parent == nil {
		return nil, errors.New("parent context required")
	}
	if o.Auth.RootCA == nil || o.Auth.ClusterCA == nil {
		return nil, errors.New("root CA and cluster CA required")
	}
	root, err := x509.ParseCertificate(slices.Clone(o.Auth.RootCA.Raw))
	if err != nil {
		return nil, err
	}
	o.Auth.RootCA = root
	if err := pki.ValidateRoot(root); err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	o.Auth.ClusterCA, err = x509.ParseCertificate(slices.Clone(o.Auth.ClusterCA.Raw))
	if err != nil {
		return nil, err
	}
	cluster, err := pki.ReadClusterCA(o.Auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	if o.Auth.ClusterCA.CheckSignatureFrom(root) != nil {
		return nil, errors.New("cluster CA must be issued directly by root")
	}
	fingerprint := sha256.Sum256(o.Auth.ClusterCA.Raw)
	c, err := prepareCertificates(o.Auth.Certificates, cluster, root)
	if err != nil {
		return nil, err
	}
	automaticProbes := o.Probe.Interval == 0
	view, filter, err := o.prepareDeployment(cluster, c.identity)
	if err != nil {
		return nil, err
	}
	o.Firewall = firewall.Config{}
	pathPolicy := o.PathPolicy
	pathPolicy.Peers = maps.Clone(pathPolicy.Peers)
	o.PathPolicy = PathPolicy{}
	o.Topology = Topology{}
	o.Auth.Certificates = LocalCertificates{}
	ctx, cancel := context.WithCancel(parent)
	n := &Node{
		roots: roots, clusterFingerprint: fingerprint,
		o:                 o,
		id:                c.identity.ID,
		ctx:               ctx,
		cancel:            cancel,
		done:              make(chan struct{}),
		peers:             make(map[PeerID]*peerPaths),
		conflicts:         make(map[PeerID]instanceConflict),
		peerPathOverrides: make(map[PeerID]PathMode),
		pathPolicy:        pathPolicy,
		probes:            probeBatch{automatic: automaticProbes},
		firewall:          filter,
		attempts:          make(map[PeerID]*peerAttempt),
		directDials:       make(map[endpointDialKey]*endpointAttempt),
		rendezvousCalls:   make(map[PeerID]*rendezvousCall),
		deniedUDP:         make(map[netip.AddrPort]deniedEndpoint),
		shaper:            fairShaper{weights: o.RelayWeights},
		relay:             RelayStatus{InboundCircuits: make(map[PeerID]int)},
		routeCursors:      make(map[PeerID]*routeCursor),
		circuits:          make(map[*circuitLease]struct{}),
		circuitProbeSlots: make(chan struct{}, 32),
		circuitProbeRate:  rate.NewLimiter(64, 64),
		introductions: introductionIndex{
			byPeer:     make(map[PeerID]learnedIntroduction),
			byAddress:  make(map[netip.Addr]PeerID),
			byEndpoint: make(map[Endpoint]map[PeerID]time.Time),
		},
		observations:  make(map[observer]observation),
		uplinkChanged: make(chan struct{}, 1),
		resolutions:   make(map[netip.Addr]*ipResolution),
		recentLookups: make(map[queryKey]seenLookup),
		lookupMisses:  make(map[netip.Addr]lookupMiss),
		topologyQueries: topologyQueries{
			seen:    make(map[queryKey]time.Time),
			slots:   make(chan struct{}, 8),
			verify:  rate.NewLimiter(64, 64),
			collect: rate.NewLimiter(4, 8),
		},
		handshakeSlots:         make(chan struct{}, o.MaxInboundHandshakes),
		policyWriter:           make(chan struct{}, 1),
		grantWrites:            make(map[chan struct{}]struct{}),
		alternateProbeSlots:    make(chan struct{}, 8),
		neighborDialSlots:      make(chan struct{}, 4),
		sharedAddressDialSlots: make(chan struct{}, 8),
	}
	if err := n.prepareWebSockets(cluster); err != nil {
		cancel()
		return nil, err
	}
	if len(o.Auth.TrustedEndpoints) != 0 {
		n.staticEndpoints = make(map[Endpoint]bool, len(o.Auth.TrustedEndpoints))
		for _, ep := range o.Auth.TrustedEndpoints {
			n.staticEndpoints[ep] = true
			if o.UpstreamPeer != (PeerID{}) && ep.Network == "tcp" {
				n.staticEndpoints[ep.tcpSourceKey()] = true
			}
		}
	}
	if len(o.KeepalivePeers) > 0 {
		n.keepalive = make(map[netip.Addr]*peerRetry, len(o.KeepalivePeers))
		n.keepaliveWake = make(chan struct{}, 1)
		for _, ip := range o.KeepalivePeers {
			n.keepalive[ip] = &peerRetry{}
		}
	}
	for n.instance == (InstanceID{}) {
		rand.Read(n.instance[:])
	}
	if err := n.validateCredentialStructure(view, c); err != nil {
		cancel()
		return nil, err
	}
	c.until, _ = n.credentialDeadline(ctx, view, c)
	if err := n.checkControlCapacity(view, c); err != nil {
		cancel()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		cancel()
		return nil, err
	}
	// New remains offline. Start obtains declared evidence before enabling admission.
	for _, chain := range [][]*x509.Certificate{c.nodeChain, c.grantChain} {
		for _, cert := range chain {
			if len(cert.OCSPServer)+len(cert.CRLDistributionPoints) > 0 && !cert.Equal(o.Auth.RootCA) {
				c.until = time.Time{}
			}
		}
	}
	n.revocations = revocation.NewVerifier(revocation.NewClient(o.Transport.DialTCP), o.Auth.RevocationCacheDir)
	n.cred.Store(c)
	n.policy.Store(view)
	n.shaper.setRate(n.ctx, view.members[n.id].BytesPerSecond)
	return n, nil
}

// tryTask reserves capacity before scheduling work, and releases it on shutdown.
func (n *Node) tryTask(slots chan struct{}, fn func()) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.tryTaskLocked(slots, fn)
}

func (n *Node) tryTaskLocked(slots chan struct{}, fn func()) bool {
	if n.state != running {
		return false
	}
	select {
	case slots <- struct{}{}:
		n.wg.Go(func() { defer func() { <-slots }(); fn() })
		return true
	default:
		return false
	}
}

func (n *Node) tryInboundHandshake(fn func()) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.tryTaskLocked(n.handshakeSlots, fn) {
		return true
	}
	if n.state == running && n.ctx.Err() == nil {
		n.handshakeRejections++
	}
	return false
}

// Start begins accepting peer connections and maintaining authorized paths.
// A second call on a running node returns ErrNodeAlreadyStarted.
func (n *Node) Start() error {
	n.mu.Lock()
	if n.state == closed {
		n.mu.Unlock()
		return ErrNodeClosed
	}
	if err := n.ctx.Err(); err != nil {
		n.mu.Unlock()
		return err
	}
	if n.state == running {
		n.mu.Unlock()
		return ErrNodeAlreadyStarted
	}
	n.state = running
	if n.o.Transport.UDP4 != nil || n.o.Transport.UDP6 != nil {
		n.sizeQuery = make([]byte, MaxIPPacketSize+1)
	}
	n.transports = make(map[bool]*udpTransport, 2)
	listeners := make(map[string]*quic.Listener, 2)
	for family, udp := range map[string]net.PacketConn{"udp4": n.o.Transport.UDP4, "udp6": n.o.Transport.UDP6} {
		if udp == nil {
			continue
		}
		transport := n.newUDPTransport(udp)
		n.transports[family == "udp6"] = transport
		listener, err := transport.Listen(n.tlsConfig(n.o.UpstreamPeer, false, nil), transport.config)
		if err != nil {
			n.mu.Unlock()
			n.Close()
			return err
		}
		listeners[family] = listener
	}
	for family, listener := range listeners {
		n.wg.Go(func() {
			for {
				q, err := listener.Accept(n.ctx)
				if err != nil {
					n.recordListenerError(family, err)
					return
				}
				if !n.tryInboundHandshake(func() {
					_, _ = n.attachQUIC(n.ctx, q, n.o.UpstreamPeer, false, q.Context().Value(credentialContextKey{}).(*credentials), false)
				}) {
					q.CloseWithError(0, "closing")
				}
			}
		})
	}
	for family, listener := range map[string]net.Listener{"tcp4": n.o.Transport.TCP4, "tcp6": n.o.Transport.TCP6} {
		if listener == nil {
			continue
		}
		n.wg.Go(func() {
			for {
				c, err := netlisten.AcceptTCP(listener, n.ctx.Done())
				if err != nil {
					n.recordListenerError(family, err)
					return
				}
				ep := addrPort(c.RemoteAddr())
				if !n.endpointAllowed("tcp", ep, true) {
					c.Close()
					continue
				}
				if !n.tryInboundHandshake(func() { _, _ = n.attachTLS(n.ctx, c, n.o.UpstreamPeer, nil, false, nil, netip.AddrPort{}) }) {
					c.Close()
				}
			}
		})
	}
	n.wg.Go(n.maintain)
	n.wg.Go(n.monitorRevocation)
	n.mu.Unlock()
	go func() { <-n.ctx.Done(); n.Close() }()
	return nil
}

func (n *Node) recordListenerError(family string, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state == running && n.ctx.Err() == nil {
		if n.listenerErrors == nil {
			n.listenerErrors = make(map[string]string)
		}
		n.listenerErrors[family] = err.Error()
	}
}

// Close shuts down the node and waits for its background tasks to finish.
// From a callback running on a node task, signal the owner to close the node
// after the callback returns.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.state == closed {
		n.mu.Unlock()
		<-n.done
		return nil
	}
	n.state = closed
	n.cancel()
	sessions := n.sessionListLocked()
	clear(n.peers)
	n.probes.pending = nil
	p := n.port
	n.mu.Unlock()
	// Let QUIC flush its close frame, even when another service has the
	// physical writer. A stalled write must not hold up shutdown indefinitely.
	sockets := [...]net.PacketConn{n.o.Transport.UDP4, n.o.Transport.UDP6}
	deadline := time.Now().Add(n.o.DialTimeout)
	for i, pc := range sockets {
		if pc != nil && pc.SetWriteDeadline(deadline) != nil {
			pc.Close()
			sockets[i] = nil
		}
	}
	for _, s := range sessions {
		s.close()
	}
	for _, l := range []net.Listener{n.o.Transport.TCP4, n.o.Transport.TCP6} {
		if l != nil {
			l.Close()
		}
	}
	for _, t := range n.transports {
		// Closing a QUIC transport also releases its listener.
		t.Close()
	}
	for _, pc := range sockets {
		if pc != nil {
			pc.Close()
		}
	}
	if p != nil {
		p.Close()
	}
	n.wg.Wait()
	n.revocations.Client.CloseIdleConnections()
	close(n.done)
	return nil
}

type udpTransport struct {
	*quic.Transport
	config *quic.Config
}

const initialQUICPacketSize = 1200

func (n *Node) newUDPTransport(udp net.PacketConn) *udpTransport {
	socket := &policySocket{PacketConn: udp, n: n}
	var pc net.PacketConn = socket
	type bufferedSocket interface {
		syscall.Conn
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}
	if raw, ok := udp.(bufferedSocket); ok {
		pc = &struct {
			*policySocket
			bufferedSocket
		}{socket, raw}
	} else if raw, ok := udp.(syscall.Conn); ok {
		pc = &struct {
			*policySocket
			syscall.Conn
		}{socket, raw}
	}
	t := &udpTransport{Transport: &quic.Transport{Conn: pc}, config: &quic.Config{
		Versions: []quic.Version{quic.Version1}, EnableDatagrams: true, InitialPacketSize: initialQUICPacketSize,
		HandshakeIdleTimeout: n.o.DialTimeout, MaxIncomingUniStreams: -1,
		MaxIncomingStreams: min(int64(n.o.MaxCircuits), (1<<60)-maxSessionStreams) + maxSessionStreams,
	}}
	if shared, ok := udp.(meshwire.SharedSocket); ok {
		shared.ConfigureMeshQUIC(t.Transport, t.config)
	}
	previous := t.ConnContext
	t.ConnContext = func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
		if previous != nil {
			var err error
			ctx, err = previous(ctx, info)
			if err != nil {
				return nil, err
			}
		}
		return context.WithValue(ctx, credentialContextKey{}, n.cred.Load()), nil
	}
	return t
}

// Addresses returns the primary addresses in the current local grant.
func (n *Node) Addresses() pki.Addresses { return n.cred.Load().identity.Addresses }

// ID returns the stable node public-key fingerprint.
func (n *Node) ID() PeerID { return n.id }

// MaxIPSize returns the configured inner packet limit in bytes.
func (n *Node) MaxIPSize() int { return n.o.MaxIPSize }

func (n *Node) sessionListLocked() []*session {
	ss := make([]*session, 0, n.sessionCount)
	for _, peer := range n.peers {
		ss = append(ss, peer.sessions...)
	}
	return ss
}

func addrPort(a net.Addr) netip.AddrPort {
	if v, ok := a.(interface{ AddrPort() netip.AddrPort }); ok {
		ap := v.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// Cluster returns the immutable certified address plan.
func (n *Node) Cluster() pki.Cluster { return n.policy.Load().cluster }
