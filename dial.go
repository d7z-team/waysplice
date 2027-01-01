package waysplice

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

// Node.mu guards the attempt. Registration and completion both wake waiters.
type peerAttempt struct {
	changed chan struct{}
	cancel  context.CancelFunc
	err     error
}

type endpointAttempt struct {
	done    chan struct{}
	retry   bool
	err     error
	session *session
}

type endpointDialKey struct {
	peer      PeerID
	endpoint  Endpoint
	webSocket *netlisten.WebSocket
}

// Canaries can skip this candidate without spending their network attempt.
var errOutboundEndpointDenied = fmt.Errorf("%w: outbound endpoint denied", ErrPathPolicy)

// ConnectPeer waits for a local authenticated path in either direction to the
// owner of a primary address. It discovers unknown owners through existing neighbors.
// A path can be usable before the peer advertises its observed NAT mapping.
// A canceled context cannot start a new dial. Once started, a dial belongs
// to the node. Canceling ctx ends only this caller's wait.
func (n *Node) ConnectPeer(ctx context.Context, address netip.Addr) error {
	peer, err := n.resolvePrimary(ctx, address)
	if err != nil {
		return err
	}
	return n.connectPeer(ctx, peer, nil)
}

// ConnectPeerID waits for a path to the specified public-key identity.
// Pass IPMatch.Peer to keep that identity across topology updates.
// It shares in-flight attempts with ConnectPeer.
func (n *Node) ConnectPeerID(ctx context.Context, peer PeerID) error {
	return n.connectPeer(ctx, peer, nil)
}

// ConnectEndpoint connects to a physical TCP or UDP endpoint and returns the
// authenticated member on the registered direct path. The peer must be known
// through topology, TrustedEntrypoints or an authorized introduction, unless ep
// is explicitly listed in Auth.TrustedEndpoints. UpstreamPeer always applies.
// Concurrent callers share the node's bounded dial. Canceling ctx ends the
// caller's wait. If AllowOutboundEndpoint denies the endpoint, the returned
// error matches ErrPathPolicy.
func (n *Node) ConnectEndpoint(ctx context.Context, ep Endpoint) (PeerID, error) {
	s, err := n.dialEndpoint(ctx, PeerID{}, ep, true)
	if err != nil {
		return PeerID{}, fmt.Errorf("connect %s %s: %w", ep.Network, ep.Address, err)
	}
	return s.peer, nil
}

// ConnectPeerEndpoint connects to a physical address with the specified TLS peer pin.
// The identity must be approved by UpstreamPeer, topology, TrustedEntrypoints or an authorized introduction.
func (n *Node) ConnectPeerEndpoint(ctx context.Context, peer PeerID, ep Endpoint) error {
	if peer == (PeerID{}) {
		return errors.New("peer identity required")
	}
	_, err := n.dialEndpoint(ctx, peer, ep, true)
	return err
}

func (n *Node) connectPeer(ctx context.Context, peer PeerID, slots chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if peer == (PeerID{}) || peer == n.id {
		return ErrPeerUnavailable
	}
	var a *peerAttempt
	var reserved chan struct{}
	var retried bool
	for {
		var acquire chan struct{}
		var changed <-chan struct{}
		var err error
		n.mu.Lock()
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case n.state != running:
			err = n.state.runningError()
		case n.peerPathModeLocked(peer) == Blocked:
			err = ErrPathPolicy
		case n.preferredSessionLocked(n.peers[peer], false, nil) != nil:
			// A registered path in either direction satisfies the caller.
		case a != nil && a.changed == nil:
			// The attempt can finish successfully after its registered path was
			// withdrawn. Allow one fresh attempt under the current policy.
			if a.err == nil && !retried {
				retried = true
				a = nil
				n.mu.Unlock()
				continue
			}
			err = a.err
			if err == nil {
				err = ErrPeerUnavailable
			}
		case a == nil && slots != nil && reserved == nil && n.attempts[peer] == nil:
			acquire = slots
			if n.pathRegistered == nil {
				n.pathRegistered = make(chan struct{})
			}
			changed = n.pathRegistered
		default:
			if a == nil {
				a = n.startDialLocked(peer, reserved)
				reserved = nil
			}
			changed = a.changed
		}
		n.mu.Unlock()
		if changed == nil {
			if reserved != nil {
				<-reserved
			}
			return err
		}
		select {
		case acquire <- struct{}{}:
			reserved = acquire
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-n.ctx.Done():
			return ErrNodeClosed
		}
	}
}

// startDialLocked owns the reserved slot, if any, until the shared dial ends.
func (n *Node) startDialLocked(peer PeerID, reserved chan struct{}) *peerAttempt {
	if a := n.attempts[peer]; a != nil {
		if reserved != nil {
			<-reserved
		}
		return a
	}
	ctx, cancel := context.WithCancel(n.ctx)
	intro := n.introductions.byPeer[peer]
	instance, signer, endpoints := intro.Instance, intro.signer, intro.Endpoints
	configured := n.policy.Load().members[peer].Endpoints
	a := &peerAttempt{changed: make(chan struct{}), cancel: cancel}
	n.attempts[peer] = a
	n.wg.Go(func() {
		defer cancel()
		err := n.establishPath(ctx, peer)
		n.mu.Lock()
		defer n.mu.Unlock()
		// A registered path can be withdrawn before the shared dial returns.
		if ctx.Err() != nil && n.ctx.Err() == nil {
			err = nil
		}
		a.err = err
		if err != nil && n.preferredSessionLocked(n.peers[peer], false, nil) == nil {
			n.lastConnectError = err.Error()
			p := n.policy.Load()
			current := n.introductions.byPeer[peer]
			// Renewals keep the cooldown only while the dial target stays the same.
			if p.automatic && instance == current.Instance && signer == current.signer &&
				slices.Equal(endpoints, current.Endpoints) && slices.Equal(configured, p.members[peer].Endpoints) {
				n.introductions.setRetry(peer, time.Now().Add(n.o.DialTimeout))
			}
		}
		delete(n.attempts, peer)
		close(a.changed)
		a.changed = nil
		if reserved != nil {
			<-reserved
		}
	})
	return a
}

func (n *Node) establishPath(ctx context.Context, peer PeerID) error {
	_, mode := n.PeerPathPolicy(peer)
	if mode == Blocked {
		return ErrPathPolicy
	}
	if !mode.allowsDirect() {
		if err := n.dialRelay(ctx, peer, maxCircuitAttempts); err != nil {
			return errors.Join(ErrPeerUnavailable, err)
		}
		return nil
	}

	// A failed relay search must still leave the direct candidates a chance.
	direct := make(chan error, 1)
	go func() {
		_, err := n.dialDirect(ctx, peer)
		direct <- err
	}()
	timer := time.NewTimer(n.o.DialTimeout)
	defer timer.Stop()
	var directErr, relayErr error
	select {
	case directErr = <-direct:
		direct = nil
	case <-timer.C:
	}
	_, mode = n.PeerPathPolicy(peer)
	if ctx.Err() == nil && mode.allowsRelay() && n.preferredSession(peer, false) == nil {
		relayErr = n.dialRelay(ctx, peer, maxCircuitAttempts)
	}
	if direct != nil {
		directErr = <-direct
	}
	if directErr == nil || n.preferredSession(peer, false) != nil {
		return nil
	}
	if mode == Blocked {
		return ErrPathPolicy
	}
	return errors.Join(ErrPeerUnavailable, directErr, relayErr)
}

func (n *Node) dialDirect(ctx context.Context, peer PeerID) (*session, error) {
	n.mu.Lock()
	pending := n.endpointsLocked(peer)
	n.mu.Unlock()
	limit := max(2, prioritizeDialCandidates(pending))
	var webSockets []string
	if peer == n.o.UpstreamPeer {
		webSockets = n.o.Auth.TrustedWebSockets
	}
	punchable := slices.ContainsFunc(pending, func(ep Endpoint) bool {
		return ep.Network == "udp" && n.transports[ep.Address.Addr().Is6()] != nil
	})
	var workers sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)
	defer workers.Wait()
	defer cancel()

	type outcome struct {
		ep          Endpoint
		path        *session
		err         error
		beforePunch bool
	}
	results := make(chan outcome, 4)
	inFlight := 0
	tried := make(map[Endpoint]bool)
	var rendezvous <-chan rendezvousResult
	var round rendezvousResult
	queries := 0
	startRendezvous := func() {
		ch := make(chan rendezvousResult, 1)
		rendezvous = ch
		queries++
		workers.Go(func() { ch <- n.rendezvous(ctx, peer) })
	}
	// Leave room for handshake retransmissions after both NAT filters open.
	stagger := min(250*time.Millisecond, n.o.DialTimeout/4)
	var nextSlot <-chan time.Time
	slots := 1
	var last error
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n.mu.Lock()
		path := n.preferredSessionLocked(n.peers[peer], true, nil)
		mode := n.peerPathModeLocked(peer)
		n.mu.Unlock()
		if path != nil && (inFlight == 0 || path.outgoing) {
			return path, nil
		}
		if !mode.allowsDirect() {
			return nil, ErrPathPolicy
		}
		if queries == 1 && round.answered && n.needsRendezvousRefresh(peer, round) {
			startRendezvous()
		}
		for path == nil && inFlight < slots && len(pending)+len(webSockets) > 0 {
			key := endpointDialKey{peer: peer}
			if len(pending) > 0 {
				key.endpoint, pending = pending[0], pending[1:]
				tried[key.endpoint] = true
			} else {
				key.webSocket, webSockets = n.webSockets[webSockets[0]], webSockets[1:]
			}
			inFlight++
			beforePunch := !round.answered
			workers.Go(func() {
				s, err := n.dialContact(ctx, key, false)
				results <- outcome{key.endpoint, s, err, beforePunch}
			})
		}
		// Start the stagger with the first dial, even if discovery took longer.
		if nextSlot == nil && inFlight == slots && slots < limit {
			nextSlot = time.After(stagger)
		}
		if inFlight == 0 && rendezvous == nil {
			if queries > 0 || mode == StaticOnly {
				return nil, errors.Join(ErrPeerUnavailable, last)
			}
			startRendezvous()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-nextSlot:
			nextSlot = nil
			slots++
			if queries == 0 && punchable {
				startRendezvous()
			}
		case result := <-results:
			inFlight--
			if result.path != nil {
				return result.path, nil
			}
			last = result.err
			if result.ep.Network != "udp" || !result.beforePunch || errors.Is(result.err, ErrPathPolicy) {
				continue
			}
			// The NAT filter can open after QUIC's last retransmission. Give
			// that endpoint one post-punch attempt, behind fresh candidates.
			if !round.answered {
				delete(tried, result.ep)
			} else if timeout, ok := errors.AsType[net.Error](result.err); ok && timeout.Timeout() && slices.Contains(round.endpoints, result.ep) {
				pending = append(pending, result.ep)
			}
		case reply := <-rendezvous:
			rendezvous = nil
			if !reply.answered {
				continue
			}
			round = reply
			pending = slices.Clone(round.endpoints)
			limit = max(limit, prioritizeDialCandidates(pending))
			pending = slices.DeleteFunc(pending, func(ep Endpoint) bool { return tried[ep] })
		}
	}
}

func (n *Node) allowOutbound(e Endpoint) bool {
	allow := n.o.Transport.AllowOutboundEndpoint
	return allow == nil || allow(e)
}

func (n *Node) dialEndpoint(ctx context.Context, peer PeerID, e Endpoint, nodeOwned bool) (*session, error) {
	return n.dialContact(ctx, endpointDialKey{peer: peer, endpoint: e}, nodeOwned)
}

func (n *Node) dialContact(ctx context.Context, key endpointDialKey, nodeOwned bool) (*session, error) {
	outgoingOnly := key.peer == (PeerID{})
	key.peer = cmp.Or(key.peer, n.o.UpstreamPeer)
	peer, e := key.peer, key.endpoint
	for {
		allowed := key.webSocket == nil && ctx.Err() == nil && e.Valid() && n.allowOutbound(e)
		n.mu.Lock()
		if err := ctx.Err(); err != nil {
			n.mu.Unlock()
			return nil, err
		}
		if err := n.state.runningError(); err != nil {
			n.mu.Unlock()
			return nil, err
		}
		if key.webSocket == nil {
			if nodeOwned && !n.policy.Load().physicalEndpoint(e) {
				n.mu.Unlock()
				return nil, errors.New("invalid physical endpoint")
			}
			if !allowed || !n.endpointAllowedLocked(e.Network, e.Address, false) {
				n.mu.Unlock()
				return nil, errOutboundEndpointDenied
			}
		}
		mode := Auto
		if peer != (PeerID{}) {
			mode = n.peerPathModeLocked(peer)
			if !n.contactAllowed(mode, e, key.webSocket != nil) {
				n.mu.Unlock()
				return nil, ErrPathPolicy
			}
		}
		existing, _ := n.directContactLocked(key, mode, outgoingOnly)
		if existing != nil && (nodeOwned || !existing.recoveringLocked()) {
			n.mu.Unlock()
			return existing, nil
		}
		a := n.directDials[key]
		if a == nil {
			a = &endpointAttempt{done: make(chan struct{})}
			n.directDials[key] = a
			if !nodeOwned {
				// A peer dial races transports and cancels the losing candidate.
				n.mu.Unlock()
				n.runEndpointDial(ctx, key, a)
				return a.session, a.err
			}
			n.wg.Go(func() { n.runEndpointDial(n.ctx, key, a) })
		}
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-n.ctx.Done():
			return nil, ErrNodeClosed
		case <-a.done:
			if n.ctx.Err() != nil {
				return nil, ErrNodeClosed
			}
			// Recovery may have joined the dial that published the failed path.
			if a.retry || existing != nil && a.session == existing {
				continue
			}
			return a.session, a.err
		}
	}
}

func (n *Node) runEndpointDial(ctx context.Context, key endpointDialKey, a *endpointAttempt) {
	e, peer := key.endpoint, key.peer
	if key.webSocket != nil {
		a.session, a.err = n.dialWebSocket(ctx, peer, key.webSocket)
	} else {
		a.session, a.err = n.dialTransport(ctx, peer, e)
	}
	if a.err != nil {
		if err := ctx.Err(); err != nil {
			a.err = err
			// The originating peer dial may have won on its other transport.
			a.retry = err == context.Canceled
		} else {
			n.dialFailures.Add(1)
		}
	}
	n.mu.Lock()
	if a.err != nil && ctx.Err() == nil && (peer == (PeerID{}) || peer == n.o.UpstreamPeer) {
		if key.webSocket != nil {
			n.lastConnectError = fmt.Sprintf("connect %s: %v", key.webSocket.Raw, a.err)
		} else {
			n.lastConnectError = fmt.Sprintf("connect %s %s: %v", e.Network, e.Address, a.err)
		}
	}
	delete(n.directDials, key)
	close(a.done)
	n.mu.Unlock()
}

func (n *Node) dialTransport(ctx context.Context, peer PeerID, e Endpoint) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, n.o.DialTimeout)
	defer cancel()
	if e.Network == "udp" {
		disclose := peer == (PeerID{}) && n.staticEndpoints[e]
		if peer != (PeerID{}) && n.staticEndpoints[e] {
			// A replacement retains the original static contact's disclosure
			// permission even if the cached introduction expired while stalled.
			n.mu.Lock()
			old, _ := n.directContactLocked(endpointDialKey{peer: peer, endpoint: e}, n.peerPathModeLocked(peer), true)
			disclose = old != nil && old.streamCheck.repairing && old.discloseToEndpoint
			n.mu.Unlock()
		}
		transport := n.transports[e.Address.Addr().Is6()]
		if transport == nil {
			return nil, fmt.Errorf("%w: no UDP socket for address family of %s", ErrPeerUnavailable, e.Address.Addr())
		}
		snapshot := n.cred.Load()
		q, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(e.Address), n.tlsConfig(peer, true, snapshot), transport.config)
		if err != nil {
			return nil, err
		}
		return n.attachQUIC(ctx, q, peer, true, snapshot, disclose)
	}
	c, err := n.dialTCP(ctx, e.Address)
	if err != nil {
		return nil, err
	}
	return n.attachTLS(ctx, c, peer, nil, true, nil, e.Address)
}

func (n *Node) dialTCP(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	network := "tcp4"
	if address.Addr().Is6() {
		network = "tcp6"
	}
	return n.o.Transport.DialTCP(ctx, network, address.String())
}
