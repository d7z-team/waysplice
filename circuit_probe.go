package waysplice

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/yamux"
)

const probeNonceSize = 16

func circuitStreamID(conn net.Conn) uint64 {
	switch stream := conn.(type) {
	case *qStream:
		return uint64(stream.StreamID())
	case *yamux.Stream:
		return uint64(stream.StreamID())
	default:
		return ^uint64(0)
	}
}

// The signed challenge binds the nonce and the hop to the full ordered path.
// The link-local stream ID changes at every hop and is excluded.
func probeChallenge(request protocol.CircuitProbe, path []PeerID) []byte {
	body := make([]byte, 1, 1+probeNonceSize+len(path)*len(PeerID{}))
	body[0] = byte(request.Hop)
	body = append(body, request.Nonce...)
	return appendPath(body, path)
}

func (l *circuitLease) probeLeg(ctx context.Context, leg int, request protocol.CircuitProbe) ([]byte, error) {
	request.StreamId = circuitStreamID(l.ends[leg])
	return l.legs[leg].request(ctx, protocol.Op_CIRCUIT_PROBE, &request, pki.MaxDocument)
}

func (n *Node) handleCircuitProbe(in *session, reply net.Conn, b []byte) {
	var request protocol.CircuitProbe
	if request.UnmarshalVT(b) != nil || request.Hop == 0 || request.Hop > maxCircuitNodes-2 || len(request.Nonce) != probeNonceSize || !n.circuitProbeRate.Allow() {
		return
	}
	select {
	case n.circuitProbeSlots <- struct{}{}:
		defer func() { <-n.circuitProbeSlots }()
	default:
		return
	}
	streamID := request.StreamId
	if streamID >= 1<<62 { // QUIC stream IDs are 62 bits, yamux IDs are 32.
		return
	}
	n.mu.Lock()
	var lease *circuitLease
	var side int
	for l := range n.circuits {
		if !l.ready {
			continue
		}
		i := slices.Index(l.legs, in)
		if i >= 0 && circuitStreamID(l.ends[i]) == streamID && l.allowedLocked() {
			lease, side = l, i
			break
		}
	}
	policy, cred := n.policy.Load(), n.cred.Load()
	n.mu.Unlock()
	if lease == nil || !n.ready(policy) || n.reviewing.Load() {
		return
	}
	path := lease.path
	if side == 1 {
		path = slices.Clone(path)
		slices.Reverse(path)
	}
	hop := int(request.Hop)
	pos := slices.Index(path, n.id)
	if hop < pos || hop >= len(path)-1 {
		return
	}
	var response []byte
	var err error
	if pos == hop {
		var signed cms.Object
		signed, err = cms.Encode(policy.cluster.Network(), "circuit-probe", probeChallenge(request, path), cred.cmsSigner, true, pki.MaxDocument)
		if err == nil {
			response, err = signed.Forward(n.o.Auth.ClusterCA)
		}
	} else {
		ctx, cancel := context.WithTimeout(lease.ctx, n.o.DialTimeout)
		defer cancel()
		response, err = lease.probeLeg(ctx, 1-side, request)
	}
	if err != nil {
		return
	}
	n.mu.Lock()
	allowed := n.ready(policy) && n.cred.Load() == cred && !n.reviewing.Load() && lease.allowedLocked() && n.usableLocked(in)
	n.mu.Unlock()
	if allowed {
		_ = protocol.WriteFrame(reply, 0, protocol.Raw(response))
	}
}

func (s *session) verifyCircuitProbe(ctx context.Context, policy *topologyView, request protocol.CircuitProbe, response []byte) (pki.Identity, time.Time, error) {
	record, err := cms.Restore(response, s.n.o.Auth.ClusterCA, nil, nil)
	if err != nil {
		return pki.Identity{}, time.Time{}, err
	}
	body, chain, err := record.Verify(policy.cluster.Network(), "circuit-probe")
	if err != nil {
		return pki.Identity{}, time.Time{}, err
	}
	if !bytes.Equal(body, probeChallenge(request, s.path)) {
		return pki.Identity{}, time.Time{}, ErrPathPolicy
	}
	identity, _, until, err := s.n.authorizeObjectSigner(ctx, policy, chain)
	if err != nil {
		return pki.Identity{}, time.Time{}, err
	}
	if identity.ID != s.path[request.Hop] {
		return pki.Identity{}, time.Time{}, ErrPathPolicy
	}
	return identity, until, nil
}

func (p *IPPort) probeExpiredPacket(tx ipSubmission, hop int) {
	s := tx.session
	n := s.n
	ctx, cancel := context.WithTimeout(s.lease.ctx, n.o.DialTimeout)
	defer cancel()
	if tx.check(ctx, false) != nil {
		return
	}
	request := protocol.CircuitProbe{Hop: uint32(hop), Nonce: make([]byte, probeNonceSize)}
	rand.Read(request.Nonce)
	response, err := s.lease.probeLeg(ctx, 0, request)
	if err != nil {
		return
	}
	policy := n.policy.Load()
	identity, until, err := s.verifyCircuitProbe(ctx, policy, request, response)
	if err != nil {
		return
	}
	src := identity.IPv4
	if tx.source.Is6() {
		src = identity.IPv6
	}
	allowed := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, mode := n.peerPathModesLocked(identity.ID, identity.Addresses)
		return ctx.Err() == nil && n.port == p && n.ready(policy) && !n.reviewing.Load() &&
			time.Now().Before(until) && mode != Blocked && !n.addressConflictLocked(identity) &&
			n.usableLocked(s) && tx.authorizedOn(n, s.localIdentity, s.remoteIdentity) &&
			tx.firewallAllowsLocked(false)
	}
	if !allowed() {
		return
	}
	// The host can withdraw the path or detach this port during its callback.
	if filter := n.o.InboundPolicy; filter != nil && (!filter(identity.ID, src, tx.source) || !allowed()) {
		return
	}
	p.opts.Deliver(identity.ID, tx.timeExceeded(src, hop))
}
