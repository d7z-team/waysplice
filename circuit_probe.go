package waysplice

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/yamux"
)

// The stream number is scoped to the authenticated direct session. Each relay
// replaces it with the stream number of the other leg of that same lease.
const circuitProbeSize = 8 + 1 + 16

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
func probeChallenge(request []byte, path []PeerID) []byte {
	body := make([]byte, 0, circuitProbeSize-8+len(path)*len(PeerID{}))
	body = append(body, request[8:]...)
	for _, id := range path {
		body = append(body, id[:]...)
	}
	return body
}

func (l *circuitLease) probeLeg(ctx context.Context, leg int, request []byte) ([]byte, error) {
	binary.BigEndian.PutUint64(request, circuitStreamID(l.ends[leg]))
	return l.legs[leg].request(ctx, opCircuitProbe, request, pki.MaxDocument)
}

func (n *Node) handleCircuitProbe(in *session, reply net.Conn, request []byte) {
	if len(request) != circuitProbeSize || request[8] == 0 || request[8] > maxCircuitNodes-2 || !n.circuitProbeRate.Allow() {
		return
	}
	select {
	case n.circuitProbeSlots <- struct{}{}:
		defer func() { <-n.circuitProbeSlots }()
	default:
		return
	}
	streamID := binary.BigEndian.Uint64(request)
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
	hop := int(request[8])
	pos := slices.Index(path, n.id)
	if hop < pos || hop >= len(path)-1 {
		return
	}
	var response []byte
	var err error
	if pos == hop {
		response, err = pki.SignObject(policy.cluster.Network(), "circuit-probe", probeChallenge(request, path), cred.cmsSigner)
		if err == nil {
			response, err = cms.Forward(response, n.o.Auth.ClusterCA)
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
		_ = writeFrame(reply, response)
	}
}

func (s *session) verifyCircuitProbe(ctx context.Context, policy *topologyView, request, response []byte) (pki.Identity, time.Time, error) {
	record, err := cms.Restore(response, s.n.o.Auth.ClusterCA, nil, nil)
	if err != nil {
		return pki.Identity{}, time.Time{}, err
	}
	body, chain, err := pki.VerifyObjectSignature(record, policy.cluster.Network(), "circuit-probe")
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
	if identity.ID != s.path[request[8]] {
		return pki.Identity{}, time.Time{}, ErrPathPolicy
	}
	return identity, until, nil
}

func (p *IPPort) probeExpiredPacket(s *session, packet *outboundPacket, hop int) {
	n := s.n
	ctx, cancel := context.WithTimeout(s.lease.ctx, n.o.DialTimeout)
	defer cancel()
	if s.checkIPSubmission(ctx, packet, false) != nil {
		return
	}
	var request [circuitProbeSize]byte
	request[8] = byte(hop)
	rand.Read(request[9:])
	response, err := s.lease.probeLeg(ctx, 0, request[:])
	if err != nil {
		return
	}
	policy := n.policy.Load()
	identity, until, err := s.verifyCircuitProbe(ctx, policy, request[:], response)
	if err != nil {
		return
	}
	src := identity.IPv4
	if packet.source.Is6() {
		src = identity.IPv6
	}
	allowed := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		_, mode := n.peerPathModesLocked(identity.ID, identity.Addresses)
		return ctx.Err() == nil && n.port == p && n.ready(policy) && !n.reviewing.Load() &&
			time.Now().Before(until) && mode != Blocked && !n.addressConflictLocked(identity) &&
			n.usableLocked(s) && packet.authorizedOn(n, s.localIdentity, s.remoteIdentity) &&
			s.firewallAllowsLocked(packet.innerPacket, packet.payload(), false, false)
	}
	if !allowed() {
		return
	}
	// The host can withdraw the path or detach this port during its callback.
	if filter := n.o.InboundPolicy; filter != nil && (!filter(identity.ID, src, packet.source) || !allowed()) {
		return
	}
	p.opts.Deliver(identity.ID, packet.timeExceeded(src, hop))
}
