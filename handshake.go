package waysplice

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"
)

type credentialContextKey struct{}

func handshakeUsages(outgoing bool) (local, remote x509.ExtKeyUsage) {
	if outgoing {
		return x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth
	}
	return x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth
}

func (n *Node) tlsConfig(peer PeerID, outgoing bool, c *credentials) *tls.Config {
	cfg := &tls.Config{
		RootCAs: n.roots, ClientCAs: n.roots, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: n.o.Transport.ALPN, CurvePreferences: n.o.Transport.CurvePreferences,
		SessionTicketsDisabled: true,
	}
	if c != nil {
		cfg.Certificates = []tls.Certificate{c.Node}
	}
	if outgoing {
		cfg.NextProtos = cfg.NextProtos[:1:1]
	} else {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if len(hello.SupportedProtos) != 1 || !slices.Contains(cfg.NextProtos, hello.SupportedProtos[0]) {
				return nil, ErrPathPolicy
			}
			if c != nil {
				return cfg, nil
			}
			snapshot, ok := hello.Context().Value(credentialContextKey{}).(*credentials)
			if !ok {
				return nil, ErrPathPolicy
			}
			return n.tlsConfig(peer, false, snapshot), nil
		}
	}
	// The node profile uses an explicit root and public key rather than a DNS name.
	cfg.InsecureSkipVerify = outgoing
	cfg.VerifyConnection = func(st tls.ConnectionState) error {
		if !slices.Contains(cfg.NextProtos, st.NegotiatedProtocol) || !n.ready(n.policy.Load()) {
			return ErrPathPolicy
		}
		if err := CheckCredentialSize(st.PeerCertificates, nil); err != nil {
			return err
		}
		_, usage := handshakeUsages(outgoing)
		ctx, cancel := context.WithTimeout(n.ctx, n.o.DialTimeout)
		defer cancel()
		id, _, err := n.authorizeNode(ctx, st.PeerCertificates, usage, false)
		if err != nil {
			return err
		}
		if id == n.id || peer != (PeerID{}) && peer != id {
			return ErrPathPolicy
		}
		n.mu.Lock()
		blocked := n.peerPathModeLocked(id) == Blocked
		n.mu.Unlock()
		if blocked {
			return ErrPathPolicy
		}
		return nil
	}
	return cfg
}

// writeGrant registers the disclosure under the same lock that commits a policy review.
func (s *session) writeGrant(ctx context.Context, w io.Writer, local *credentials) error {
	n := s.n
	_, usage := handshakeUsages(s.outgoing)
	var done chan struct{}
	for {
		if n.reviewing.Load() {
			return ErrPolicyUpdating
		}
		p := n.policy.Load()
		until, err := n.credentialDeadline(ctx, p, local)
		if err != nil {
			return err
		}
		var remoteEnd time.Time
		identity := s.state.PeerCertificates
		if s.outgoing {
			_, remoteEnd, err = n.authorizeNode(ctx, identity, usage, false)
		} else {
			remoteEnd, err = n.memberDeadline(ctx, p, s.peer, identity, s.remoteGrant, usage)
		}
		if err != nil {
			return err
		}
		until = earlierDeadline(remoteEnd, until)
		n.mu.Lock()
		if n.reviewing.Load() {
			n.mu.Unlock()
			return ErrPolicyUpdating
		}
		if p != n.policy.Load() {
			n.mu.Unlock()
			continue
		}
		now := time.Now()
		allowed := n.cred.Load().coversGrant(local.identity) && now.Before(until) && n.state == running && n.pathAllowedLocked(s)
		if s.outgoing {
			_, configured := p.members[s.peer]
			allowed = allowed && (configured || s.discloseToEndpoint || slices.Contains(n.o.Auth.TrustedEntrypoints, s.peer) || now.Before(n.introductions.byPeer[s.peer].authorizedUntil))
		} else if n.addressConflictLocked(s.remoteIdentity) {
			n.recordObservationLocked(s.observation("address conflict"))
			allowed = false
		}
		if !allowed {
			n.mu.Unlock()
			return ErrPathPolicy
		}
		done = make(chan struct{})
		n.grantWrites[done] = struct{}{}
		n.mu.Unlock()
		break
	}
	defer func() {
		n.mu.Lock()
		delete(n.grantWrites, done)
		close(done)
		n.mu.Unlock()
	}()
	grant := protocol.SessionGrant{
		MaxIpSize: uint32(n.o.MaxIPSize),
		Instance:  n.instance[:],
		ChainDer:  local.Grant[0],
	}
	if len(local.Grant) > 2 {
		grant.ChainDer = slices.Concat(local.Grant[:len(local.Grant)-1]...)
	}
	return protocol.WriteFrame(w, 0, &grant)
}

// Both roles confirm the pinned cluster on this TLS connection before exchanging grants.
// The exporter is a scope check. Only the verified grant establishes membership.
func (s *session) exchangeGrants(ctx context.Context, c io.ReadWriter, local *credentials) error {
	if len(s.state.PeerCertificates) == 0 {
		return ErrPathPolicy
	}
	id, err := pki.NewPeerID(s.state.PeerCertificates[0].PublicKey)
	if err != nil || id == s.n.id || s.peer != (PeerID{}) && s.peer != id {
		return ErrPathPolicy
	}
	s.peer = id
	s.localGrant, s.localNode, s.localIdentity = local.grantChain, local.nodeChain, local.identity
	tags, err := s.state.ExportKeyingMaterial(protocol.ClusterExporterLabel, s.n.clusterFingerprint[:], 64)
	if err != nil {
		return err
	}
	tx, rx := tags[:32], tags[32:]
	if s.outgoing {
		if err = protocol.WriteExact(c, tx); err != nil {
			return err
		}
	} else {
		tx, rx = rx, tx
	}
	var token [32]byte
	if _, err = io.ReadFull(c, token[:]); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(token[:], rx) != 1 {
		return ErrPathPolicy
	}
	if s.outgoing {
		if err := s.writeGrant(ctx, c, local); err != nil {
			return err
		}
	} else if err = protocol.WriteExact(c, tx); err != nil {
		return err
	}
	body, err := protocol.ReadFrame(c, protocol.MaxControlFrame)
	if err != nil {
		return fmt.Errorf("read session grant: %w", err)
	}
	var grant protocol.SessionGrant
	if err := grant.UnmarshalVT(body); err != nil {
		return fmt.Errorf("decode session grant (check peer protocol): %w", err)
	}
	clusterCA := s.n.o.Auth.ClusterCA
	if size := len(grant.ChainDer) + len(clusterCA.Raw); size > maxGrantChain {
		return &SizeError{Object: "grant chain", Actual: size, Limit: maxGrantChain}
	}
	if len(grant.Instance) != len(s.instance) || len(grant.ChainDer) == 0 || grant.MaxIpSize < MinMTU || grant.MaxIpSize > MaxIPPacketSize {
		return errors.New("invalid session grant parameters")
	}
	s.remoteIPLimit = int(grant.MaxIpSize)
	s.instance = InstanceID(grant.Instance)
	if s.instance == (InstanceID{}) {
		return errors.New("missing session instance")
	}
	s.remoteGrant, err = x509.ParseCertificates(grant.ChainDer)
	if err != nil {
		return fmt.Errorf("parse session grant certificates: %w", err)
	}
	if slices.ContainsFunc(s.remoteGrant, clusterCA.Equal) || slices.ContainsFunc(s.state.PeerCertificates, clusterCA.Equal) {
		return errors.New("unexpected cluster CA in session credentials")
	}
	s.remoteGrant = append(s.remoteGrant, clusterCA)
	s.remoteIdentity, err = pki.ReadIdentity(s.remoteGrant[0])
	if err != nil || s.remoteIdentity.ID != id {
		return errors.Join(ErrPathPolicy, err)
	}
	if !s.outgoing {
		return s.writeGrant(ctx, c, local)
	}
	return nil
}
