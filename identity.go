package waysplice

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/internal/revocation"
	"gopkg.d7z.net/waysplice/pki"
)

// LocalCertificates contains a leaf-first TLS identity chain and its cluster grant.
// Grant is leaf-first, followed by site issuers and the cluster CA.
type LocalCertificates struct {
	Node  tls.Certificate
	Grant [][]byte
}

type credentials struct {
	LocalCertificates
	cmsSigner             tls.Certificate // Grant leaf and membership evidence for CMS.
	nodeChain, grantChain []*x509.Certificate
	identity              pki.Identity
	until                 time.Time
}

// CertificatePurpose distinguishes authentication from network authorization.
type CertificatePurpose uint8

const (
	NodeIdentity CertificatePurpose = iota + 1
	ClusterGrant
)

// ChainCheck describes one verified candidate path. Certificates are read-only.
type ChainCheck struct {
	Purpose CertificatePurpose
	Member  PeerID
	Local   bool
	Usage   x509.ExtKeyUsage
	Chain   []*x509.Certificate
}

func prepareCertificates(c LocalCertificates, cluster pki.Cluster) (*credentials, error) {
	c.Node.Certificate = cloneBytesList(c.Node.Certificate)
	c.Grant = cloneBytesList(c.Grant)
	cred, err := c.parseChains(cluster)
	if err != nil {
		return nil, err
	}
	if !pki.MatchesKey(c.Node.PrivateKey, cred.Node.Leaf) || !pki.MatchesKey(c.Node.PrivateKey, cred.cmsSigner.Leaf) {
		return nil, errors.New("grant, node and private key must match")
	}
	return cred, nil
}

func (c LocalCertificates) parseChains(cluster pki.Cluster) (*credentials, error) {
	nodes, err := pki.ParseChain(c.Node.Certificate)
	if err != nil {
		return nil, err
	}
	grants, err := pki.ParseChain(c.Grant)
	if err != nil {
		return nil, err
	}
	if err := CheckCredentialSize(nodes, grants); err != nil {
		return nil, err
	}
	if err := cluster.CheckPinnedCA(nodes, grants); err != nil {
		return nil, errors.Join(ErrPathPolicy, err)
	}
	id, err := pki.ReadIdentity(grants[0])
	if err != nil {
		return nil, err
	}
	c.Node = tls.Certificate{
		Certificate: c.Node.Certificate, PrivateKey: c.Node.PrivateKey, Leaf: nodes[0],
		SupportedSignatureAlgorithms: slices.Clone(c.Node.SupportedSignatureAlgorithms),
	}
	signer := tls.Certificate{PrivateKey: c.Node.PrivateKey, Leaf: grants[0], Certificate: slices.Concat(c.Grant, c.Node.Certificate)}
	return &credentials{LocalCertificates: c, cmsSigner: signer, nodeChain: nodes, grantChain: grants, identity: id}, nil
}

// SizeError reports the object, measured size and allowed limit. Sizes are
// in bytes except for the number of advertised endpoints.
type SizeError = limits.Error

// CheckCredentialSize checks the TLS identity and grant chains independently.
// Either chain may be omitted for split issuance. Options.ValidateDeployment
// also checks the complete signed introduction.
func CheckCredentialSize(nodes, grants []*x509.Certificate) error {
	if len(nodes) == 0 && len(grants) == 0 {
		return errors.New("missing credential chain")
	}
	for _, item := range []struct {
		name  string
		chain []*x509.Certificate
		limit int
	}{{"identity chain", nodes, maxControlFrame}, {"grant chain", grants, maxControlFrame - grantHeaderBytes}} {
		size := 0
		for _, cert := range item.chain {
			if cert == nil {
				return errors.New("missing certificate")
			}
			size += len(cert.Raw)
		}
		if size > item.limit {
			return &limits.Error{Object: item.name, Actual: size, Limit: item.limit}
		}
	}
	return nil
}

func cloneBytesList(list [][]byte) [][]byte {
	out := slices.Clone(list)
	for i, b := range out {
		out[i] = bytes.Clone(b)
	}
	return out
}

func (n *Node) authorizeGrant(ctx context.Context, p *topologyView, peer PeerID, chain []*x509.Certificate) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if _, local := p.members[n.id]; !local || peer == (PeerID{}) {
		return time.Time{}, ErrPathPolicy
	}
	paths, err := pki.VerifyGrant(chain, n.roots, p.cluster, peer, time.Now())
	if err != nil {
		return time.Time{}, err
	}
	return n.chainDeadline(ctx, ChainCheck{Purpose: ClusterGrant, Member: peer, Local: peer == n.id, Usage: x509.ExtKeyUsageCodeSigning}, paths)
}

func earlierDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (n *Node) authorizeObjectSigner(ctx context.Context, p *topologyView, chain []*x509.Certificate) (pki.Identity, *x509.Certificate, time.Time, error) {
	identity, nodePaths, grantPaths, err := pki.VerifyObjectSigner(chain, n.o.Auth.RootCA, p.cluster, time.Now())
	if err != nil {
		return pki.Identity{}, nil, time.Time{}, err
	}
	if _, ok := p.members[n.id]; !ok {
		return identity, nil, time.Time{}, ErrPathPolicy
	}
	check := ChainCheck{Member: identity.ID, Local: identity.ID == n.id, Purpose: NodeIdentity, Usage: x509.ExtKeyUsageClientAuth}
	nodeEnd, err := n.chainDeadline(ctx, check, nodePaths)
	if err != nil {
		return identity, nil, time.Time{}, err
	}
	check.Purpose, check.Usage = ClusterGrant, x509.ExtKeyUsageCodeSigning
	grantEnd, err := n.chainDeadline(ctx, check, grantPaths)
	if err != nil {
		return identity, nil, time.Time{}, err
	}
	return identity, nodePaths[0][0], earlierDeadline(nodeEnd, grantEnd), nil
}

// A hook can shorten a PKIX path's lifetime or deny that particular path.
func (n *Node) chainDeadline(ctx context.Context, check ChainCheck, paths [][]*x509.Certificate) (time.Time, error) {
	var best time.Time
	var denied error
	for _, path := range paths {
		end := path[0].NotAfter
		for _, c := range path[1:] {
			end = earlierDeadline(c.NotAfter, end)
		}
		if n.o.Auth.CheckChain != nil {
			check.Chain = path
			limit, err := n.o.Auth.CheckChain(ctx, check)
			if err != nil {
				denied = err
				continue
			}
			if !limit.IsZero() {
				end = earlierDeadline(limit, end)
			}
		}
		if n.revocations != nil && time.Now().Before(end) {
			limit, err := n.revocations.Check(ctx, path)
			if err != nil {
				denied = err
				continue
			}
			if !limit.IsZero() {
				end = earlierDeadline(end, limit)
			}
		}
		if end.After(best) {
			best = end
		}
	}
	if !time.Now().Before(best) {
		return time.Time{}, errors.Join(ErrPathPolicy, denied, ctx.Err())
	}
	return best, ctx.Err()
}

func (n *Node) credentialDeadline(ctx context.Context, p *topologyView, c *credentials) (time.Time, error) {
	if c.identity.ID != n.id || !p.acceptsIdentity(c.identity) {
		return time.Time{}, ErrPathPolicy
	}
	grant, err := n.authorizeGrant(ctx, p, n.id, c.grantChain)
	if err != nil {
		return time.Time{}, err
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		_, end, err := n.authorizeNode(ctx, c.nodeChain, usage, true)
		if err != nil {
			return time.Time{}, err
		}
		grant = earlierDeadline(end, grant)
	}
	return grant, nil
}

func (n *Node) authorizeNode(ctx context.Context, chain []*x509.Certificate, usage x509.ExtKeyUsage, local bool) (PeerID, time.Time, error) {
	id, paths, err := pki.VerifyNode(chain, n.o.Auth.RootCA, usage, time.Now())
	if err != nil {
		return PeerID{}, time.Time{}, err
	}
	end, err := n.chainDeadline(ctx, ChainCheck{Purpose: NodeIdentity, Member: id, Usage: usage, Local: local}, paths)
	return id, end, err
}

// memberDeadline verifies the node certificate and grant used by one side of a session.
func (n *Node) memberDeadline(ctx context.Context, p *topologyView, peer PeerID, node, grant []*x509.Certificate, usage x509.ExtKeyUsage) (time.Time, error) {
	id, nodeEnd, err := n.authorizeNode(ctx, node, usage, peer == n.id)
	if err != nil || id != peer {
		return time.Time{}, errors.Join(ErrPathPolicy, err)
	}
	grantEnd, err := n.authorizeGrant(ctx, p, peer, grant)
	if err != nil {
		return time.Time{}, err
	}
	return earlierDeadline(nodeEnd, grantEnd), nil
}

// authorizationDeadline uses the credentials actually presented by both sides.
func (s *session) authorizationDeadline(ctx context.Context, p *topologyView) (time.Time, error) {
	if !p.acceptsIdentity(s.localIdentity) {
		return time.Time{}, ErrPathPolicy
	}
	local, remote := handshakeUsages(s.outgoing)
	localEnd, err := s.n.memberDeadline(ctx, p, s.n.id, s.localNode, s.localGrant, local)
	if err != nil {
		return time.Time{}, err
	}
	remoteEnd, err := s.n.memberDeadline(ctx, p, s.peer, s.state.PeerCertificates, s.remoteGrant, remote)
	if err != nil {
		return time.Time{}, err
	}
	return earlierDeadline(localEnd, remoteEnd), nil
}

func (n *Node) validateCredentialStructure(view *topologyView, c *credentials) error {
	if c.identity.ID != n.id || !view.acceptsIdentity(c.identity) {
		return ErrPathPolicy
	}
	for i, chain := range [][]*x509.Certificate{c.nodeChain, c.grantChain} {
		at := n.o.Auth.RootCA.NotBefore
		for _, cert := range chain {
			if cert.NotBefore.After(at) {
				at = cert.NotBefore
			}
		}
		if i == 0 {
			for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
				if _, _, err := pki.VerifyNode(chain, n.o.Auth.RootCA, usage, at); err != nil {
					return err
				}
			}
		} else if _, err := pki.VerifyGrant(chain, n.roots, view.cluster, n.id, at); err != nil {
			return err
		}
	}
	return nil
}

// A session may keep its original, narrower grant after a local expansion.
func (c *credentials) coversGrant(old pki.Identity) bool {
	for _, group := range old.Groups {
		if !slices.Contains(c.identity.Groups, group) {
			return false
		}
	}
	for _, prefix := range old.RoutedPrefixes {
		if !c.identity.AllowsRoute(prefix) {
			return false
		}
	}
	for _, ip := range old.AnycastIPs {
		if !slices.Contains(c.identity.AnycastIPs, ip) {
			return false
		}
	}
	return true
}

// ReloadCertificates verifies and atomically installs a complete credential set
// for the same member. An error leaves the current set in place. New handshakes
// and signatures use the new credentials. Paths reports the certificates
// actually used by established sessions.
func (n *Node) ReloadCertificates(ctx context.Context, in LocalCertificates) error {
	c, err := prepareCertificates(in, n.Cluster())
	if err != nil {
		return err
	}
	if c.identity.Addresses != n.Addresses() {
		return ErrPathPolicy
	}
	return n.updatePolicy(ctx, nil, c)
}

func (n *Node) memberOf(p *topologyView) bool {
	if p == nil || p != n.policy.Load() {
		return false
	}
	_, ok := p.members[n.id]
	return ok
}

func (n *Node) ready(p *topologyView) bool {
	return n.memberOf(p) && time.Now().Before(n.cred.Load().until)
}

// RevocationStatus describes an issuer CRL or a certificate's OCSP response.
type RevocationStatus = revocation.Status

// RevocationStatus returns the current evidence and pending requests.
func (n *Node) RevocationStatus() []RevocationStatus { return n.revocations.Status() }

func (n *Node) monitorRevocation() {
	delay := n.revocations.NextReview(n.ready(n.policy.Load()))
	if n.cred.Load().until.IsZero() {
		delay = 0
	}
	wake := time.Now().Add(delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
		case <-n.revocations.Changed:
		case <-n.revocations.Schedule:
			delay = n.revocations.NextReview(n.ready(n.policy.Load()))
			if next := time.Now().Add(delay); next.Before(wake) {
				timer.Reset(delay)
				wake = next
			}
			continue
		}
		if n.cred.Load().until.IsZero() || n.revocations.Active() {
			_ = n.updatePolicy(n.ctx, nil, nil)
		}
		delay = n.revocations.NextReview(n.ready(n.policy.Load()))
		wake = time.Now().Add(delay)
		timer.Reset(delay)
	}
}
