package waysplice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestAuthorizedPKIXPaths(t *testing.T) {
	f := newFixture(t, "")
	now := time.Now().Truncate(time.Second)
	profile := pki.CAProfile{Subject: pkix.Name{CommonName: "second root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), MaxPathLen: 1}
	rootKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	root, err := pki.CreateRoot(rootKey, profile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	roots.AddCert(f.root.Chain[0])
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	req, err := pki.CreateCSR(key, pkix.Name{CommonName: "intermediate"})
	require.NoError(t, err)
	v4, v6 := f.cluster.MemberPrefixes()
	profile.PermittedIPs = []netip.Prefix{v4, v6}
	profile.Subject = req.Subject
	profile.MaxPathLen = 0
	profile.NotBefore = now.Add(-time.Minute)
	profile.NotAfter = now.Add(10 * time.Minute)
	issuer := pki.Issuer{Chain: []*x509.Certificate{f.ca}, Signer: f.key}
	inter, err := issuer.IssueCA(req, profile, sha256.Sum256(req.RawSubjectPublicKeyInfo))
	require.NoError(t, err)
	templateCA := *inter
	templateCA.ExtraExtensions = inter.Extensions
	altDER, err := x509.CreateCertificate(rand.Reader, &templateCA, root, key.Public(), rootKey)
	require.NoError(t, err)
	alt, err := x509.ParseCertificate(altDER)
	require.NoError(t, err)
	leafKey := labKey(f.ips[0])
	req, err = pki.CreateCSR(leafKey, pkix.Name{})
	require.NoError(t, err)
	enroll := pki.GrantProfile{Name: "host-1", Scope: pki.Scope{Network: "lab"}, IPv4: f.ips[0], IPv6: f.cfg.Members[0].IPv6, PublicKeyHash: sha256.Sum256(req.RawSubjectPublicKeyInfo), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute)}
	leaf, err := (pki.Issuer{Chain: []*x509.Certificate{inter, f.ca}, Signer: key}).IssueGrant(req, enroll)
	require.NoError(t, err)
	chain := []*x509.Certificate{leaf, inter, alt, f.ca}
	paths, err := pki.VerifyGrant(chain, roots, f.cluster, f.cfg.Members[0].ID, now)
	require.NoError(t, err)
	require.Len(t, paths, 1)
	require.True(t, paths[0][2].Equal(f.ca))
	view, err := f.cfg.compile(f.cluster, f.cfg.Members[0].ID)
	require.NoError(t, err)
	n := &Node{id: f.cfg.Members[0].ID, roots: roots}
	cutoff := now.Add(time.Minute)
	accepted := root
	n.o.Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
		require.True(t, c.Local)
		require.Equal(t, leaf.Raw, c.Chain[0].Raw)
		if !accepted.Equal(c.Chain[len(c.Chain)-1]) {
			return time.Time{}, errors.New("root denied")
		}
		return cutoff, nil
	}
	_, err = n.authorizeGrant(t.Context(), view, n.id, chain)
	require.ErrorIs(t, err, ErrPathPolicy)
	accepted = f.root.Chain[0]
	until, err := n.authorizeGrant(t.Context(), view, n.id, chain)
	require.NoError(t, err)
	require.Equal(t, cutoff, until)
	cutoff = now.Add(time.Hour)
	until, err = n.authorizeGrant(t.Context(), view, n.id, chain)
	require.NoError(t, err)
	require.Equal(t, leaf.NotAfter, until)

	// Both issuers are trusted in this cluster and use the same leaf serial.
	template := *leaf
	template.ExtraExtensions = leaf.Extensions
	der, err := x509.CreateCertificate(rand.Reader, &template, f.ca, leafKey.Public(), f.key)
	require.NoError(t, err)
	direct, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Zero(t, leaf.SerialNumber.Cmp(direct.SerialNumber))
	withdrawn := errors.New("issuer and serial withdrawn")
	n.o.Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
		if c.Chain[1].Equal(f.ca) && c.Chain[0].SerialNumber.Cmp(direct.SerialNumber) == 0 {
			return time.Time{}, withdrawn
		}
		return time.Time{}, nil
	}
	_, err = n.authorizeGrant(t.Context(), view, n.id, []*x509.Certificate{direct, f.ca})
	require.ErrorIs(t, err, withdrawn)
	_, err = n.authorizeGrant(t.Context(), view, n.id, chain)
	require.NoError(t, err)
}

func TestCredentialBudget(t *testing.T) {
	f := newFixture(t, "")
	opts := f.opts[0]
	opts.Topology = f.cfg
	set := opts.Auth.Certificates
	node := *set.Node.Leaf
	grant, err := x509.ParseCertificate(set.Grant[0])
	require.NoError(t, err)
	member, err := pki.ReadIdentity(grant)
	require.NoError(t, err)

	grantFrame := protocol.SessionGrant{MaxIpSize: MaxIPPacketSize, Instance: make([]byte, len(InstanceID{})), ChainDer: make([]byte, maxGrantChain)}
	require.Equal(t, protocol.MaxControlFrame, grantFrame.SizeVT())
	for _, delta := range []int{-1, 0, 1} {
		for _, identity := range []bool{false, true} {
			size := protocol.MaxControlFrame + delta
			var nodes, grants []*x509.Certificate
			if identity {
				nodes = []*x509.Certificate{{Raw: make([]byte, size)}}
			} else {
				grants = []*x509.Certificate{{Raw: make([]byte, maxGrantChain+delta-len(f.ca.Raw))}, f.ca}
			}
			err := CheckCredentialSize(nodes, grants)
			if delta > 0 {
				var sizeErr *SizeError
				require.ErrorAs(t, err, &sizeErr)
				require.Equal(t, sizeErr.Limit+1, sizeErr.Actual)
			} else {
				require.NoError(t, err)
			}
		}
	}
	node.CRLDistributionPoints = []string{"https://example.org/" + strings.Repeat("a", 32<<10)}
	nodeDER, err := x509.CreateCertificate(rand.Reader, &node, f.root.Chain[0], node.PublicKey, f.root.Signer)
	require.NoError(t, err)
	grant.ExtraExtensions = append(slices.Clip(grant.Extensions), pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 3}, Value: make([]byte, 32<<10)})
	grantDER, err := x509.CreateCertificate(rand.Reader, grant, f.ca, grant.PublicKey, f.key)
	require.NoError(t, err)
	opts.Auth.Certificates.Node.Certificate = [][]byte{nodeDER}
	opts.Auth.Certificates.Grant = [][]byte{grantDER, f.ca.Raw}
	_, err = prepareCertificates(opts.Auth.Certificates, f.cluster, opts.Auth.RootCA)
	require.NoError(t, err)
	_, err = opts.ValidateDeployment(f.cluster, member)
	require.ErrorIs(t, err, pki.ErrDocumentTooLarge)
}

func TestDeploymentBindsSignedMember(t *testing.T) {
	f := newFixture(t, "tcp", "tcp")
	opts := f.opts[0]
	opts.Topology = f.cfg
	member, err := pki.ReadIdentity(grantLeaf(t, opts.Auth.Certificates))
	require.NoError(t, err)
	member.Groups = append([]string{}, member.Groups...)
	_, err = opts.ValidateDeployment(f.cluster, member)
	require.NoError(t, err)
	for _, change := range []func(*pki.Identity){
		func(m *pki.Identity) { m.Groups = []string{"Extra"} },
		func(m *pki.Identity) { m.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.199")} },
		func(m *pki.Identity) { m.RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} },
	} {
		proposal := member
		change(&proposal)
		_, err = opts.ValidateDeployment(f.cluster, proposal)
		require.ErrorContains(t, err, "do not match member")
	}
	opts.Auth.Certificates.Node = f.opts[1].Auth.Certificates.Node
	_, err = opts.ValidateDeployment(f.cluster, member)
	require.ErrorContains(t, err, "do not match member")
}

func TestClusterCAPlacement(t *testing.T) {
	f := newFixture(t, "")
	f.start()
	n := f.nodes[0]
	opts := f.opts[0]
	opts.Topology = f.cfg
	original := n.cred.Load()
	for _, change := range []func(*LocalCertificates){
		func(c *LocalCertificates) { c.Node.Certificate = append(slices.Clip(c.Node.Certificate), f.ca.Raw) },
		func(c *LocalCertificates) { c.Grant = append(slices.Clip(c.Grant), f.ca.Raw) },
		func(c *LocalCertificates) { c.Grant = append(slices.Clip(c.Grant), f.root.Chain[0].Raw) },
	} {
		bad := opts
		change(&bad.Auth.Certificates)
		_, err := bad.ValidateDeployment(f.cluster, original.identity)
		require.ErrorIs(t, err, ErrPathPolicy)
		require.ErrorIs(t, n.ReloadCertificates(t.Context(), bad.Auth.Certificates), ErrPathPolicy)
		require.Same(t, original, n.cred.Load())
	}
	require.NotEmpty(t, n.localIntroduction(n.policy.Load()).record)
}

func TestAdvertisedEndpointCapacity(t *testing.T) {
	f := newFixture(t, "tcp")
	member := f.cfg.Members[0]
	opts := f.opts[0]
	opts.Topology = f.cfg
	for i := range maxIntroductionEndpoints {
		opts.Transport.AdvertiseEndpoints = append(opts.Transport.AdvertiseEndpoints, Endpoint{"udp", netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i+1))})
	}
	id, err := pki.ReadIdentity(grantLeaf(t, opts.Auth.Certificates))
	require.NoError(t, err)
	for _, certs := range []LocalCertificates{opts.Auth.Certificates, {}} {
		opts.Auth.Certificates = certs
		_, err = opts.ValidateDeployment(f.cluster, id)
		var size *SizeError
		require.ErrorAs(t, err, &size)
		require.Equal(t, maxIntroductionEndpoints+1, size.Actual)
	}
	opts.Transport.AdvertiseEndpoints[0] = member.Endpoints[0]
	_, err = opts.ValidateDeployment(f.cluster, id)
	require.NoError(t, err)
}
