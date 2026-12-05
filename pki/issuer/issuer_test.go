package issuer

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"

	"github.com/stretchr/testify/require"
)

func rootIssuer(t *testing.T) pki.Issuer {
	t.Helper()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, MaxPathLen: 2, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)})
	require.NoError(t, err)
	return pki.Issuer{Chain: []*x509.Certificate{root}, Signer: key}
}

func newTestStore(t *testing.T, opts Options) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, Initialize(t.Context(), dir, opts, Inventory{}))
	s, err := Open(t.Context(), dir, opts)
	require.NoError(t, err)
	_, err = s.CRL(t.Context(), false)
	require.NoError(t, err)
	return s
}

func registeredNode(t *testing.T, s *Store) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	data, err := s.IssueNode(t.Context(), csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), pki.NodeProfile{NotBefore: now.Add(-8 * time.Hour), NotAfter: now.Add(time.Hour)})
	require.NoError(t, err)
	chain, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	return chain[0], key
}

func requestFor(t *testing.T, s *Store, c *x509.Certificate, key crypto.Signer) renewal.Request {
	t.Helper()
	req, err := renewal.NewRequest(key, s.authority.Chain[0].Raw, c.Raw)
	require.NoError(t, err)
	return req
}

func TestRenewalOverlapAndExplicitRevocation(t *testing.T) {
	s := newTestStore(t, Options{Authority: rootIssuer(t)})
	old, key := registeredNode(t, s)
	req := requestFor(t, s, old, key)
	response, err := s.Renew(t.Context(), req)
	require.NoError(t, err)
	next, err := x509.ParseCertificate(response.Chain[0])
	require.NoError(t, err)
	require.Equal(t, old.Extensions, next.Extensions)
	require.True(t, next.NotAfter.After(old.NotAfter))
	repeated, err := s.Renew(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, response, repeated)
	_, err = s.CRL(t.Context(), true)
	require.NoError(t, err)
	require.Empty(t, s.list.RevokedCertificateEntries)
	_, err = s.Revoke(t.Context(), Revocation{Serial: old.SerialNumber, Reason: 4})
	require.NoError(t, err)
	require.True(t, s.revoked(old))
	require.False(t, s.revoked(next))
	_, err = s.Renew(t.Context(), req)
	require.NoError(t, err, "retrieving an existing successor creates no authority")
	_, err = s.Revoke(t.Context(), Revocation{Serial: old.SerialNumber, Successors: true, Reason: 1})
	require.NoError(t, err)
	require.True(t, s.revoked(next))
	_, err = s.Renew(t.Context(), req)
	require.ErrorIs(t, err, ErrDenied)
}

func TestKeyBlockImportAndRebind(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	old, key := registeredNode(t, s)
	peer, err := pki.NewPeerID(key.Public())
	require.NoError(t, err)
	_, err = s.Revoke(t.Context(), Revocation{Peer: &peer, Reason: 1})
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	_, err = s.IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)})
	require.ErrorIs(t, err, ErrDenied)
	inventory, err := s.Export(t.Context())
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "import")
	require.NoError(t, Initialize(t.Context(), dir, Options{Authority: ca}, inventory))
	imported, err := Open(t.Context(), dir, Options{Authority: ca})
	require.NoError(t, err)
	require.True(t, imported.blocked[peer])
	require.True(t, imported.revoked(old))
	require.NoError(t, imported.Unblock(t.Context(), peer))
	require.True(t, imported.revoked(old))
	data, err := imported.IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)})
	require.NoError(t, err)
	require.NotEmpty(t, data)
	_, err = imported.IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: time.Now().Add(-10 * time.Hour), NotAfter: time.Now().Add(-9 * time.Hour)})
	require.NoError(t, err)
	renewedRoot, err := pki.CreateRoot(ca.Signer, pki.CAProfile{Subject: ca.Chain[0].Subject, MaxPathLen: 2, NotBefore: time.Now().UTC().Truncate(time.Second), NotAfter: ca.Chain[0].NotAfter.Add(time.Hour)})
	require.NoError(t, err)
	require.NoError(t, imported.Rebind(t.Context(), []*x509.Certificate{renewedRoot}))
	reopened, err := Open(t.Context(), dir, Options{Authority: ca})
	require.NoError(t, err)
	require.Equal(t, renewedRoot.Raw, reopened.authority.Chain[0].Raw)
	require.True(t, reopened.revoked(old))
	complete, err := reopened.Export(t.Context())
	require.NoError(t, err)
	copiedDir := filepath.Join(t.TempDir(), "rebound-copy")
	reboundOpts := Options{Authority: pki.Issuer{Chain: []*x509.Certificate{renewedRoot}, Signer: ca.Signer}}
	require.NoError(t, Initialize(t.Context(), copiedDir, reboundOpts, complete))
	copied, err := Open(t.Context(), copiedDir, reboundOpts)
	require.NoError(t, err)
	require.Len(t, copied.certificates, len(reopened.certificates))
	require.True(t, copied.revoked(old))
	require.Error(t, reopened.Rebind(t.Context(), rootIssuer(t).Chain))
}

func TestOfflineGrantBeforeIdentityAndAddressOwnership(t *testing.T) {
	root := rootIssuer(t)
	root.CRLURLs = []string{"https://127.0.0.1:1/not-online"}
	rs := newTestStore(t, Options{Authority: root})
	clusterKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(clusterKey, pkix.Name{})
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	caData, err := rs.IssueCA(t.Context(), csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), pki.CAProfile{Subject: pkix.Name{CommonName: "cluster"}, NotBefore: root.Chain[0].NotBefore, NotAfter: now.Add(24 * time.Hour), Scope: &pki.Scope{Network: "demo", Cluster: true}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}})
	require.NoError(t, err)
	chain, err := pki.ParseCertificatesPEM(caData)
	require.NoError(t, err)
	chain = append(chain, root.Chain[0])
	cs := newTestStore(t, Options{Authority: pki.Issuer{Chain: chain, Signer: clusterKey, CRLURLs: root.CRLURLs}})
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err = pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	profile := pki.GrantProfile{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1"), Scope: pki.Scope{Network: "demo"}, PublicKeyHash: sha256.Sum256(csr.RawSubjectPublicKeyInfo), NotBefore: now.Add(-8 * time.Hour), NotAfter: now.Add(time.Hour)}
	data, err := cs.IssueGrant(t.Context(), csr, profile)
	require.NoError(t, err)
	grant, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	_, err = cs.Renew(t.Context(), requestFor(t, cs, grant[0], key))
	require.NoError(t, err, "no identity certificate or online CA required")
	_, err = rs.IssueNode(t.Context(), csr, profile.PublicKeyHash, pki.NodeProfile{NotBefore: now, NotAfter: now.Add(time.Hour)})
	require.NoError(t, err)
	other, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	otherCSR, err := pki.CreateCSR(other, pkix.Name{})
	require.NoError(t, err)
	profile.PublicKeyHash = sha256.Sum256(otherCSR.RawSubjectPublicKeyInfo)
	_, err = cs.IssueGrant(t.Context(), otherCSR, profile)
	require.ErrorContains(t, err, "allocated")
}

func TestChaosRenewalCommitRecoveryAndRevocation(t *testing.T) {
	for _, boundary := range []string{"intent", "result", "commit"} {
		t.Run(boundary, func(t *testing.T) {
			ca := rootIssuer(t)
			s := newTestStore(t, Options{Authority: ca})
			old, key := registeredNode(t, s)
			req := requestFor(t, s, old, key)
			s.fault = func(at string) error {
				if at == boundary {
					return errors.New("simulated process loss")
				}
				return nil
			}
			_, err := s.Renew(t.Context(), req)
			require.Error(t, err)
			recovered, err := Open(t.Context(), s.dir, Options{Authority: ca})
			require.NoError(t, err)
			response, err := recovered.Renew(t.Context(), req)
			require.NoError(t, err)
			second, err := Open(t.Context(), s.dir, Options{Authority: ca})
			require.NoError(t, err)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					got, e := second.Renew(t.Context(), req)
					if e == nil {
						require.Equal(t, response, got)
					} else {
						require.ErrorIs(t, e, ErrDenied)
					}
				})
			}
			wg.Go(func() {
				_, e := recovered.Revoke(t.Context(), Revocation{Serial: old.SerialNumber, Successors: true, Reason: 1})
				require.NoError(t, e)
			})
			wg.Wait()
			_, err = second.CRL(t.Context(), false)
			require.NoError(t, err)
			require.Len(t, second.successors, 1)
			next, err := x509.ParseCertificate(response.Chain[0])
			require.NoError(t, err)
			require.True(t, second.revoked(next))
		})
	}
}

func TestExpiredTargetCanRetrieveCommittedResult(t *testing.T) {
	s := newTestStore(t, Options{Authority: rootIssuer(t)})
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	peer := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	now := time.Now().UTC().Truncate(time.Second)
	data, err := s.IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)})
	require.NoError(t, err)
	chain, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	old := chain[0]
	req := requestFor(t, s, old, key)
	_, err = s.Renew(t.Context(), req)
	require.ErrorIs(t, err, ErrExpired)
	next, err := s.authority.IssueNode(csr, peer, now.Add(-90*time.Minute), now.Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, s.withState(t.Context(), func() error {
		return s.mutate(t.Context(), "renew", false, func(r *record) error { r.Certificate = next.Raw; r.Predecessor = old.Raw; return nil })
	}))
	response, err := s.Renew(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, next.Raw, response.Chain[0])
}

func TestExpiredPublicationDoesNotLimitLocalAuthority(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	eligible, key := registeredNode(t, s)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	data, err := s.IssueNode(t.Context(), csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), pki.NodeProfile{NotBefore: now.Add(-12 * time.Hour), NotAfter: now.Add(-10 * time.Hour)})
	require.NoError(t, err)
	old, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	entry := x509.RevocationListEntry{SerialNumber: old[0].SerialNumber, RevocationTime: now.Add(-11 * time.Hour), ReasonCode: 1}
	expired, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(7), ThisUpdate: now.Add(-3 * time.Hour), NextUpdate: now.Add(-time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{entry}}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	inventory, err := s.Export(t.Context())
	require.NoError(t, err)
	inventory.CRL = expired
	inventory.Withdrawals = []x509.RevocationListEntry{entry}
	dir := filepath.Join(t.TempDir(), "import")
	require.NoError(t, Initialize(t.Context(), dir, Options{Authority: ca}, inventory))
	restored, err := Open(t.Context(), dir, Options{Authority: ca})
	require.NoError(t, err)
	_, err = restored.Renew(t.Context(), requestFor(t, restored, eligible, key))
	require.NoError(t, err)
	require.True(t, restored.list.NextUpdate.Before(now), "renewal must not depend on refreshing its publication")
	_, err = restored.CRL(t.Context(), false)
	require.NoError(t, err)
	require.Equal(t, "8", restored.list.Number.String())
	require.Empty(t, restored.list.RevokedCertificateEntries)
	require.True(t, restored.revoked(old[0]))
	exported, err := restored.Export(t.Context())
	require.NoError(t, err)
	require.Len(t, exported.Withdrawals, 1)
	nextDir := filepath.Join(t.TempDir(), "again")
	require.NoError(t, Initialize(t.Context(), nextDir, Options{Authority: ca}, exported))
	again, err := Open(t.Context(), nextDir, Options{Authority: ca})
	require.NoError(t, err)
	require.True(t, again.revoked(old[0]))
}

func TestInvalidAuthorityInputs(t *testing.T) {
	for _, chain := range [][]*x509.Certificate{nil, {nil}} {
		opts := Options{Authority: pki.Issuer{Chain: chain}}
		_, err := Open(t.Context(), t.TempDir(), opts)
		require.Error(t, err)
		require.Error(t, Initialize(t.Context(), t.TempDir(), opts, Inventory{}))
		_, err = ReadStatus(t.Context(), t.TempDir(), chain)
		require.Error(t, err)
	}
}

func TestExportedInventoryOwnsWithdrawalData(t *testing.T) {
	s := newTestStore(t, Options{Authority: rootIssuer(t)})
	cert, _ := registeredNode(t, s)
	_, err := s.Revoke(t.Context(), Revocation{Serial: cert.SerialNumber, Reason: 1})
	require.NoError(t, err)
	inventory, err := s.Export(t.Context())
	require.NoError(t, err)
	require.Len(t, inventory.Withdrawals, 1)
	inventory.Withdrawals[0].SerialNumber.SetInt64(999)
	der, err := s.CRL(t.Context(), true)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Equal(t, cert.SerialNumber, list.RevokedCertificateEntries[0].SerialNumber)
}
