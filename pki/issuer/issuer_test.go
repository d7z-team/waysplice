package issuer

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T, opts Options) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	opts.RetireDelay = time.Nanosecond
	require.NoError(t, Initialize(t.Context(), dir, opts, true, nil))
	s, err := Open(t.Context(), dir, opts)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	_, err = s.CRL(t.Context(), false)
	require.NoError(t, err)
	return s
}

func rootIssuer(t *testing.T) pki.Issuer {
	t.Helper()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, MaxPathLen: 2, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)})
	require.NoError(t, err)
	return pki.Issuer{Chain: []*x509.Certificate{root}, Signer: key}
}

func oldNode(t *testing.T, ca pki.Issuer) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	c, err := ca.IssueNode(csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), now.Add(-8*time.Hour), now.Add(time.Hour))
	require.NoError(t, err)
	return c, key
}

func proof(t *testing.T, s *Store, action, role string, key crypto.Signer, node, target []*x509.Certificate) pkihttp.Request {
	t.Helper()
	domain := s.root()
	if role == pkihttp.Grant {
		domain = s.authority.Chain[len(s.authority.Chain)-2]
	}
	b := pkihttp.Binding{Action: action, Role: role, Challenge: "test", Issuer: pkihttp.Digest(s.authority.Chain[0].Raw), Authority: pkihttp.Digest(domain.Raw), Node: pkihttp.Digest(node[0].Raw), Target: pkihttp.Digest(target[0].Raw)}
	csr, err := b.Sign(key)
	require.NoError(t, err)
	r := pkihttp.Request{CSR: csr}
	for _, c := range node {
		r.Node = append(r.Node, c.Raw)
	}
	for _, c := range target {
		r.Target = append(r.Target, c.Raw)
	}
	return r
}

func TestRenewalConfirmationAndWithdrawal(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	old, key := oldNode(t, ca)
	node := []*x509.Certificate{old}
	request := proof(t, s, "renew", pkihttp.Identity, key, node, node)
	data, err := s.renew(t.Context(), request, pkihttp.Identity)
	require.NoError(t, err)
	next, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	require.Equal(t, old.Extensions, next[0].Extensions)
	require.True(t, next[0].NotAfter.After(old.NotAfter))
	repeated, err := s.renew(t.Context(), request, pkihttp.Identity)
	require.NoError(t, err)
	require.Equal(t, data, repeated)
	_, err = s.CRL(t.Context(), false)
	require.NoError(t, err)
	require.False(t, s.revoked(old))
	_, err = s.renew(t.Context(), proof(t, s, "renew", pkihttp.Identity, key, next, next), pkihttp.Identity)
	require.Error(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	_, err = s.Issue(t.Context(), IssueRequest{Role: pkihttp.Identity, CSR: csr, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Replace: next[0], Profile: pki.CAProfile{NotBefore: time.Now(), NotAfter: time.Now().Add(2 * time.Hour)}})
	require.ErrorIs(t, err, ErrUnconfirmed)
	confirm := proof(t, s, "confirm", pkihttp.Identity, key, next, next)
	require.NoError(t, s.confirm(t.Context(), confirm, pkihttp.Identity))
	count := s.head.Sequence
	require.NoError(t, s.confirm(t.Context(), confirm, pkihttp.Identity))
	require.Equal(t, count, s.head.Sequence)
	reopened, err := Open(t.Context(), s.dir, Options{Authority: ca})
	require.NoError(t, err)
	defer reopened.Close()
	require.NoError(t, reopened.confirm(t.Context(), confirm, pkihttp.Identity))
	_, err = reopened.CRL(t.Context(), false)
	require.NoError(t, err)
	_, err = s.CRL(t.Context(), false)
	require.NoError(t, err)
	require.True(t, s.revoked(old))
	require.False(t, s.revoked(next[0]))
	require.Equal(t, 4, s.list.RevokedCertificateEntries[0].ReasonCode)
	_, err = s.renew(t.Context(), request, pkihttp.Identity)
	require.ErrorIs(t, err, ErrDenied)
	data, err = s.renew(t.Context(), proof(t, s, "renew", pkihttp.Identity, key, next, next), pkihttp.Identity)
	require.NoError(t, err)
	current, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	require.Equal(t, next[0].Raw, current[0].Raw)
	_, err = s.Revoke(t.Context(), old.SerialNumber, 1)
	require.NoError(t, err)
	require.True(t, s.revoked(next[0]), "revoking an old generation must also revoke its successor")
	require.ErrorIs(t, s.confirm(t.Context(), confirm, pkihttp.Identity), ErrDenied)
}

func TestChaosCommitRecoveryAndConcurrentWriters(t *testing.T) {
	for _, boundary := range []string{"intent", "result", "commit"} {
		t.Run(boundary, func(t *testing.T) {
			ca := rootIssuer(t)
			s := newTestStore(t, Options{Authority: ca})
			old, key := oldNode(t, ca)
			req := proof(t, s, "renew", pkihttp.Identity, key, []*x509.Certificate{old}, []*x509.Certificate{old})
			s.fault = func(at string) error {
				if at == boundary {
					return errors.New("simulated process loss")
				}
				return nil
			}
			_, err := s.renew(t.Context(), req, pkihttp.Identity)
			require.Error(t, err)
			reopened, err := Open(t.Context(), s.dir, Options{Authority: ca})
			require.NoError(t, err)
			defer reopened.Close()
			data, err := reopened.renew(t.Context(), req, pkihttp.Identity)
			require.NoError(t, err)
			next, err := pki.ParseCertificatesPEM(data)
			require.NoError(t, err)
			require.Len(t, reopened.successors, 1)
			if boundary != "intent" {
				require.Equal(t, pkihttp.Fingerprint(next[0].Raw), reopened.records[2].Certificate)
			}
			s.fault = nil
			second, err := Open(t.Context(), s.dir, Options{Authority: ca})
			require.NoError(t, err)
			defer second.Close()
			var wg sync.WaitGroup
			for i := 0; i < 12; i++ {
				wg.Go(func() {
					b, e := second.renew(t.Context(), req, pkihttp.Identity)
					if e != nil {
						require.ErrorIs(t, e, ErrDenied)
					} else {
						require.Equal(t, data, b)
					}
				})
			}
			wg.Go(func() { _, e := reopened.Revoke(t.Context(), old.SerialNumber, 1); require.NoError(t, e) })
			wg.Wait()
			_, err = second.CRL(t.Context(), false)
			require.NoError(t, err)
			require.True(t, second.revoked(old))
			require.True(t, second.revoked(next[0]))
		})
	}
}

func TestCRLBaselineReservationAndIntegrity(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	baseline := append([]byte(nil), s.list.Raw...)
	number := new(big.Int).Set(s.list.Number)
	s.fault = func(at string) error {
		if at == "intent" {
			return errors.New("crash before CRL signature")
		}
		return nil
	}
	_, err := s.Revoke(t.Context(), big.NewInt(42), 0)
	require.Error(t, err)
	next, err := Open(t.Context(), s.dir, Options{Authority: ca})
	require.NoError(t, err)
	defer next.Close()
	_, err = next.Revoke(t.Context(), big.NewInt(42), 0)
	require.NoError(t, err)
	require.Equal(t, int64(2), new(big.Int).Sub(next.list.Number, number).Int64())
	require.Len(t, next.list.RevokedCertificateEntries, 1)
	freshDir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, Initialize(t.Context(), freshDir, Options{Authority: ca}, false, baseline))
	restored, err := Open(t.Context(), freshDir, Options{Authority: ca})
	require.NoError(t, err)
	defer restored.Close()
	_, err = restored.Revoke(t.Context(), big.NewInt(43), 0)
	require.NoError(t, err)
	require.Positive(t, restored.list.Number.Cmp(number))
	expired, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(20), ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(77), RevocationTime: time.Now().Add(-2 * time.Hour)}}}, ca.Chain[0], ca.Signer)
	require.NoError(t, err)
	importedDir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, Initialize(t.Context(), importedDir, Options{Authority: ca}, false, expired))
	imported, err := Open(t.Context(), importedDir, Options{Authority: ca})
	require.NoError(t, err)
	defer imported.Close()
	_, err = imported.CRL(t.Context(), false)
	require.NoError(t, err)
	require.Equal(t, "21", imported.list.Number.String())
	require.Len(t, imported.list.RevokedCertificateEntries, 1)
	require.True(t, time.Now().Before(imported.list.NextUpdate))

	other := rootIssuer(t)
	_, err = Open(t.Context(), s.dir, Options{Authority: other})
	require.Error(t, err)
	require.NoError(t, os.Remove(filepath.Join(s.dir, recordName(1))))
	_, err = Open(t.Context(), s.dir, Options{Authority: ca})
	require.Error(t, err)
}

func TestHTTPProofReplayAndCache(t *testing.T) {
	ca := rootIssuer(t)
	s := newTestStore(t, Options{Authority: ca})
	old, key := oldNode(t, ca)
	server := httptest.NewTLSServer(s.Handler())
	defer server.Close()
	node := []*x509.Certificate{old}
	req := proof(t, s, "renew", pkihttp.Identity, key, node, node)
	_, b, err := req.Verify("renew", pkihttp.Identity)
	require.NoError(t, err)
	challenge, err := server.Client().Post(server.URL+"/v1/challenge", "application/json", nil)
	require.NoError(t, err)
	var token string
	require.NoError(t, json.NewDecoder(challenge.Body).Decode(&token))
	require.NoError(t, challenge.Body.Close())
	b.Challenge = token
	req.CSR, err = b.Sign(key)
	require.NoError(t, err)
	payload, err := json.Marshal(req)
	require.NoError(t, err)
	for _, code := range []int{http.StatusOK, http.StatusForbidden} {
		response, e := server.Client().Post(server.URL+"/v1/renew/identity", "application/json", bytes.NewReader(payload))
		require.NoError(t, e)
		require.NoError(t, response.Body.Close())
		require.Equal(t, code, response.StatusCode)
	}

	identity := tlsIdentity(old, key)
	data, _, err := pkihttp.Exchange(t.Context(), server.Client(), []string{server.URL}, b, identity, identity.Certificate)
	require.NoError(t, err)
	next, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	// A lost response is retrieved without creating a second successor.
	retry, _, err := pkihttp.Exchange(t.Context(), server.Client(), []string{server.URL}, b, identity, identity.Certificate)
	require.NoError(t, err)
	require.Equal(t, data, retry)
	b.Action = "confirm"
	_, _, err = pkihttp.Exchange(t.Context(), server.Client(), []string{server.URL}, b, tlsIdentity(next[0], key), [][]byte{next[0].Raw})
	require.NoError(t, err)
	exported, err := s.CRL(t.Context(), false)
	require.NoError(t, err)
	exported[0] ^= 0xff
	var hits atomic.Int32
	handler := s.Handler()
	counter := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); handler.ServeHTTP(w, r) }))
	defer counter.Close()
	url := pkihttp.CRLURL(counter.URL, pkihttp.Fingerprint(ca.Chain[0].Raw))
	der, cache, err := pkihttp.DownloadCRL(t.Context(), counter.Client(), url, pkihttp.CRLCache{}, time.Time{})
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	cached, _, err := pkihttp.DownloadCRL(t.Context(), counter.Client(), url, cache, list.NextUpdate)
	require.NoError(t, err)
	require.Nil(t, cached)
	require.EqualValues(t, 1, hits.Load())
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, err)
	request.Header.Set("If-None-Match", `"`+pkihttp.Fingerprint(der)+`"`)
	response, err := counter.Client().Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusNotModified, response.StatusCode)
}

func TestDelegatedGrantProofs(t *testing.T) {
	root := rootIssuer(t)
	handlers := map[string]http.Handler{}
	stores := map[string]*Store{}
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h := handlers[r.URL.Path]
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	makeStore := func(ca pki.Issuer) *Store {
		id := pkihttp.Fingerprint(ca.Chain[0].Raw)
		if existing := stores[id]; existing != nil {
			return existing
		}
		store := newTestStore(t, Options{Authority: ca, Client: server.Client()})
		stores[id] = store
		handlers["/v1/crls/"+pkihttp.Fingerprint(ca.Chain[0].Raw)] = store.Handler()
		return store
	}
	makeStore(root)
	root.CRLURLs = []string{pkihttp.CRLURL(server.URL, pkihttp.Fingerprint(root.Chain[0].Raw))}
	issueCA := func(parent pki.Issuer, profile pki.CAProfile) pki.Issuer {
		t.Helper()
		key, err := pki.GenerateKey("ed25519")
		require.NoError(t, err)
		csr, err := pki.CreateCSR(key, pkix.Name{})
		require.NoError(t, err)
		profile.Subject = pkix.Name{CommonName: "issuer"}
		profile.NotBefore = time.Now().Add(-12 * time.Hour)
		profile.NotAfter = time.Now().Add(24 * time.Hour)
		c, err := parent.IssueCA(csr, profile, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
		require.NoError(t, err)
		ca := pki.Issuer{Chain: append([]*x509.Certificate{c}, parent.Chain...), Signer: key, CRLURLs: []string{pkihttp.CRLURL(server.URL, pkihttp.Fingerprint(c.Raw))}}
		makeStore(ca)
		return ca
	}
	identityCA := issueCA(root, pki.CAProfile{})
	cluster := issueCA(root, pki.CAProfile{MaxPathLen: 1, Scope: &pki.Scope{Network: "test", Cluster: true, RoutedPrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}})
	site := issueCA(cluster, pki.CAProfile{Scope: &pki.Scope{Network: "test"}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/25"), netip.MustParsePrefix("fd13::/65")}})
	s := makeStore(site)
	node, key := oldNode(t, identityCA)
	nodeChain := append([]*x509.Certificate{node}, identityCA.Chain...)
	identityStore := stores[pkihttp.Fingerprint(identityCA.Chain[0].Raw)]
	identityPEM, err := identityStore.renew(t.Context(), proof(t, identityStore, "renew", pkihttp.Identity, key, nodeChain, nodeChain), pkihttp.Identity)
	require.NoError(t, err)
	nodeChain, err = pki.ParseCertificatesPEM(identityPEM)
	require.NoError(t, err)
	require.Len(t, nodeChain, 2)
	require.NoError(t, identityStore.confirm(t.Context(), proof(t, identityStore, "confirm", pkihttp.Identity, key, nodeChain, nodeChain), pkihttp.Identity))
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	req := IssueRequest{Role: pkihttp.Grant, CSR: csr, Approved: sha256.Sum256(csr.RawSubjectPublicKeyInfo), Identity: nodeChain, Addresses: pki.Addresses{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1")}, Profile: pki.CAProfile{Subject: pkix.Name{CommonName: "member"}, NotBefore: time.Now().Add(-8 * time.Hour), NotAfter: time.Now().Add(time.Hour), Scope: &pki.Scope{Network: "test"}}}
	data, err := s.Issue(t.Context(), req)
	require.NoError(t, err)
	grant, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	r := proof(t, s, "renew", pkihttp.Grant, key, nodeChain, grant)
	data, err = s.renew(t.Context(), r, pkihttp.Grant)
	require.NoError(t, err)
	after := hits.Load()
	_, err = s.renew(t.Context(), r, pkihttp.Grant)
	require.NoError(t, err)
	require.Equal(t, after, hits.Load(), "fresh CRLs must be reused")
	renewed, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	require.Equal(t, grant[0].Extensions, renewed[0].Extensions)
	require.NoError(t, s.confirm(t.Context(), proof(t, s, "confirm", pkihttp.Grant, key, nodeChain, renewed), pkihttp.Grant))
	req.Replace = renewed[0]
	req.Profile.Subject.CommonName = "reissued"
	req.Profile.NotBefore = time.Now().UTC().Truncate(time.Second)
	req.Profile.NotAfter = time.Now().Add(2 * time.Hour)
	replacementPEM, err := s.Issue(t.Context(), req)
	require.NoError(t, err)
	replacementChain, err := pki.ParseCertificatesPEM(replacementPEM)
	require.NoError(t, err)
	require.Equal(t, "reissued", replacementChain[0].Subject.CommonName)
	require.NoError(t, s.confirm(t.Context(), proof(t, s, "confirm", pkihttp.Grant, key, nodeChain, replacementChain), pkihttp.Grant))
	foreign := rootIssuer(t)
	makeStore(foreign)
	foreign.CRLURLs = []string{pkihttp.CRLURL(server.URL, pkihttp.Fingerprint(foreign.Chain[0].Raw))}
	foreignNode, err := foreign.IssueNode(csr, req.Approved, time.Now().Add(-8*time.Hour), time.Now().Add(time.Hour))
	require.NoError(t, err)
	_, err = s.renew(t.Context(), proof(t, s, "renew", pkihttp.Grant, key, []*x509.Certificate{foreignNode, foreign.Chain[0]}, grant), pkihttp.Grant)
	require.ErrorIs(t, err, ErrDenied)
	_, err = s.Revoke(t.Context(), grant[0].SerialNumber, 1)
	require.NoError(t, err)
	require.True(t, s.revoked(replacementChain[0]))
	req.Replace = nil

	req.Profile.Scope.RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	_, err = s.Issue(t.Context(), req)
	require.Error(t, err)
}

func tlsIdentity(c *x509.Certificate, key crypto.Signer) tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key, Leaf: c}
}
