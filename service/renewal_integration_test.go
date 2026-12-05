package service

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/issuerhttp"
	"gopkg.d7z.net/waysplice/pki/renewal"

	"github.com/stretchr/testify/require"
)

func TestChaosIndependentRenewalAndRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	rootCert, err := pki.CreateRoot(rootKey, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, MaxPathLen: 2, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	require.NoError(t, err)
	var handlers [2]http.Handler
	var unavailable atomic.Bool
	unavailable.Store(true)
	servers := make([]string, 2)
	for i := range handlers {
		server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if i == 1 && r.URL.Path == "/v1/renew" && unavailable.Load() {
				http.Error(w, "offline", http.StatusServiceUnavailable)
				return
			}
			handlers[i].ServeHTTP(w, r)
		}))
		servers[i] = server.URL
	}
	root := pki.Issuer{Chain: []*x509.Certificate{rootCert}, Signer: rootKey, CRLURLs: []string{pkihttp.CRLURL(servers[0])}}
	clusterKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(clusterKey, pkix.Name{})
	require.NoError(t, err)
	clusterCert, err := root.IssueCA(csr, pki.CAProfile{Subject: pkix.Name{CommonName: "cluster"}, NotBefore: rootCert.NotBefore, NotAfter: rootCert.NotAfter, Scope: &pki.Scope{Network: "demo", Cluster: true}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
	require.NoError(t, err)
	cluster := pki.Issuer{Chain: []*x509.Certificate{clusterCert, rootCert}, Signer: clusterKey, CRLURLs: []string{pkihttp.CRLURL(servers[1])}}
	var stores [2]*issuer.Store
	for i, ca := range []pki.Issuer{root, cluster} {
		state := filepath.Join(t.TempDir(), "state")
		opts := issuer.Options{Authority: ca}
		require.NoError(t, issuer.Initialize(t.Context(), state, opts, issuer.Inventory{}))
		stores[i], err = issuer.Open(t.Context(), state, opts)
		require.NoError(t, err)
		handlers[i] = issuerhttp.Handler(stores[i])
	}
	nodeKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err = pki.CreateCSR(nodeKey, pkix.Name{})
	require.NoError(t, err)
	peer := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	identity, err := stores[0].IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: now.Add(-10 * time.Minute), NotAfter: now.Add(-time.Minute)})
	require.NoError(t, err)
	grant, err := stores[1].IssueGrant(t.Context(), csr, pki.GrantProfile{IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1"), Scope: pki.Scope{Network: "demo"}, PublicKeyHash: peer, NotBefore: now.Add(-8 * time.Minute), NotAfter: now.Add(time.Minute)})
	require.NoError(t, err)
	// The old identity expired after its successor was committed but before installation.
	replacement, err := stores[0].IssueNode(t.Context(), csr, peer, pki.NodeProfile{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(8 * time.Minute)})
	require.NoError(t, err)
	oldChain, err := pki.ParseCertificatesPEM(identity)
	require.NoError(t, err)
	newChain, err := pki.ParseCertificatesPEM(replacement)
	require.NoError(t, err)
	_, err = stores[0].CRL(t.Context(), false)
	require.NoError(t, err)
	inventory, err := stores[0].Export(t.Context())
	require.NoError(t, err)
	inventory.Renewals[renewal.Fingerprint(oldChain[0].Raw)] = renewal.Fingerprint(newChain[0].Raw)
	restored := filepath.Join(t.TempDir(), "restored")
	require.NoError(t, issuer.Initialize(t.Context(), restored, issuer.Options{Authority: root}, inventory))
	stores[0], err = issuer.Open(t.Context(), restored, issuer.Options{Authority: root})
	require.NoError(t, err)
	handlers[0] = issuerhttp.Handler(stores[0])
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "pki"), 0o700))
	keyDER, err := x509.MarshalPKCS8PrivateKey(nodeKey)
	require.NoError(t, err)
	for name, data := range map[string][]byte{"root.pem": issuer.ChainPEM(root.Chain, true), "node.pem": identity, "grant.pem": grant, "node.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "pki", name), data, 0o600))
	}
	configPath := filepath.Join(dir, "node.yml")
	body := "interface: {mode: none}\ntransport: {listen: {tcp: ['127.0.0.1:0']}}\npki:\n  renew:\n    identity: [" + servers[0] + "]\n    grant: [" + servers[1] + "]\n"
	require.NoError(t, os.WriteFile(configPath, []byte(body), 0o600))
	require.NoError(t, Check(t.Context(), configPath, Options{}))
	running, err := Start(t.Context(), configPath, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, running.Close()) }()
	require.Eventually(t, func() bool {
		data, e := os.ReadFile(filepath.Join(dir, "pki", "node.pem"))
		return e == nil && !bytes.Equal(data, identity)
	}, 5*time.Second, 10*time.Millisecond)
	unchanged, err := os.ReadFile(filepath.Join(dir, "pki", "grant.pem"))
	require.NoError(t, err)
	require.Equal(t, grant, unchanged)
	unavailable.Store(false)
	require.Eventually(t, func() bool {
		data, e := os.ReadFile(filepath.Join(dir, "pki", "grant.pem"))
		return e == nil && !bytes.Equal(data, grant)
	}, 12*time.Second, 20*time.Millisecond)
	require.NoError(t, running.Close())
	running, err = Start(t.Context(), configPath, Options{})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return running.node.ControlStatus().Ready }, 3*time.Second, 10*time.Millisecond)
}

func TestRenewalAfterIdentityIssuerReload(t *testing.T) {
	root, cluster, err := demo.NewIssuers()
	require.NoError(t, err)
	host := demo.NewHost(1)
	opts, err := demo.NodeOptionsWithIssuers(root, cluster, host)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	caKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	caCSR, err := pki.CreateCSR(caKey, pkix.Name{})
	require.NoError(t, err)
	var authorities []pki.Issuer
	for _, duration := range []time.Duration{30 * time.Minute, 40 * time.Minute} {
		cert, err := root.IssueCA(caCSR, pki.CAProfile{Subject: pkix.Name{CommonName: "Identity"}, NotBefore: now.Add(-20 * time.Minute), NotAfter: now.Add(duration)}, sha256.Sum256(caCSR.RawSubjectPublicKeyInfo))
		require.NoError(t, err)
		authorities = append(authorities, pki.Issuer{Chain: []*x509.Certificate{cert, root.Chain[0]}, Signer: caKey})
	}
	csr, err := pki.CreateCSR(opts[0].Auth.Certificates.Node.PrivateKey.(crypto.Signer), pkix.Name{})
	require.NoError(t, err)
	original, err := authorities[0].IssueNode(csr, host.ID, now.Add(-time.Minute), now.Add(10*time.Minute))
	require.NoError(t, err)
	opts[0].Auth.Certificates.Node.Certificate = [][]byte{original.Raw, authorities[0].Chain[0].Raw}
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	state := filepath.Join(t.TempDir(), "state")
	issuerOpts := issuer.Options{Authority: authorities[1]}
	require.NoError(t, issuer.Initialize(t.Context(), state, issuerOpts, issuer.Inventory{}))
	store, err := issuer.Open(t.Context(), state, issuerOpts)
	require.NoError(t, err)
	server := testutil.HTTPS(t, issuerhttp.Handler(store))
	configPath := filepath.Join(dir, "node.yml")
	body := "interface: {mode: none}\nrevocation: {required: false}\npki: {renew: {identity: [" + server.URL + "]}}\n"
	require.NoError(t, os.WriteFile(configPath, []byte(body), 0o600))
	running, err := Start(t.Context(), configPath, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, running.Close()) }()
	replacement, err := store.IssueNode(t.Context(), csr, host.ID, pki.NodeProfile{NotBefore: now.Add(-8 * time.Minute), NotAfter: now.Add(time.Minute)})
	require.NoError(t, err)
	path := filepath.Join(dir, "pki", "node.pem")
	require.NoError(t, os.WriteFile(path, replacement, 0o600))
	report, err := running.Reload(t.Context())
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(path)
		return err == nil && !bytes.Equal(data, replacement)
	}, 5*time.Second, 10*time.Millisecond)
	installed, err := readChain(path)
	require.NoError(t, err)
	require.Equal(t, authorities[1].Chain[0].Raw, installed[1].Raw)
	require.True(t, installed[0].NotAfter.After(now.Add(time.Minute)))
}
