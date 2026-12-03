package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func TestChaosRenewalInstallAndStartupConfirmation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	rootCert, err := pki.CreateRoot(rootKey, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, MaxPathLen: 2, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	require.NoError(t, err)
	root := pki.Issuer{Chain: []*x509.Certificate{rootCert}, Signer: rootKey}
	var handlers [2]http.Handler
	var originalIdentity []byte
	var failConfirmation atomic.Bool
	failConfirmation.Store(true)
	servers := make([]string, 2)
	for i := range handlers {
		server := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/confirm/identity" && failConfirmation.Load() {
				data, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "read proof", http.StatusBadRequest)
					return
				}
				var request pkihttp.Request
				if json.Unmarshal(data, &request) != nil || len(request.Target) == 0 {
					http.Error(w, "invalid proof", http.StatusBadRequest)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(data))
				if !bytes.Equal(request.Target[0], originalIdentity) {
					http.Error(w, "confirmation unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			handlers[i].ServeHTTP(w, r)
		}))
		servers[i] = server.URL
	}
	root.CRLURLs = []string{pkihttp.CRLURL(servers[0], pkihttp.Fingerprint(rootCert.Raw))}
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	clusterCert, err := root.IssueCA(csr, pki.CAProfile{Subject: pkix.Name{CommonName: "cluster"}, NotBefore: rootCert.NotBefore, NotAfter: rootCert.NotAfter, Scope: &pki.Scope{Network: "demo", Cluster: true}, PermittedIPs: []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}}, sha256.Sum256(csr.RawSubjectPublicKeyInfo))
	require.NoError(t, err)
	cluster := pki.Issuer{Chain: []*x509.Certificate{clusterCert, rootCert}, Signer: key, CRLURLs: []string{pkihttp.CRLURL(servers[1], pkihttp.Fingerprint(clusterCert.Raw))}}
	stores := make([]*issuer.Store, 2)
	for i, ca := range []pki.Issuer{root, cluster} {
		state := filepath.Join(t.TempDir(), "state")
		opts := issuer.Options{Authority: ca, RetireDelay: time.Nanosecond}
		require.NoError(t, issuer.Initialize(t.Context(), state, opts, true, nil))
		stores[i], err = issuer.Open(t.Context(), state, opts)
		require.NoError(t, err)
		t.Cleanup(stores[i].Close)
		_, err = stores[i].CRL(t.Context(), false)
		require.NoError(t, err)
		handlers[i] = stores[i].Handler()
	}
	nodeKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	peer, err := pki.NewPeerID(nodeKey.Public())
	require.NoError(t, err)
	csr, err = pki.CreateCSR(nodeKey, pkix.Name{})
	require.NoError(t, err)
	identity, err := root.IssueNode(csr, peer, now.Add(-8*time.Minute), now.Add(time.Minute))
	require.NoError(t, err)
	grant, err := cluster.IssueGrant(csr, pki.Enrollment{Name: "member", IPv4: netip.MustParseAddr("10.13.0.1"), IPv6: netip.MustParseAddr("fd13::1"), Scope: pki.Scope{Network: "demo"}, PublicKeyHash: peer, NotBefore: now.Add(-8 * time.Minute), NotAfter: now.Add(time.Minute)})
	require.NoError(t, err)
	originalIdentity = identity.Raw
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "pki"), 0o700))
	keyDER, err := x509.MarshalPKCS8PrivateKey(nodeKey)
	require.NoError(t, err)
	for name, data := range map[string][]byte{
		"root.pem":  issuer.ChainPEM(root.Chain, true),
		"node.pem":  issuer.ChainPEM([]*x509.Certificate{identity}, true),
		"grant.pem": issuer.ChainPEM([]*x509.Certificate{grant, clusterCert}, true),
		"node.key":  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "pki", name), data, 0o600))
	}
	configPath := filepath.Join(dir, "node.yml")
	body := "interface: {mode: none}\ntransport: {listen: {tcp: ['127.0.0.1:0']}}\npki:\n  renew:\n    identity: [" + servers[0] + "]\n    grant: [" + servers[1] + "]\n"
	require.NoError(t, os.WriteFile(configPath, []byte(body), 0o600))

	running, err := Start(t.Context(), configPath, Options{})
	require.NoError(t, err)
	defer func() { require.NoError(t, running.Close()) }()
	status := func() localapi.Snapshot {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		view, err := running.Status(ctx, netip.Addr{})
		require.NoError(t, err)
		return view
	}
	require.Eventually(t, func() bool {
		view := status()
		for _, job := range view.Renewals {
			if job.Role == pkihttp.Identity {
				return job.State == "confirmation_failed" && view.Node.NodeSerial != identity.SerialNumber.String()
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond)
	der, err := stores[0].CRL(t.Context(), false)
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(der)
	require.NoError(t, err)
	require.Empty(t, list.RevokedCertificateEntries, "a successful install without confirmation must keep the predecessor usable")
	installed, err := os.ReadFile(filepath.Join(dir, "pki", "node.pem"))
	require.NoError(t, err)
	require.NoError(t, running.Close())
	failConfirmation.Store(false)
	running, err = Start(t.Context(), configPath, Options{})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		view := status()
		if len(view.Renewals) != 2 {
			return false
		}
		for _, job := range view.Renewals {
			if job.State != "scheduled" {
				return false
			}
		}
		return view.Node.NodeSerial != identity.SerialNumber.String() && view.Node.GrantSerial != grant.SerialNumber.String()
	}, 5*time.Second, 10*time.Millisecond)
	persisted, err := os.ReadFile(filepath.Join(dir, "pki", "node.pem"))
	require.NoError(t, err)
	require.Equal(t, installed, persisted, "startup confirmation must use the installed successor")
	for i, old := range []*x509.Certificate{identity, grant} {
		der, err := stores[i].CRL(t.Context(), false)
		require.NoError(t, err)
		list, err := x509.ParseRevocationList(der)
		require.NoError(t, err)
		require.Len(t, list.RevokedCertificateEntries, 1)
		require.Equal(t, old.SerialNumber, list.RevokedCertificateEntries[0].SerialNumber)
		require.Equal(t, 4, list.RevokedCertificateEntries[0].ReasonCode)
	}
}
