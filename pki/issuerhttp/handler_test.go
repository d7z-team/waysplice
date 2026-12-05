package issuerhttp

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"
	"gopkg.d7z.net/waysplice/pki/renewal"

	"github.com/stretchr/testify/require"
)

func TestSignedRenewalAndPublication(t *testing.T) {
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	root, err := pki.CreateRoot(key, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)})
	require.NoError(t, err)
	opts := issuer.Options{Authority: pki.Issuer{Chain: []*x509.Certificate{root}, Signer: key}}
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, issuer.Initialize(t.Context(), dir, opts, issuer.Inventory{}))
	store, err := issuer.Open(t.Context(), dir, opts)
	require.NoError(t, err)
	nodeKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(nodeKey, pkix.Name{})
	require.NoError(t, err)
	data, err := store.IssueNode(t.Context(), csr, sha256.Sum256(csr.RawSubjectPublicKeyInfo), pki.NodeProfile{NotBefore: now.Add(-8 * time.Minute), NotAfter: now.Add(time.Minute)})
	require.NoError(t, err)
	chain, err := pki.ParseCertificatesPEM(data)
	require.NoError(t, err)
	request, err := renewal.NewRequest(nodeKey, root.Raw, chain[0].Raw)
	require.NoError(t, err)
	body, err := json.Marshal(request)
	require.NoError(t, err)
	server := httptest.NewTLSServer(Handler(store))
	defer server.Close()
	var previous []byte
	for range 2 {
		response, e := server.Client().Post(server.URL+"/v1/renew", "application/json", bytes.NewReader(body))
		require.NoError(t, e)
		require.Equal(t, http.StatusOK, response.StatusCode)
		data, e = io.ReadAll(response.Body)
		require.NoError(t, e)
		require.NoError(t, response.Body.Close())
		if previous != nil {
			require.Equal(t, previous, data)
		}
		previous = data
	}
	response, err := server.Client().Get(server.URL + "/v1/crl")
	require.NoError(t, err)
	tag := response.Header.Get("ETag")
	der, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	list, err := pki.ParseFullCRL(der, root)
	require.NoError(t, err)
	require.Empty(t, list.RevokedCertificateEntries)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/crl", nil)
	require.NoError(t, err)
	req.Header.Set("If-None-Match", tag)
	response, err = server.Client().Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotModified, response.StatusCode)
	require.NoError(t, response.Body.Close())
	request.CSR[len(request.CSR)-1] ^= 1
	body, err = json.Marshal(request)
	require.NoError(t, err)
	response, err = server.Client().Post(server.URL+"/v1/renew", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, response.StatusCode)
	require.NoError(t, response.Body.Close())
}
