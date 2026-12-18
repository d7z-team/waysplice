package revocation

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestCertificateHTTPSVerification(t *testing.T) {
	issuer, identity := testIdentity(t)
	root, rootKey := issuer.Chain[0], issuer.Signer
	leaf, key := identity.Leaf, identity.PrivateKey.(crypto.Signer)
	for _, ipSAN := range []bool{true, false} {
		template := *leaf
		if ipSAN {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, &template, root, key.Public(), rootKey)
		require.NoError(t, err)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		server.StartTLS()
		roots := x509.NewCertPool()
		roots.AddCert(root)
		client := NewClient(nil)
		client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		response, err := client.Get(server.URL)
		if ipSAN {
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
		} else {
			require.Error(t, err)
		}
		client.CloseIdleConnections()
		server.Close()
	}
}

func testIdentity(t *testing.T) (pki.Issuer, tls.Certificate) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	rootKey, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	root, err := pki.CreateRoot(rootKey, pki.CAProfile{Subject: pkix.Name{CommonName: "Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), MaxPathLen: 1})
	require.NoError(t, err)
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	csr, err := pki.CreateCSR(key, pkix.Name{})
	require.NoError(t, err)
	peer, err := pki.NewPeerID(key.Public())
	require.NoError(t, err)
	issuer := pki.Issuer{Chain: []*x509.Certificate{root}, Signer: rootKey}
	leaf, err := issuer.IssueNode(csr, peer, now, root.NotAfter)
	require.NoError(t, err)
	return issuer, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

func TestCertificateDialCancellation(t *testing.T) {
	for _, address := range []string{"http://10.13.0.2:8080", "https://pki.example"} {
		t.Run(address, func(t *testing.T) {
			contexts := make(chan context.Context, 1)
			finished := make(chan struct{})
			wait := func(ctx context.Context) error {
				contexts <- ctx
				<-ctx.Done()
				close(finished)
				return ctx.Err()
			}
			client := NewClient(func(ctx context.Context, _, _ string) (net.Conn, error) { return nil, wait(ctx) })
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
			require.NoError(t, err)
			response, err := client.Do(req)
			if response != nil {
				response.Body.Close()
			}
			require.ErrorIs(t, err, context.DeadlineExceeded)
			var dialContext context.Context
			select {
			case dialContext = <-contexts:
			case <-time.After(time.Second):
				t.Fatal("dial did not start")
			}
			_, bounded := dialContext.Deadline()
			require.True(t, bounded, "pooled dials must keep a deadline after request cancellation")
			client.CloseIdleConnections()
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("canceled request left a dial running")
			}
		})
	}
}
