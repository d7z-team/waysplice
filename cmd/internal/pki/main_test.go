package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/issuer"

	"github.com/stretchr/testify/require"
)

func TestOfflinePKICommands(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", "")
	command := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		require.NoError(t, Run(t.Context(), args, nil, &out, io.Discard), "%v", args)
		return out.String()
	}
	command("keygen", "--out", "root.key")
	command("root", "--key", "root.key", "--name", "Root", "--out", "root.pem")
	command("keygen", "--out", "cluster.key")
	command("request", "--key", "cluster.key", "--out", "cluster.csr")
	approved := strings.TrimSpace(command("inspect", "--in", "cluster.csr", "--fingerprint", "spki"))
	ca := command("issue", "ca", "--cluster", "--network", "demo", "--name", "Cluster", "--permit-ips", "10.13.0.0/24,fd13::/64", "--ca", "root.pem", "--ca-key", "root.key", "--in", "cluster.csr", "--approved-key", approved, "--crl-url", "https://127.0.0.1:1/root.crl")
	root, err := os.ReadFile("root.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("cluster.pem", append([]byte(ca), root...), 0o600))
	command("init", "--first", "--ca", "cluster.pem", "--key", "cluster.key")
	command("keygen", "--out", "node.key")
	command("request", "--key", "node.key", "--out", "node.csr")
	peer := strings.TrimSpace(command("inspect", "--in", "node.csr", "--fingerprint", "spki"))
	command("issue", "grant", "--ca", "cluster.pem", "--ca-key", "cluster.key", "--in", "node.csr", "--approved-key", peer, "--ipv4", "10.13.0.1", "--ipv6", "fd13::1", "--crl-url", "https://127.0.0.1:1/cluster.crl", "--out", "grant.pem")
	command("issue", "node", "--ca", "root.pem", "--ca-key", "root.key", "--in", "node.csr", "--approved-key", peer, "--crl-url", "https://127.0.0.1:1/root.crl", "--out", "node.pem")
	require.Contains(t, command("verify", "--root", "root.pem", "--in", "node.pem"), peer)
	require.Contains(t, command("verify", "--role", "grant", "--root", "root.pem", "--cluster-ca", "cluster.pem", "--in", "grant.pem"), peer)
	require.Error(t, Run(t.Context(), []string{"verify", "--root", "root.pem", "--in", "node.pem", "--peer", strings.Repeat("0", 64)}, nil, io.Discard, io.Discard))
	var inspection map[string]any
	require.NoError(t, json.Unmarshal([]byte(command("inspect", "--in", "node.pem", "--format", "json")), &inspection))
	require.Equal(t, peer, inspection["spki_sha256"])
	require.Len(t, inspection["certificate_sha256"], 64)
	command("export", "--in", "grant.pem", "--out", "leaf.pem")
	certs, err := readChain("leaf.pem")
	require.NoError(t, err)
	require.Len(t, certs, 1)
	command("revoke", "--ca", "cluster.pem", "--key", "cluster.key", "--peer", peer, "--out", "list.der")
	command("inventory", "--ca", "cluster.pem", "--out", "inventory.json")
	var inventory issuer.Inventory
	data, err := os.ReadFile("inventory.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &inventory))
	require.Len(t, inventory.Certificates, 1)
	require.Len(t, inventory.Blocked, 1)
	command("init", "--ca", "cluster.pem", "--key", "cluster.key", "--inventory", "inventory.json", "--state", "imported")
	command("unblock", "--ca", "cluster.pem", "--key", "cluster.key", "--peer", peer, "--state", "imported")
	data, err = os.ReadFile("list.der")
	require.NoError(t, err)
	list, err := x509.ParseRevocationList(data)
	require.NoError(t, err)
	require.Len(t, list.RevokedCertificateEntries, 1)
}

func TestKeyOutputIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, Run(t.Context(), []string{"keygen", "--out", path}, nil, io.Discard, io.Discard))
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	require.ErrorIs(t, Run(t.Context(), []string{"keygen", "--out", path}, nil, io.Discard, io.Discard), os.ErrExist)
	unchanged, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, unchanged)
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"issue", "node", "--help"}, {"issue", "grant", "--help"}, {"issue", "ca", "--help"}, {"serve", "--help"}, {"inspect", "--help"}, {"export", "--help"}, {"inventory", "--help"}} {
		var out bytes.Buffer
		require.NoError(t, Run(t.Context(), args, nil, &out, &out))
		require.NotEmpty(t, out.String())
	}
}

type serviceLog struct{ lines chan string }

func (w serviceLog) Write(data []byte) (int, error) {
	w.lines <- strings.TrimSpace(string(data))
	return len(data), nil
}

func TestDirectHTTPSService(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"keygen", "--out", "root.key"}, {"root", "--key", "root.key", "--name", "Root", "--out", "root.pem"}} {
		require.NoError(t, Run(t.Context(), args, nil, io.Discard, io.Discard))
	}
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	fixture.Close()
	pair := fixture.TLS.Certificates[0]
	require.NoError(t, os.WriteFile("https.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0o600))
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("https.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	log := serviceLog{lines: make(chan string, 1)}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, []string{"serve", "--ca", "root.pem", "--key", "root.key", "--listen", "127.0.0.1:0", "--tls-cert", "https.pem", "--tls-key", "https.key"}, nil, io.Discard, log)
	}()
	var base string
	select {
	case line := <-log.lines:
		base = strings.TrimPrefix(line, "waysplice certificate service: ")
	case err := <-done:
		require.NoError(t, err)
		t.Fatal("service exited before listening")
	case <-time.After(3 * time.Second):
		t.Fatal("service did not listen")
	}
	require.True(t, strings.HasPrefix(base, "https://127.0.0.1:"))
	response, err := fixture.Client().Get(base + "/v1/crl")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	der, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	roots, err := readChain("root.pem")
	require.NoError(t, err)
	_, err = pki.ParseFullCRL(der, roots[0])
	require.NoError(t, err)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("service did not stop")
	}
}
