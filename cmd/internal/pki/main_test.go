package pki

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/internal/testutil"
	"gopkg.d7z.net/waysplice/pki"
	issuerpkg "gopkg.d7z.net/waysplice/pki/issuer"

	"github.com/stretchr/testify/require"
)

func TestPKICommands(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", "")
	var rootHandler, identityHandler http.Handler
	rootServer := testutil.HTTPS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if identityHandler != nil && strings.HasSuffix(r.URL.Path, "identity.crl") {
			identityHandler.ServeHTTP(w, r)
			return
		}
		rootHandler.ServeHTTP(w, r)
	}))
	command := func(args ...string) string {
		t.Helper()
		var b bytes.Buffer
		require.NoError(t, Run(t.Context(), args, nil, &b, &b), "%v", args)
		return b.String()
	}
	command("keygen", "-algorithm", "rsa", "-out", "ca.key")
	command("root", "-name", "Test CA", "-key", "ca.key", "-path-len", "2", "-signature-algorithm", "SHA384-RSAPSS", "-out", "ca.pem")
	require.Contains(t, command("inspect", "-in", "ca.pem"), "signature=SHA384-RSAPSS")
	err := Run(t.Context(), []string{"root", "-name", "Mismatched signer", "-key", "ca.key", "-signature-algorithm", "Ed25519"}, nil, io.Discard, io.Discard)
	require.Error(t, err)
	caChain, e := readChain("ca.pem")
	require.NoError(t, e)
	caKey, e := readKey("ca.key", "")
	require.NoError(t, e)
	rootStore, e := issuerpkg.Open(t.Context(), defaultState(caChain[0]), issuerpkg.Options{Authority: pki.Issuer{Chain: caChain, Signer: caKey}})
	require.NoError(t, e)
	defer rootStore.Close()
	rootHandler = rootStore.Handler()
	command("keygen", "-out", "issuer.key")
	command("request", "-key", "issuer.key", "-out", "issuer.csr")
	issuerHash := strings.TrimSpace(command("inspect", "-in", "issuer.csr", "-fingerprint"))
	err = Run(t.Context(), []string{"issue", "-role", "ca", "-cluster", "-name", "Lab CA", "-in", "issuer.csr", "-approved-key", issuerHash, "-ca", "ca.pem", "-ca-key", "ca.key"}, nil, io.Discard, io.Discard)
	require.ErrorContains(t, err, "-network")
	issuer := command("issue", "-role", "ca", "-signature-algorithm", "SHA256-RSAPSS", "-name", "Lab CA", "-in", "issuer.csr", "-approved-key", issuerHash,
		"-ca", "ca.pem", "-ca-key", "ca.key", "-network", "lab", "-path-len", "1", "-routes", "192.0.2.0/24", "-cluster", "-anycast-pools", "10.0.0.128/26", "-permit-ips", "10.0.0.0/24,fd42::/64")
	rootPEM, err := os.ReadFile("ca.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("issuer.pem", append([]byte(issuer), rootPEM...), 0o600))
	command("init", "-ca", "issuer.pem", "-key", "issuer.key", "-first")
	caDetails := command("inspect", "-in", "issuer.pem")
	require.Contains(t, caDetails, "publicKey=Ed25519 signature=SHA256-RSAPSS")
	require.Contains(t, caDetails, "memberIPv4=10.0.0.0/24 memberIPv6=fd42::/64")
	require.Contains(t, caDetails, "extendedKeyUsage=[codeSigning]")
	require.Contains(t, caDetails, "pathLen=1")
	command("keygen", "-out", "site.key")
	command("request", "-key", "site.key", "-out", "site.csr")
	siteHash := strings.TrimSpace(command("inspect", "-in", "site.csr", "-fingerprint"))
	command("issue", "-role", "ca", "-name", "Members only", "-in", "site.csr", "-approved-key", siteHash,
		"-ca", "issuer.pem", "-ca-key", "issuer.key", "-permit-ips", "10.0.0.0/25,fd42::/65", "-routes", "", "-out", "members.pem")
	require.Contains(t, command("inspect", "-in", "members.pem"), "routes=[]")
	site := command("issue", "-role", "ca", "-name", "Site", "-in", "site.csr", "-approved-key", siteHash,
		"-ca", "issuer.pem", "-ca-key", "issuer.key", "-permit-ips", "10.0.0.0/25,fd42::/65", "-routes", "192.0.2.0/25", "-anycast-pools", "10.0.0.128/26")
	require.NoError(t, os.WriteFile("site-chain.pem", append([]byte(site), rootPEM...), 0o600))
	command("init", "-ca", "site-chain.pem", "-key", "site.key", "-first")
	command("keygen", "-out", "node.key")
	command("request", "-key", "node.key", "-name", "client", "-out", "node.csr")
	hash := strings.TrimSpace(command("inspect", "-in", "node.csr", "-fingerprint"))
	for _, role := range []string{"grant", "ca"} {
		err := Run(t.Context(), []string{
			"issue", "-role", role, "-in", "node.csr", "-approved-key", issuerHash,
			"-name", "node", "-ca", "issuer.pem", "-ca-key", "issuer.key",
		}, nil, io.Discard, io.Discard)
		require.ErrorContains(t, err, "fingerprint")
	}
	command("keygen", "-out", "identity.key")
	command("request", "-key", "identity.key", "-out", "identity.csr")
	identityHash := strings.TrimSpace(command("inspect", "-in", "identity.csr", "-fingerprint"))
	intermediate := command("issue", "-role", "ca", "-name", "Identity CA", "-in", "identity.csr", "-approved-key", identityHash, "-ca", "ca.pem", "-ca-key", "ca.key", "-crl-url", rootServer.URL+"/v1/crls/"+pkihttp.Fingerprint(caChain[0].Raw))
	root, err := os.ReadFile("ca.pem")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("identity-chain.pem", append([]byte(intermediate), root...), 0o600))
	command("init", "-ca", "identity-chain.pem", "-key", "identity.key", "-first")
	identityChain, e := readChain("identity-chain.pem")
	require.NoError(t, e)
	identityKey, e := readKey("identity.key", "")
	require.NoError(t, e)
	identityStore, e := issuerpkg.Open(t.Context(), defaultState(identityChain[0]), issuerpkg.Options{Authority: pki.Issuer{Chain: identityChain, Signer: identityKey}})
	require.NoError(t, e)
	defer identityStore.Close()
	identityHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/v1/crls/" + pkihttp.Fingerprint(identityChain[0].Raw)
		identityStore.Handler().ServeHTTP(w, r)
	})
	identityDetails := command("inspect", "-in", "identity-chain.pem")
	require.Contains(t, identityDetails, "extendedKeyUsage=[clientAuth serverAuth]")
	require.Contains(t, identityDetails, "pathLen=0")
	node := command("issue", "-role", "node", "-in", "node.csr", "-approved-key", hash, "-ca", "identity-chain.pem", "-ca-key", "identity.key", "-crl-url", "http://10.13.0.10:8080/identity.crl", "-crl-url", rootServer.URL+"/identity.crl")
	require.NoError(t, os.WriteFile("node.pem", []byte(node), 0o600))
	require.Contains(t, command("inspect", "-in", "node.pem"), "crlDistributionPoints=[http://10.13.0.10:8080/identity.crl "+rootServer.URL+"/identity.crl]")
	command("verify", "-peer", hash, "-root", "ca.pem", "-in", "node.pem")
	leaf := command("issue", "-role", "grant", "-identity", "node.pem", "-in", "node.csr", "-name", "node", "-approved-key", hash, "-ca", "site-chain.pem", "-ca-key", "site.key",
		"-anycast-ips", "10.0.0.130,10.0.0.131", "-routes", "192.0.2.0/25", "-ipv4", "10.0.0.1", "-ipv6", "fd42::1")
	require.NoError(t, os.WriteFile("chain.pem", []byte(leaf), 0o600))
	details := command("inspect", "-in", "chain.pem")
	require.Contains(t, details, "routes=[192.0.2.0/25]")
	require.Contains(t, details, "anycastIPs=[10.0.0.130 10.0.0.131]")
	require.Contains(t, command("verify", "-role", "grant", "-peer", hash, "-root", "ca.pem", "-cluster-ca", "issuer.pem", "-in", "chain.pem"), "node")
}

func TestHelp(t *testing.T) {
	for _, tc := range []struct{ command, flag string }{
		{"keygen", "-algorithm"},
		{"root", "-path-len"},
		{"request", "-key"},
		{"issue", "-approved-key"},
		{"init", "-first"},
		{"serve", "-retire-delay"},
		{"revoke", "-serial"},
		{"crl", "-refresh"},
		{"status", "-ca"},
		{"inspect", "-fingerprint"},
		{"verify", "-peer"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			var b bytes.Buffer
			require.NoError(t, Run(t.Context(), []string{tc.command, "--help"}, nil, &b, &b))
			require.Contains(t, b.String(), "Usage: waysplice pki "+tc.command)
			require.Contains(t, b.String(), tc.flag)
			require.Contains(t, b.String(), "Example:")
		})
	}
	var b bytes.Buffer
	require.NoError(t, Run(t.Context(), []string{"--help"}, nil, &b, &b))
	for command := range commandHelp {
		require.Contains(t, b.String(), command)
	}
}

func TestKeyPasswordFile(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, content := range []string{"", "\r\n"} {
		require.NoError(t, os.WriteFile("password", []byte(content), 0o600))
		err := Run(t.Context(), []string{"keygen", "--password-file", "password", "--out", "node.key"}, nil, io.Discard, io.Discard)
		require.ErrorContains(t, err, "password file must not be empty")
		_, err = os.Stat("node.key")
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	require.NoError(t, Run(t.Context(), []string{"keygen", "--out", "node.key"}, nil, io.Discard, io.Discard))
	_, err := readKey("node.key", "password")
	require.ErrorContains(t, err, "password file must not be empty")
}

func TestIssuerCommandLifecycle(t *testing.T) {
	t.Chdir(t.TempDir())
	command := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		require.NoError(t, Run(t.Context(), args, nil, &out, io.Discard))
		return out.String()
	}
	require.NoError(t, os.WriteFile("password", []byte("test-secret\n"), 0o600))
	command("keygen", "-password-file", "password", "-out", "ca.key")
	command("root", "-key", "ca.key", "-password-file", "password", "-name", "Root", "-out", "ca.pem")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, []string{"serve", "-ca", "ca.pem", "-key", "ca.key", "-password-file", "password", "-listen", "127.0.0.1:0"}, nil, io.Discard, writer)
		_ = writer.Close()
	}()
	scanner := bufio.NewScanner(reader)
	require.True(t, scanner.Scan())
	base := strings.TrimPrefix(scanner.Text(), "waysplice certificate service: ")
	ca, e := readChain("ca.pem")
	require.NoError(t, e)
	url := pkihttp.CRLURL(base, pkihttp.Fingerprint(ca[0].Raw))
	response, e := http.Get(url)
	require.NoError(t, e)
	initialTag := response.Header.Get("ETag")
	initial, e := io.ReadAll(response.Body)
	require.NoError(t, e)
	require.NoError(t, response.Body.Close())
	command("revoke", "-ca", "ca.pem", "-key", "ca.key", "-password-file", "password", "-serial", "123")
	request, e := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	require.NoError(t, e)
	request.Header.Set("If-None-Match", initialTag)
	response, e = http.DefaultClient.Do(request)
	require.NoError(t, e)
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.NotEqual(t, initialTag, response.Header.Get("ETag"))
	updated, e := io.ReadAll(response.Body)
	require.NoError(t, e)
	require.NoError(t, response.Body.Close())
	require.NotEqual(t, initial, updated, "the daemon must observe concurrent CLI commits")
	list, e := x509.ParseRevocationList(updated)
	require.NoError(t, e)
	require.Len(t, list.RevokedCertificateEntries, 1)
	require.Contains(t, command("status", "-ca", "ca.pem"), `"action":"revoke"`)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	require.NoError(t, reader.Close())
}
