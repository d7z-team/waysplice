package pki

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func execute(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	cmd := NewCommand()
	cmd.SetArgs(args)
	cmd.SetIn(in)
	cmd.SetOut(out)
	cmd.SetErr(diagnostics)
	return cmd.ExecuteContext(ctx)
}

func TestOfflinePKICommands(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("PATH", "")
	const password = " local CA secret "
	require.NoError(t, os.WriteFile("password.txt", []byte(password+"\r\n"), 0o600))
	command := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		require.NoError(t, execute(t.Context(), args, strings.NewReader(""), &out, io.Discard), "%v", args)
		return out.String()
	}
	command("keygen", "--algorithm", "ml-dsa-87", "--password", password, "--out", "root.key")
	err := execute(t.Context(), []string{"request", "--key", "root.key", "--out", "root.csr"}, strings.NewReader(""), io.Discard, io.Discard)
	require.ErrorContains(t, err, "requires --password")
	require.NoFileExists(t, "root.csr")
	command("root", "--key", "root.key", "--password-file", "password.txt", "--signature-algorithm", "ML-DSA-87", "--name", "Root", "--out", "root.pem")
	command("keygen", "--algorithm", "ml-dsa-65", "--password-file", "password.txt", "--out", "cluster.key")
	var diagnostics bytes.Buffer
	require.NoError(t, execute(t.Context(), []string{"request", "--key", "cluster.key", "--password-stdin", "--out", "cluster.csr"}, strings.NewReader(password+"\r\n"), io.Discard, &diagnostics))
	require.Empty(t, diagnostics.String())
	approved := strings.TrimSpace(command("inspect", "--in", "cluster.csr", "--fingerprint", "spki"))
	request, err := os.ReadFile("cluster.csr")
	require.NoError(t, err)
	block, _ := pem.Decode(request)
	block.Bytes[len(block.Bytes)-1] ^= 1
	for _, data := range [][]byte{block.Bytes, pem.EncodeToMemory(block)} {
		_, err := inspect(data, "spki", "text")
		require.ErrorIs(t, err, pki.ErrCSRSignature)
	}
	ca := command("issue", "ca", "--cluster", "--network", "demo", "--name", "Cluster",
		"--permit-ips", "10.13.0.0/24,fd13::/64", "--ca", "root.pem", "--ca-key", "root.key",
		"--password", password, "--in", "cluster.csr", "--approved-key", approved,
		"--ocsp-url", "http://ocsp.example.test/root", "--ocsp-url", "http://ocsp.example.test/root",
		"--crl-url", "https://127.0.0.1:1/root.crl")
	require.NoError(t, os.WriteFile("cluster.pem", []byte(ca), 0o600))
	_, err = inspect([]byte("-----BEGIN CERTIFICATE-----\ntruncated\n"+ca), "certificate", "text")
	require.Error(t, err)
	command("keygen", "--out", "site.key")
	command("request", "--key", "site.key", "--out", "site.csr")
	siteKey := strings.TrimSpace(command("inspect", "--in", "site.csr", "--fingerprint", "spki"))
	command("issue", "ca", "--ca", "cluster.pem", "--ca-key", "cluster.key", "--password-file", "password.txt", "--name", "Site",
		"--in", "site.csr", "--approved-key", siteKey, "--permit-ips", "10.13.0.0/25,fd13::/96", "--permit-groups", "Ops,007", "--out", "site.pem")
	require.Contains(t, command("inspect", "--in", "site.pem"), "permittedGroups=007,Ops")
	command("keygen", "--algorithm", "ml-dsa-87", "--out", "node.key")
	command("request", "--key", "node.key", "--out", "node.csr")
	peer := strings.TrimSpace(command("inspect", "--in", "node.csr", "--fingerprint", "spki"))
	command("issue", "grant", "--ca", "cluster.pem", "--ca-key", "cluster.key",
		"--password-file", "password.txt", "--in", "node.csr", "--approved-key", peer,
		"--ipv4", "10.13.0.1", "--ipv6", "fd13::1", "--out", "grant.pem", "--groups", "Ops,Admin,007", "--topology-read",
		"--crl-url", "https://127.0.0.1:1/cluster.crl", "--ocsp-url", "http://ocsp.example.test/cluster")
	node := []string{
		"issue", "node", "--ca", "root.pem", "--ca-key", "root.key",
		"--password-stdin", "--in", "node.csr", "--approved-key", peer, "--out", "node.pem",
		"--ocsp-url", "http://ocsp.example.test/root", "--crl-url", "https://127.0.0.1:1/root.crl",
	}
	oversize := append([]string(nil), node...)
	oversize[len(oversize)-1] = "https://pki.example/" + strings.Repeat("x", 64<<10)
	err = execute(t.Context(), oversize, strings.NewReader(password+"\n"), io.Discard, io.Discard)
	require.ErrorContains(t, err, "identity chain")
	require.NoFileExists(t, "node.pem")
	require.NoError(t, execute(t.Context(), node, strings.NewReader(password+"\n"), io.Discard, io.Discard))
	require.Contains(t, command("verify", "--root", "root.pem", "--in", "node.pem"), peer)
	require.Contains(t, command("verify", "--role", "grant", "--root", "root.pem", "--cluster-ca", "cluster.pem", "--in", "grant.pem"), peer)
	require.Error(t, execute(t.Context(), []string{"verify", "--root", "root.pem", "--in", "node.pem", "--peer", strings.Repeat("0", 64)}, strings.NewReader(""), io.Discard, io.Discard))
	require.Contains(t, command("inspect", "--in", "cluster.pem"), "memberIPv4=10.13.0.0/24 memberIPv6=fd13::/64")
	require.Contains(t, command("inspect", "--in", "grant.pem"), "network=demo peer="+peer+" ipv4=10.13.0.1 ipv6=fd13::1")
	require.Contains(t, command("inspect", "--in", "grant.pem"), "groups=007,Admin,Ops")
	var inspection map[string]any
	require.NoError(t, json.Unmarshal([]byte(command("inspect", "--in", "grant.pem", "--format", "json")), &inspection))
	require.Equal(t, []any{"007", "Admin", "Ops"}, inspection["groups"])
	require.Equal(t, true, inspection["topology_read"])
	require.NoError(t, json.Unmarshal([]byte(command("inspect", "--in", "node.pem", "--format", "json")), &inspection))
	require.Equal(t, peer, inspection["spki_sha256"])
	require.Equal(t, []any{"http://ocsp.example.test/root"}, inspection["ocsp_servers"])
	certs, err := readChain("grant.pem")
	require.NoError(t, err)
	require.Len(t, certs, 2)
	require.Equal(t, x509.MLDSA65, certs[0].SignatureAlgorithm)
	require.Equal(t, []string{"http://ocsp.example.test/cluster"}, certs[0].OCSPServer)
	require.Equal(t, []string{"http://ocsp.example.test/root"}, certs[1].OCSPServer)
	require.Equal(t, []string{"https://127.0.0.1:1/root.crl"}, certs[1].CRLDistributionPoints)
}

func TestKeyPublicationAndInspection(t *testing.T) {
	t.Chdir(t.TempDir())
	args := []string{"keygen", "--out", "node.key"}
	require.NoError(t, execute(t.Context(), args, nil, io.Discard, io.Discard))
	err := execute(t.Context(), []string{"root", "--key", "node.key", "--name", "Root", "--signature-algorithm", "SHA256-RSA", "--out", "root.pem"}, nil, io.Discard, io.Discard)
	require.Error(t, err)
	require.NoFileExists(t, "root.pem")
	first, err := os.ReadFile("node.key")
	require.NoError(t, err)
	require.ErrorIs(t, execute(t.Context(), args, nil, io.Discard, io.Discard), os.ErrExist)
	current, err := os.ReadFile("node.key")
	require.NoError(t, err)
	require.Equal(t, first, current)
	files, err := os.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, files, 1)
	id, err := inspect(current, "spki", "text")
	require.NoError(t, err)
	key, err := pki.ParseKeyPEM(current, "")
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	for _, data := range [][]byte{public, der} {
		got, err := inspect(data, "spki", "text")
		require.NoError(t, err)
		require.Equal(t, id, got)
	}
	for _, prefix := range [][]byte{public, []byte("-----BEGIN PUBLIC KEY-----\ntruncated\n")} {
		_, err := inspect(append(prefix, public...), "spki", "text")
		require.Error(t, err)
	}
	block, _ := pem.Decode(current)
	raw, err := inspect(block.Bytes, "spki", "text")
	require.NoError(t, err)
	require.Equal(t, id, raw)
	_, err = inspect(append(current, first...), "spki", "text")
	require.Error(t, err)
	block.Bytes = append(block.Bytes, 0)
	_, err = inspect(block.Bytes, "spki", "text")
	require.Error(t, err)
	_, err = pki.ParseKeyPEM(pem.EncodeToMemory(block), "")
	require.Error(t, err)
}

func TestInputLimits(t *testing.T) {
	t.Chdir(t.TempDir())
	input := bytes.Repeat([]byte(" "), (4<<20)+1)
	data, err := readInput("-", bytes.NewReader(input[:4<<20]))
	require.NoError(t, err)
	require.Len(t, data, 4<<20)
	require.NoError(t, os.WriteFile("chain.pem", input, 0o600))
	_, err = readChain("chain.pem")
	require.ErrorContains(t, err, "certificate or CSR")
	_, err = pki.ParseCSR(input)
	require.ErrorContains(t, err, "certificate or CSR")
	_, err = pki.ParseKeyPEM(input[:(64<<10)+1], "")
	require.ErrorContains(t, err, "private key")
}
