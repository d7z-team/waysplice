package issuer

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
	"github.com/youmark/pkcs8"
)

func TestPKCS8KeyEncryption(t *testing.T) {
	key, err := pki.GenerateKey("ed25519")
	require.NoError(t, err)
	for _, password := range []string{"", "test-secret"} {
		data, err := EncodeKey(key, password)
		require.NoError(t, err)
		parsed, err := ParseKey(data, password)
		require.NoError(t, err)
		want, err := pki.NewPeerID(key.Public())
		require.NoError(t, err)
		got, err := pki.NewPeerID(parsed.Public())
		require.NoError(t, err)
		require.Equal(t, want, got)
		if password != "" {
			_, err = ParseKey(data, "wrong")
			require.Error(t, err)
		}
	}
	exchangeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	encrypted, err := pkcs8.MarshalPrivateKey(exchangeKey, []byte("test-secret"), &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
	require.NoError(t, err)
	_, err = ParseKey(pem.EncodeToMemory(&pem.Block{Type: encryptedKeyLabel, Bytes: encrypted}), "test-secret")
	require.Error(t, err)
	if _, err = exec.LookPath("openssl"); err != nil {
		t.Skip("OpenSSL unavailable")
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	data, err := EncodeKey(key, "test-secret")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	output, err := exec.CommandContext(t.Context(), "openssl", "pkey", "-in", path, "-passin", "pass:test-secret", "-pubout").CombinedOutput()
	require.NoError(t, err, string(output))
	plain, err := EncodeKey(key, "")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, plain, 0o600))
	output, err = exec.CommandContext(t.Context(), "openssl", "pkcs8", "-topk8", "-in", path, "-passout", "pass:test-secret", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256").CombinedOutput()
	require.NoError(t, err, string(output))
	_, err = ParseKey(output, "test-secret")
	require.NoError(t, err)
}
