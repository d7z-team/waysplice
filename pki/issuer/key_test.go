package issuer

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/youmark/pkcs8"
)

func TestParseKeyRequiresSigner(t *testing.T) {
	exchangeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	encrypted, err := pkcs8.MarshalPrivateKey(exchangeKey, []byte("test-secret"), &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
	require.NoError(t, err)
	_, err = ParseKey(pem.EncodeToMemory(&pem.Block{Type: encryptedKeyLabel, Bytes: encrypted}), "test-secret")
	require.ErrorContains(t, err, "signing key required")
}
