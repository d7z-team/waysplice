package pki

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/youmark/pkcs8"
)

func TestPrivateKeyFile(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	for _, password := range []string{"", "profile"} {
		encoded, err := EncodeKeyPEM(key, password)
		require.NoError(t, err)

		decoded, err := ParseKeyPEM(encoded, password)
		require.NoError(t, err)
		require.Equal(t, key, decoded)
		if password != "" {
			_, err = ParseKeyPEM(encoded, "wrong password")
			require.Error(t, err)
		}
		for _, invalid := range [][]byte{append(encoded, encoded...), append([]byte("junk\n"), encoded...), append(encoded, 1), append(encoded, make([]byte, 64<<10)...)} {
			_, err = ParseKeyPEM(invalid, password)
			require.Error(t, err)
		}
		der, err := pkcs8.MarshalPrivateKey(exchange, []byte(password), &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
		require.NoError(t, err)
		block, _ := pem.Decode(encoded)
		block.Bytes = der
		_, err = ParseKeyPEM(pem.EncodeToMemory(block), password)
		require.ErrorContains(t, err, "signing key required")
	}
}

func TestEncryptedProfileLimits(t *testing.T) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pass := "profile"
	encoded, err := EncodeKeyPEM(k, pass)
	require.NoError(t, err)
	block, _ := pem.Decode(encoded)
	for _, mutate := range []func(*encryptedPrivateKey){
		func(e *encryptedPrivateKey) { e.Algorithm.Params.KDF.Params.Iterations = 100_000_000 },
		func(e *encryptedPrivateKey) { e.Algorithm.Params.KDF.Params.Iterations = 10 },
		func(e *encryptedPrivateKey) { e.Algorithm.Params.KDF.Params.Salt = nil },
		func(e *encryptedPrivateKey) { e.Algorithm.Params.KDF.Params.PRF.Algorithm = oidPBES2 },
		func(e *encryptedPrivateKey) { e.Algorithm.Params.Cipher.IV = []byte{1} },
		func(e *encryptedPrivateKey) { e.Data = e.Data[1:] },
	} {
		var envelope encryptedPrivateKey
		_, err = asn1.Unmarshal(block.Bytes, &envelope)
		require.NoError(t, err)
		mutate(&envelope)
		der, err := asn1.Marshal(envelope)
		require.NoError(t, err)
		_, err = ParseKeyPEM(pem.EncodeToMemory(&pem.Block{Type: encryptedKeyLabel, Bytes: der}), pass)
		require.Error(t, err)
	}
}
