package issuer

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"gopkg.d7z.net/waysplice/pki"

	"github.com/youmark/pkcs8"
)

const encryptedKeyLabel = "ENCRYPTED PRIVATE KEY"

var (
	signingKDF = pkcs8.PBKDF2Opts{SaltSize: 16, IterationCount: 600_000, HMACHash: crypto.SHA256}
	oidPBES2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
)

// Only the PBES2 / PBKDF2 / AES-CBC profile used for local CA keys is accepted.
type encryptedPrivateKey struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params struct {
			KDF struct {
				OID    asn1.ObjectIdentifier
				Params struct {
					Salt       []byte
					Iterations int
				}
			}
			Cipher struct {
				OID asn1.ObjectIdentifier
				IV  []byte
			}
		}
	}
	Data []byte
}

// EncodeKey encodes a PKCS#8 private key, optionally encrypted using PBES2.
func EncodeKey(key crypto.Signer, password string) ([]byte, error) {
	der, err := pkcs8.MarshalPrivateKey(key, []byte(password), &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
	if err != nil {
		return nil, err
	}
	label := "PRIVATE KEY"
	if password != "" {
		label = encryptedKeyLabel
	}
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}), nil
}

// ParseKey decodes one plain or PBES2-encrypted PKCS#8 PEM signing key.
func ParseKey(data []byte, password string) (crypto.Signer, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PKCS#8 private key")
	}
	if block.Type != encryptedKeyLabel {
		return pki.ParseKeyPEM(data)
	}
	der := block.Bytes
	var envelope encryptedPrivateKey
	if rest, err := asn1.Unmarshal(der, &envelope); err != nil || len(rest) != 0 || !envelope.Algorithm.OID.Equal(oidPBES2) {
		return nil, errors.New("expected a PBES2 encrypted private key")
	}
	params := &envelope.Algorithm.Params
	if !params.KDF.OID.Equal(signingKDF.OID()) || !params.Cipher.OID.Equal(pkcs8.AES256CBC.OID()) {
		return nil, errors.New("expected PBKDF2 and AES-256-CBC for the CA key")
	}
	kdf := &params.KDF.Params
	if kdf.Iterations < 1 || kdf.Iterations > 10_000_000 {
		return nil, errors.New("invalid CA key derivation parameters")
	}
	if len(params.Cipher.IV) != aes.BlockSize || len(envelope.Data) == 0 || len(envelope.Data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC parameters for the CA key")
	}
	key, err := pkcs8.ParsePKCS8PrivateKey(der, []byte(password))
	if err != nil {
		return nil, fmt.Errorf("unlock CA key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key required")
	}
	return signer, nil
}
