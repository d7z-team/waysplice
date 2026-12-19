package pki

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"

	"github.com/youmark/pkcs8"
)

const encryptedKeyLabel = "ENCRYPTED PRIVATE KEY"

var (
	signingKDF = pkcs8.PBKDF2Opts{SaltSize: 16, IterationCount: 600_000, HMACHash: crypto.SHA256}
	oidPBES2   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
)

// Only the PBES2 / PBKDF2 / AES-CBC profile used for local keys is accepted.
type encryptedPrivateKey struct {
	Algorithm struct {
		OID    asn1.ObjectIdentifier
		Params struct {
			KDF struct {
				OID    asn1.ObjectIdentifier
				Params struct {
					Salt       []byte
					Iterations int
					PRF        pkix.AlgorithmIdentifier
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

// EncodeKeyPEM encodes a PKCS#8 private key, optionally encrypted using PBES2.
func EncodeKeyPEM(key crypto.Signer, password string) ([]byte, error) {
	secret := []byte(password)
	defer clear(secret)
	der, err := pkcs8.MarshalPrivateKey(key, secret, &pkcs8.Opts{Cipher: pkcs8.AES256CBC, KDFOpts: signingKDF})
	if err != nil {
		return nil, err
	}
	defer clear(der)
	label := "PRIVATE KEY"
	if len(password) != 0 {
		label = encryptedKeyLabel
	}
	data := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
	if err := limits.KeyFile.Check(len(data)); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// ParseKeyPEM decodes one plain or PBES2-encrypted PKCS#8 PEM signing key.
func ParseKeyPEM(data []byte, password string) (crypto.Signer, error) {
	if !bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		der, err := keyfile.Decode(data, "PRIVATE KEY")
		if err != nil {
			return nil, err
		}
		defer clear(der)
		return keyfile.ParseDER(der)
	}
	der, err := keyfile.Decode(data, encryptedKeyLabel)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	var envelope encryptedPrivateKey
	if rest, err := asn1.Unmarshal(der, &envelope); err != nil || len(rest) != 0 || !envelope.Algorithm.OID.Equal(oidPBES2) {
		return nil, errors.New("expected a PBES2 encrypted private key")
	}
	params := &envelope.Algorithm.Params
	if !params.KDF.OID.Equal(signingKDF.OID()) || !params.Cipher.OID.Equal(pkcs8.AES256CBC.OID()) {
		return nil, errors.New("expected PBKDF2 and AES-256-CBC for the key")
	}
	kdf := &params.KDF.Params
	canonical, err := asn1.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, der) || len(password) == 0 ||
		len(kdf.Salt) != signingKDF.SaltSize || kdf.Iterations < signingKDF.IterationCount || kdf.Iterations > 2_000_000 ||
		!kdf.PRF.Algorithm.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}) || !bytes.Equal(kdf.PRF.Parameters.FullBytes, asn1.NullBytes) {
		return nil, errors.New("invalid key derivation parameters")
	}
	if len(params.Cipher.IV) != aes.BlockSize || len(envelope.Data) == 0 || len(envelope.Data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES-CBC parameters for the key")
	}
	secret := []byte(password)
	defer clear(secret)
	key, err := pkcs8.ParsePKCS8PrivateKey(der, secret)
	if err != nil {
		return nil, fmt.Errorf("unlock key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key required")
	}
	return signer, nil
}
