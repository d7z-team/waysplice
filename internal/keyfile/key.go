// Package keyfile reads bounded PKCS#8 private keys and PKIX public keys.
package keyfile

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"gopkg.d7z.net/waysplice/internal/limits"
)

// Encrypted identifies a PKCS#8 encrypted PEM block before requesting a password.
func Encrypted(data []byte) bool {
	return bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
}

func Decode(data []byte, label string) ([]byte, error) {
	limit := limits.KeyFile
	if label == "PUBLIC KEY" {
		limit = limits.CertificateFile
	}
	if err := limit.Check(len(data)); err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("-----BEGIN "+label+"-----")) && bytes.Count(data, []byte("-----BEGIN ")) == 1 {
		block, rest := pem.Decode(data)
		if block != nil {
			if block.Type == label && len(block.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0 {
				return block.Bytes, nil
			}
			clear(block.Bytes)
		}
	}
	return nil, errors.New("expected one " + label)
}

// ParseDER rejects trailing objects that x509.ParsePKCS8PrivateKey would ignore.
func ParseDER(der []byte) (crypto.Signer, error) {
	if err := limits.KeyFile.Check(len(der)); err != nil {
		return nil, err
	}
	if rest, err := asn1.Unmarshal(der, new(asn1.RawValue)); err != nil || len(rest) != 0 {
		return nil, errors.New("expected a single DER key")
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing key required")
	}
	return signer, nil
}
