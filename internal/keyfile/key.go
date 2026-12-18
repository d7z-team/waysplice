// Package keyfile reads bounded, single-key PKCS#8 PEM files.
package keyfile

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"os"
)

const limit = 64 << 10

func Read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && len(data) > limit {
		err = errors.New("key file exceeds 64 KiB")
	}
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func Decode(data []byte, label string) ([]byte, error) {
	if len(data) <= limit && bytes.HasPrefix(data, []byte("-----BEGIN "+label+"-----")) && bytes.Count(data, []byte("-----BEGIN ")) == 1 {
		block, rest := pem.Decode(data)
		if block != nil {
			if block.Type == label && len(block.Headers) == 0 && len(bytes.TrimSpace(rest)) == 0 {
				return block.Bytes, nil
			}
			clear(block.Bytes)
		}
	}
	return nil, errors.New("expected one PKCS#8 " + label)
}

// ParseDER rejects trailing objects that x509.ParsePKCS8PrivateKey would ignore.
func ParseDER(der []byte) (crypto.Signer, error) {
	if len(der) > limit {
		return nil, errors.New("key file exceeds 64 KiB")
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
