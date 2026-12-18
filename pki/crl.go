package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// MaxCRLBytes is the maximum size of a signed full CRL in DER form.
const MaxCRLBytes = 16 << 20

// ErrCRLTooLarge indicates that a list cannot be distributed to verifiers.
var ErrCRLTooLarge = errors.New("CRL exceeds the 16 MiB DER limit")

// ParseFullCRL verifies a direct, unpartitioned X.509 CRL in PEM or DER.
// The caller enforces freshness and monotonic updates against its accepted list.
func ParseFullCRL(data []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	if len(data) > MaxCRLBytes*3/2 {
		return nil, ErrCRLTooLarge
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("expected one PEM CRL")
		}
		data = block.Bytes
	}
	if len(data) > MaxCRLBytes {
		return nil, ErrCRLTooLarge
	}
	list, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, err
	}
	if issuer == nil || !bytes.Equal(data, list.Raw) || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || len(list.AuthorityKeyId) > 0 && !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, errors.New("unexpected CRL issuer or trailing data")
	}
	if issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, errors.New("issuer lacks cRLSign usage")
	}
	if err := list.CheckSignatureFrom(issuer); err != nil {
		return nil, err
	}
	if list.Number == nil || list.Number.Sign() < 0 || !list.NextUpdate.After(list.ThisUpdate) {
		return nil, errors.New("invalid CRL number or update window")
	}
	for _, ext := range list.Extensions {
		if ext.Critical || ext.Id.Equal([]int{2, 5, 29, 27}) || ext.Id.Equal([]int{2, 5, 29, 28}) {
			return nil, fmt.Errorf("unsupported CRL extension %s", ext.Id)
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			if ext.Critical || ext.Id.Equal([]int{2, 5, 29, 29}) {
				return nil, fmt.Errorf("unsupported CRL entry extension %s", ext.Id)
			}
		}
		if entry.ReasonCode == 8 {
			return nil, errors.New("removeFromCRL requires a delta CRL")
		}
	}
	return list, nil
}
