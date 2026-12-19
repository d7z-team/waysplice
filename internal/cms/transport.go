package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

// WithoutClusterCA preserves every certificate except the one pinned by the cluster.
// The signature still covers the digest of the complete set.
func WithoutClusterCA(der []byte, ca *x509.Certificate) (SignedData, error) {
	s, err := Parse(der)
	if err != nil {
		return SignedData{}, err
	}
	before := len(s.Certificates)
	s.Certificates = slices.DeleteFunc(s.Certificates, func(c asn1.RawValue) bool {
		return bytes.Equal(c.FullBytes, ca.Raw)
	})
	if len(s.Certificates) == 0 || len(s.Certificates) != before-1 {
		return SignedData{}, errors.New("expected one cluster CA in CMS")
	}
	return s, nil
}

func Forward(der []byte, ca *x509.Certificate) ([]byte, error) {
	s, err := WithoutClusterCA(der, ca)
	if err != nil {
		return nil, err
	}
	return s.Marshal()
}

// Restore reconstructs the canonical object for signature verification.
// Only the authenticating session can supply the entire certificate set.
func Restore(wire []byte, ca *x509.Certificate, nodes, grants []*x509.Certificate) ([]byte, error) {
	s, err := Parse(wire)
	if err != nil {
		return nil, err
	}
	if s.Certificates == nil {
		if len(nodes) == 0 || len(grants) == 0 {
			return nil, errors.New("missing CMS session credentials")
		}
		for _, chain := range [][]*x509.Certificate{nodes, grants} {
			for _, c := range chain {
				s.Certificates = append(s.Certificates, asn1.RawValue{FullBytes: c.Raw})
			}
		}
	} else {
		for _, c := range s.Certificates {
			if bytes.Equal(c.FullBytes, ca.Raw) {
				return nil, errors.New("unexpected cluster CA in CMS")
			}
		}
		s.Certificates = append(s.Certificates, asn1.RawValue{FullBytes: ca.Raw})
	}
	der, err := s.Marshal()
	if len(der) > protocol.MaxControlFrame {
		return nil, errors.New("oversized restored CMS")
	}
	return der, err
}
