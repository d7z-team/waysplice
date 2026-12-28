package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

// Object is immutable. Only DER survives the exchange for hashing and policy review.
type Object struct {
	DER     []byte
	data    *SignedData
	forward []byte
	pinned  *x509.Certificate
}

func (o Object) parsed() (SignedData, error) {
	if o.data != nil {
		return *o.data, nil
	}
	return Parse(o.DER)
}

func (o Object) WithoutClusterCA(ca *x509.Certificate) (SignedData, error) {
	s, err := o.parsed()
	if err != nil {
		return SignedData{}, err
	}
	if o.data != nil {
		s.Certificates = slices.Clone(s.Certificates)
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

func (o Object) Forward(ca *x509.Certificate) ([]byte, error) {
	if o.forward != nil && o.pinned.Equal(ca) {
		return o.forward, nil
	}
	s, err := o.WithoutClusterCA(ca)
	if err != nil {
		return nil, err
	}
	return s.Marshal()
}

// Restore checks the wire DER before restoring certificates. Only the
// authenticating session can supply the entire certificate set.
func Restore(wire []byte, ca *x509.Certificate, nodes, grants []*x509.Certificate) (Object, error) {
	s, err := Parse(wire)
	if err != nil {
		return Object{}, err
	}
	var forward []byte
	if s.Certificates == nil {
		if len(nodes) == 0 || len(grants) == 0 {
			return Object{}, errors.New("missing CMS session credentials")
		}
		for _, chain := range [][]*x509.Certificate{nodes, grants} {
			for _, c := range chain {
				s.Certificates = append(s.Certificates, raw(c.Raw))
			}
		}
	} else {
		for _, c := range s.Certificates {
			if bytes.Equal(c.FullBytes, ca.Raw) {
				return Object{}, errors.New("unexpected cluster CA in CMS")
			}
		}
		s.Certificates = append(s.Certificates, raw(ca.Raw))
		forward = wire
	}
	der, err := s.Marshal()
	if err != nil {
		return Object{}, err
	}
	if len(der) > protocol.MaxControlFrame {
		return Object{}, errors.New("oversized restored CMS")
	}
	return Object{DER: der, data: &s, forward: forward, pinned: ca}, nil
}
