// Package cms encodes the canonical SignedData envelope shared by PKI and mesh transports.
package cms

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"gopkg.d7z.net/waysplice/internal/protocol"
)

var (
	DataOID   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSigned = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

type ContentInfo struct {
	Type    asn1.ObjectIdentifier
	Payload []byte `asn1:"explicit,tag:0"`
}

type IssuerSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type SignerInfo struct {
	Version   int
	SID       IssuerSerial
	Digest    pkix.AlgorithmIdentifier
	Attrs     asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
}

type SignedData struct {
	Version      int
	Digests      []pkix.AlgorithmIdentifier `asn1:"set"`
	Content      ContentInfo
	Certificates []asn1.RawValue `asn1:"optional,set,tag:0"`
	CRLs         []asn1.RawValue `asn1:"optional,set,tag:1"`
	Signers      []SignerInfo    `asn1:"set"`
}

func ReadDER(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing DER data")
	}
	return nil
}

type envelope struct {
	Type asn1.ObjectIdentifier
	Data SignedData `asn1:"explicit,tag:0"`
}

func (s SignedData) Marshal() ([]byte, error) {
	return asn1.Marshal(envelope{oidSigned, s})
}

func Parse(b []byte) (SignedData, error) {
	var e envelope
	if len(b) > protocol.MaxControlFrame || ReadDER(b, &e) != nil || !e.Type.Equal(oidSigned) ||
		e.Data.Version != 1 || !e.Data.Content.Type.Equal(DataOID) {
		return SignedData{}, errors.New("invalid CMS SignedData")
	}
	s := e.Data
	canonical, err := s.Marshal()
	if err != nil || !bytes.Equal(canonical, b) {
		return s, errors.New("noncanonical SignedData")
	}
	return s, nil
}
