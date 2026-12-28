package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"

	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/internal/protocol"

	_ "crypto/sha512"
)

var ErrDocumentTooLarge = errors.New("oversized CMS document")

var (
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMLDSA44       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
)

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

func raw(b []byte) asn1.RawValue { return asn1.RawValue{FullBytes: b} }

func matchesDigest(a pkix.AlgorithmIdentifier, oid asn1.ObjectIdentifier) bool {
	return a.Algorithm.Equal(oid) && len(a.Parameters.FullBytes) == 0
}

type Algorithm struct {
	oid       asn1.ObjectIdentifier
	Signature x509.SignatureAlgorithm
	digest    crypto.Hash
	Prehash   crypto.Hash
}

func AlgorithmFor(pub crypto.PublicKey) (Algorithm, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return Algorithm{oidEd25519, x509.PureEd25519, crypto.SHA512, 0}, nil
	case *ecdsa.PublicKey:
		return Algorithm{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, x509.ECDSAWithSHA256, crypto.SHA256, crypto.SHA256}, nil
	case *rsa.PublicKey:
		return Algorithm{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, x509.SHA256WithRSA, crypto.SHA256, crypto.SHA256}, nil
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return Algorithm{oidMLDSA44, x509.MLDSA44, crypto.SHA512, 0}, nil
		case mldsa.MLDSA65():
			return Algorithm{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, x509.MLDSA65, crypto.SHA512, 0}, nil
		case mldsa.MLDSA87():
			return Algorithm{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, x509.MLDSA87, crypto.SHA512, 0}, nil
		}
	}
	return Algorithm{}, errors.New("unsupported CMS key")
}

// MaxSignatureSize returns the largest encoded signature for a supported
// mesh key, or zero for an unsupported key.
func MaxSignatureSize(pub crypto.PublicKey) int {
	switch key := pub.(type) {
	case ed25519.PublicKey:
		return ed25519.SignatureSize
	case *ecdsa.PublicKey:
		// Both DER integers are positive and smaller than the curve order.
		order := key.Params().N
		sig, _ := asn1.Marshal(struct{ R, S *big.Int }{order, order})
		return len(sig)
	case *rsa.PublicKey:
		return key.Size()
	case *mldsa.PublicKey:
		return key.Parameters().SignatureSize()
	}
	return 0
}

func (a Algorithm) digestID() pkix.AlgorithmIdentifier {
	if a.digest == crypto.SHA512 {
		return pkix.AlgorithmIdentifier{Algorithm: oidSHA512}
	}
	return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}
}

func (a Algorithm) attributes(payload []byte) (signed, tagged []byte, err error) {
	h := a.digest.New()
	h.Write(payload)
	d, _ := asn1.Marshal(h.Sum(nil))
	ct, _ := asn1.Marshal(oidData)
	signed, err = asn1.MarshalWithParams([]attribute{{oidContentType, []asn1.RawValue{raw(ct)}}, {oidMessageDigest, []asn1.RawValue{raw(d)}}}, "set")
	if err != nil {
		return nil, nil, err
	}
	// RFC 5652 section 5.4 signs the DER SET OF and carries it with an implicit [0] tag.
	tagged = bytes.Clone(signed)
	tagged[0] = 0xa0
	return signed, tagged, nil
}

type signedContent struct {
	Network, Kind                       string `asn1:"utf8"`
	Fingerprint, CertificatesHash, Body []byte
}

// The DER SET OF encoding puts the certificate bag in canonical order.
func certificateSetHash(certs []asn1.RawValue) ([sha256.Size]byte, error) {
	set, err := asn1.MarshalWithParams(certs, "set")
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(set), nil
}

// Encode takes a validated signing credential. Preflight uses the largest
// signature for the leaf key without invoking the signer.
func Encode(network, kind string, body []byte, cert tls.Certificate, sign bool, limit int) (Object, error) {
	limit = min(limit, protocol.MaxControlFrame)
	if len(body) > protocol.MaxControlFrame {
		return Object{}, &limits.Error{Object: kind, Actual: len(body), Limit: limit, Cause: ErrDocumentTooLarge}
	}
	leaf := cert.Leaf
	a, err := AlgorithmFor(leaf.PublicKey)
	if err != nil {
		return Object{}, err
	}
	hash := sha256.Sum256(leaf.Raw)
	certs := make([]asn1.RawValue, len(cert.Certificate))
	for i, der := range cert.Certificate {
		certs[i] = raw(der)
	}
	// Size checks only need the fixed width of the certificate set digest.
	var evidence [sha256.Size]byte
	if sign {
		evidence, err = certificateSetHash(certs)
		if err != nil {
			return Object{}, err
		}
	}
	payload, err := asn1.Marshal(signedContent{network, kind, hash[:], evidence[:], body})
	if err != nil {
		return Object{}, err
	}
	attrs, tagged, err := a.attributes(payload)
	if err != nil {
		return Object{}, err
	}
	var sig []byte
	if sign {
		sig, err = crypto.SignMessage(cert.PrivateKey.(crypto.Signer), rand.Reader, attrs, a.Prehash)
	} else {
		sig = make([]byte, MaxSignatureSize(leaf.PublicKey))
	}
	if err != nil {
		return Object{}, err
	}
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: a.oid}
	if a.Signature == x509.SHA256WithRSA {
		sigAlg.Parameters = asn1.NullRawValue
	}
	si := signerInfo{
		Version: 1, SID: issuerSerial{Issuer: raw(leaf.RawIssuer), Serial: leaf.SerialNumber},
		Digest: a.digestID(), Attrs: raw(tagged), Algorithm: sigAlg, Signature: sig,
	}
	sd := SignedData{
		Version: 1, Digests: []pkix.AlgorithmIdentifier{a.digestID()},
		Content:      contentInfo{Type: oidData, Payload: payload},
		Certificates: certs, Signers: []signerInfo{si},
	}
	der, err := sd.Marshal()
	if err != nil {
		return Object{}, err
	}
	if len(der) > limit {
		return Object{}, &limits.Error{Object: kind, Actual: len(der), Limit: limit, Cause: ErrDocumentTooLarge}
	}
	return Object{DER: der, data: &sd}, nil
}

// Verify authenticates the restored certificate set and the signed payload.
// Membership and local policy are checked by the caller.
func (o Object) Verify(network, kind string) ([]byte, []*x509.Certificate, error) {
	s, err := o.parsed()
	if err != nil {
		return nil, nil, err
	}
	payload := s.Content.Payload
	var v signedContent
	if len(s.Signers) != 1 || len(s.Digests) != 1 || len(s.CRLs) != 0 {
		return nil, nil, errors.New("expected single-signer CMS")
	}
	if readDER(payload, &v) != nil ||
		v.Network != network || v.Kind != kind {
		return nil, nil, errors.New("invalid CMS content or domain")
	}
	evidence, err := certificateSetHash(s.Certificates)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(evidence[:], v.CertificatesHash) {
		return nil, nil, errors.New("CMS certificate evidence mismatch")
	}
	si := s.Signers[0]
	var leaf *x509.Certificate
	var extra []*x509.Certificate
	for _, rv := range s.Certificates {
		c, err := x509.ParseCertificate(rv.FullBytes)
		if err != nil {
			return nil, nil, err
		}
		hash := sha256.Sum256(c.Raw)
		if bytes.Equal(hash[:], v.Fingerprint) {
			if leaf != nil {
				return nil, nil, errors.New("duplicate signer")
			}
			leaf = c
		} else {
			extra = append(extra, c)
		}
	}
	if leaf == nil || si.Version != 1 || si.SID.Serial == nil || si.SID.Serial.Cmp(leaf.SerialNumber) != 0 || !bytes.Equal(si.SID.Issuer.FullBytes, leaf.RawIssuer) {
		return nil, nil, errors.New("unknown CMS signer")
	}
	a, err := AlgorithmFor(leaf.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	attrs, tagged, err := a.attributes(payload)
	if err != nil {
		return nil, nil, err
	}
	digest := a.digestID().Algorithm
	if !matchesDigest(si.Digest, digest) || !matchesDigest(s.Digests[0], digest) {
		return nil, nil, errors.New("invalid CMS digest")
	}
	params := si.Algorithm.Parameters.FullBytes
	nullRSA := a.Signature == x509.SHA256WithRSA && bytes.Equal(params, asn1.NullBytes)
	if !si.Algorithm.Algorithm.Equal(a.oid) || len(params) != 0 && !nullRSA {
		return nil, nil, errors.New("invalid CMS signature algorithm")
	}
	if !bytes.Equal(si.Attrs.FullBytes, tagged) {
		return nil, nil, errors.New("invalid signed attributes")
	}
	if err := leaf.CheckSignature(a.Signature, attrs, si.Signature); err != nil {
		return nil, nil, err
	}
	return v.Body, append([]*x509.Certificate{leaf}, extra...), nil
}
