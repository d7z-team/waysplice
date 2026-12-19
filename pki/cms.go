package pki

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
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/internal/protocol"

	_ "crypto/sha512"
)

// MaxDocument is the largest DER object accepted by the mesh CMS profile.
const MaxDocument = protocol.MaxControlFrame

// ErrDocumentTooLarge means the content or its CMS envelope exceeds the allowed size.
var ErrDocumentTooLarge = errors.New("oversized CMS document")

var (
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidEd            = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMLDSA44       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
)

type algorithm = pkix.AlgorithmIdentifier

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

func raw(b []byte) asn1.RawValue { return asn1.RawValue{FullBytes: b} }

func validAlg(a algorithm, oid asn1.ObjectIdentifier) bool {
	return a.Algorithm.Equal(oid) && len(a.Parameters.FullBytes) == 0
}

type cmsAlgorithm struct {
	oid       asn1.ObjectIdentifier
	signature x509.SignatureAlgorithm
	digest    crypto.Hash
	prehash   crypto.Hash
}

func objectAlgorithm(pub crypto.PublicKey) (cmsAlgorithm, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return cmsAlgorithm{oidEd, x509.PureEd25519, crypto.SHA512, 0}, nil
	case *ecdsa.PublicKey:
		return cmsAlgorithm{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, x509.ECDSAWithSHA256, crypto.SHA256, crypto.SHA256}, nil
	case *rsa.PublicKey:
		return cmsAlgorithm{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, x509.SHA256WithRSA, crypto.SHA256, crypto.SHA256}, nil
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return cmsAlgorithm{oidMLDSA44, x509.MLDSA44, crypto.SHA512, 0}, nil
		case mldsa.MLDSA65():
			return cmsAlgorithm{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, x509.MLDSA65, crypto.SHA512, 0}, nil
		case mldsa.MLDSA87():
			return cmsAlgorithm{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, x509.MLDSA87, crypto.SHA512, 0}, nil
		}
	}
	return cmsAlgorithm{}, errors.New("unsupported CMS key")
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

// SignLookup signs the digest of a mesh lookup using the introduction's key.
func SignLookup(key crypto.Signer, digest [sha256.Size]byte) ([]byte, error) {
	a, err := objectAlgorithm(key.Public())
	if err != nil {
		return nil, err
	}
	return crypto.SignMessage(key, rand.Reader, append([]byte(protocol.LookupDomain), digest[:]...), a.prehash)
}

// VerifyLookup verifies a lookup against the signer of its authenticated introduction.
func VerifyLookup(leaf *x509.Certificate, digest [sha256.Size]byte, signature []byte) error {
	a, err := objectAlgorithm(leaf.PublicKey)
	if err != nil {
		return err
	}
	return leaf.CheckSignature(a.signature, append([]byte(protocol.LookupDomain), digest[:]...), signature)
}

func (a cmsAlgorithm) digestID() algorithm {
	if a.digest == crypto.SHA512 {
		return algorithm{Algorithm: oidSHA512}
	}
	return algorithm{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}
}

func (a cmsAlgorithm) attributes(payload []byte) (signed, tagged []byte, err error) {
	h := a.digest.New()
	h.Write(payload)
	d, _ := asn1.Marshal(h.Sum(nil))
	ct, _ := asn1.Marshal(cms.DataOID)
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

// SignObject creates an encapsulated CMS signature bound to its publisher, network and purpose.
func SignObject(network, kind string, body []byte, cert tls.Certificate) ([]byte, error) {
	return encodeObject(network, kind, body, cert, true, MaxDocument)
}

// CheckObjectSize checks that the complete CMS envelope fits limit, even
// with the largest signature for the key. It does not invoke the private signer.
func CheckObjectSize(network, kind string, body []byte, cert tls.Certificate, limit int) error {
	_, err := encodeObject(network, kind, body, cert, false, min(limit, MaxDocument))
	return err
}

func encodeObject(network, kind string, body []byte, cert tls.Certificate, sign bool, limit int) ([]byte, error) {
	if len(body) > MaxDocument {
		return nil, &limits.Error{Object: kind, Actual: len(body), Limit: limit, Cause: ErrDocumentTooLarge}
	}
	if !ValidName(network) || !ValidName(kind) || len(cert.Certificate) == 0 {
		return nil, errors.New("invalid object or signing credential")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	if sign && !MatchesKey(cert.PrivateKey, leaf) {
		return nil, errors.New("signing key mismatch")
	}
	a, err := objectAlgorithm(leaf.PublicKey)
	if err != nil {
		return nil, err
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
			return nil, err
		}
	}
	payload, err := asn1.Marshal(signedContent{network, kind, hash[:], evidence[:], body})
	if err != nil {
		return nil, err
	}
	attrs, tagged, err := a.attributes(payload)
	if err != nil {
		return nil, err
	}
	var sig []byte
	if sign {
		sig, err = crypto.SignMessage(cert.PrivateKey.(crypto.Signer), rand.Reader, attrs, a.prehash)
	} else {
		sig = make([]byte, MaxSignatureSize(leaf.PublicKey))
	}
	if err != nil {
		return nil, err
	}
	sigAlg := algorithm{Algorithm: a.oid}
	if a.signature == x509.SHA256WithRSA {
		sigAlg.Parameters = asn1.NullRawValue
	}
	si := cms.SignerInfo{
		Version: 1, SID: cms.IssuerSerial{Issuer: raw(leaf.RawIssuer), Serial: leaf.SerialNumber},
		Digest: a.digestID(), Attrs: raw(tagged), Algorithm: sigAlg, Signature: sig,
	}
	sd := cms.SignedData{
		Version: 1, Digests: []algorithm{a.digestID()},
		Content:      cms.ContentInfo{Type: cms.DataOID, Payload: payload},
		Certificates: certs, Signers: []cms.SignerInfo{si},
	}
	wire, err := sd.Marshal()
	if len(wire) > limit {
		return nil, &limits.Error{Object: kind, Actual: len(wire), Limit: limit, Cause: ErrDocumentTooLarge}
	}
	return wire, err
}

// VerifyObjectSignature checks the CMS signature, domain and certificate set.
// Pass the returned certificates to [VerifyObjectSigner] to verify cluster membership.
func VerifyObjectSignature(der []byte, network, kind string) ([]byte, []*x509.Certificate, error) {
	s, err := cms.Parse(der)
	if err != nil {
		return nil, nil, err
	}
	payload := s.Content.Payload
	var v signedContent
	if len(s.Signers) != 1 || len(s.Digests) != 1 || len(s.CRLs) != 0 {
		return nil, nil, errors.New("expected single-signer CMS")
	}
	if cms.ReadDER(payload, &v) != nil ||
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
	a, err := objectAlgorithm(leaf.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	attrs, tagged, err := a.attributes(payload)
	if err != nil {
		return nil, nil, err
	}
	digest := a.digestID().Algorithm
	if !validAlg(si.Digest, digest) || !validAlg(s.Digests[0], digest) {
		return nil, nil, errors.New("invalid CMS digest")
	}
	params := si.Algorithm.Parameters.FullBytes
	nullRSA := a.signature == x509.SHA256WithRSA && bytes.Equal(params, asn1.NullBytes)
	if !si.Algorithm.Algorithm.Equal(a.oid) || len(params) != 0 && !nullRSA {
		return nil, nil, errors.New("invalid CMS signature algorithm")
	}
	if !bytes.Equal(si.Attrs.FullBytes, tagged) {
		return nil, nil, errors.New("invalid signed attributes")
	}
	if err := leaf.CheckSignature(a.signature, attrs, si.Signature); err != nil {
		return nil, nil, err
	}
	return v.Body, append([]*x509.Certificate{leaf}, extra...), nil
}

// VerifyObjectSigner verifies the node identity and grant attached to a signed mesh object.
// Pass certificates returned by VerifyObjectSignature. Apply host policy to both paths
// and check the returned identity against the publisher authorized for the operation.
func VerifyObjectSigner(certs []*x509.Certificate, root *x509.Certificate, cluster Cluster, now time.Time) (Identity, [][]*x509.Certificate, [][]*x509.Certificate, error) {
	if len(certs) < 2 {
		return Identity{}, nil, nil, errors.New("missing signed membership evidence")
	}
	var node *x509.Certificate
	grant := []*x509.Certificate{certs[0]}
	for _, c := range certs[1:] {
		switch {
		case c == nil:
			return Identity{}, nil, nil, errors.New("nil signer evidence")
		case c.IsCA:
			grant = append(grant, c)
		case node == nil:
			node = c
		default:
			return Identity{}, nil, nil, errors.New("ambiguous node identity")
		}
	}
	peer, nodePaths, err := VerifyNode(append([]*x509.Certificate{node}, grant[1:]...), root, x509.ExtKeyUsageClientAuth, now)
	if err != nil {
		return Identity{}, nil, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	id, paths, err := verifyGrantIdentity(grant, roots, cluster, peer, now)
	if err != nil {
		return Identity{}, nil, nil, err
	}
	return id, nodePaths, paths, nil
}
