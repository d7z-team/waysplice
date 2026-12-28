package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
)

// MaxDocument is the largest DER object accepted by the mesh CMS profile.
const MaxDocument = protocol.MaxControlFrame

// ErrDocumentTooLarge means the content or its CMS envelope exceeds the allowed size.
var ErrDocumentTooLarge = cms.ErrDocumentTooLarge

// MaxSignatureSize returns the largest encoded signature for a supported
// mesh key, or zero for an unsupported key.
func MaxSignatureSize(pub crypto.PublicKey) int {
	return cms.MaxSignatureSize(pub)
}

// SignLookup signs the digest of a mesh lookup using the introduction's key.
func SignLookup(key crypto.Signer, digest [sha256.Size]byte) ([]byte, error) {
	a, err := cms.AlgorithmFor(key.Public())
	if err != nil {
		return nil, err
	}
	return crypto.SignMessage(key, rand.Reader, append([]byte(protocol.LookupDomain), digest[:]...), a.Prehash)
}

// VerifyLookup verifies a lookup against the signer of its authenticated introduction.
func VerifyLookup(leaf *x509.Certificate, digest [sha256.Size]byte, signature []byte) error {
	a, err := cms.AlgorithmFor(leaf.PublicKey)
	if err != nil {
		return err
	}
	return leaf.CheckSignature(a.Signature, append([]byte(protocol.LookupDomain), digest[:]...), signature)
}

// SignObject creates an encapsulated CMS signature bound to its publisher, network and purpose.
func SignObject(network, kind string, body []byte, cert tls.Certificate) ([]byte, error) {
	return encodeObject(network, kind, body, cert, true, MaxDocument)
}

// CheckObjectSize checks that the complete CMS envelope fits limit, even
// with the largest signature for the key. It does not invoke the private signer.
func CheckObjectSize(network, kind string, body []byte, cert tls.Certificate, limit int) error {
	_, err := encodeObject(network, kind, body, cert, false, limit)
	return err
}

func encodeObject(network, kind string, body []byte, cert tls.Certificate, sign bool, limit int) ([]byte, error) {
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
	cert.Leaf = leaf
	object, err := cms.Encode(network, kind, body, cert, sign, limit)
	return object.DER, err
}

// VerifyObjectSignature checks the CMS signature, domain and certificate set.
// Pass the returned certificates to [VerifyObjectSigner] to verify cluster membership.
func VerifyObjectSignature(der []byte, network, kind string) ([]byte, []*x509.Certificate, error) {
	return (cms.Object{DER: der}).Verify(network, kind)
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
