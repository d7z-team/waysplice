// Package pki supports X.509 certificate issuance and verification and CMS signatures for mesh objects.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/internal/limits"
)

func ValidName(s string) bool {
	return len(s) > 0 && len(s) <= 128 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

func singleDER(data []byte, label string) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		return data, nil
	}
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN "+label+"-----")) && bytes.Count(trimmed, []byte("-----BEGIN ")) == 1 {
		block, rest := pem.Decode(trimmed)
		if block != nil && block.Type == label && len(bytes.TrimSpace(rest)) == 0 {
			return block.Bytes, nil
		}
	}
	return nil, errors.New("expected one " + label)
}

// ParseCertificatesPEM reads one or more PEM certificates in the order supplied.
func ParseCertificatesPEM(b []byte) ([]*x509.Certificate, error) {
	if err := limits.CertificateFile.Check(len(b)); err != nil {
		return nil, err
	}
	// pem.Decode can skip a damaged block and return a later certificate.
	blocks := bytes.Count(b, []byte("-----BEGIN "))
	var out []*x509.Certificate
	for len(bytes.TrimSpace(b)) > 0 {
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("expected PEM certificate")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		b = rest
	}
	if len(out) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	if len(out) != blocks {
		return nil, errors.New("malformed PEM chain")
	}
	return out, nil
}

// ParseChain parses a leaf-first TLS chain with one DER certificate per element.
func ParseChain(der [][]byte) ([]*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	chain := make([]*x509.Certificate, len(der))
	for i, b := range der {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, err
		}
		chain[i] = c
	}
	return chain, nil
}

// VerifyGrant builds ordinary PKIX paths and checks the expected identity, usage and mesh delegation on each path.
func VerifyGrant(chain []*x509.Certificate, roots *x509.CertPool, cluster Cluster, peer PeerID, now time.Time) ([][]*x509.Certificate, error) {
	_, paths, err := verifyGrantIdentity(chain, roots, cluster, peer, now)
	return paths, err
}

func verifyGrantIdentity(chain []*x509.Certificate, roots *x509.CertPool, cluster Cluster, peer PeerID, now time.Time) (Identity, [][]*x509.Certificate, error) {
	if roots == nil || len(chain) == 0 || chain[0] == nil {
		return Identity{}, nil, errors.New("chain and explicit roots required")
	}
	pool := x509.NewCertPool()
	for _, ca := range chain[1:] {
		if ca == nil || !ca.IsCA {
			return Identity{}, nil, errors.New("invalid intermediate CA")
		}
		pool.AddCert(ca)
	}
	leaf := chain[0]
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, CurrentTime: now})
	if err != nil {
		return Identity{}, nil, err
	}
	identity, err := ReadIdentity(leaf)
	if err != nil {
		return Identity{}, nil, err
	}
	if identity.ID != peer {
		return Identity{}, nil, errors.New("unexpected grant key")
	}
	if err := cluster.validateIdentity(identity); err != nil {
		return Identity{}, nil, err
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return Identity{}, nil, errors.New("mesh leaf missing required extended key usage")
	}
	var accepted [][]*x509.Certificate
	for _, path := range paths {
		if slices.ContainsFunc(path, func(cert *x509.Certificate) bool { return !validRevocationProfile(cert) }) {
			continue
		}
		// The pinned cluster CA must be the direct child of the ordinary root.
		if len(path) < 3 || string(path[len(path)-2].Raw) != cluster.certificate || ValidateRoot(path[len(path)-1]) != nil {
			continue
		}
		ca, err := checkDelegation(&identity.Scope, path[1:])
		if err == nil && ca == path[len(path)-2] {
			accepted = append(accepted, path)
		}
	}
	if len(accepted) == 0 {
		return Identity{}, nil, errors.New("mesh chain not authorized")
	}
	return identity, accepted, nil
}

// GenerateKey creates a software signing key suitable for PKCS#8 export.
// Issuance also accepts externally generated crypto.Signer keys.
func GenerateKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "ml-dsa-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ml-dsa-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ml-dsa-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, errors.New("unsupported key generation algorithm")
	}
}

func MatchesKey(key crypto.PrivateKey, c *x509.Certificate) bool {
	signer, ok := key.(crypto.Signer)
	if !ok || c == nil {
		return false
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(c.PublicKey)
}

const nodeCommonName = "mesh node"

var (
	noRevAvail          = asn1.ObjectIdentifier{2, 5, 29, 56}
	authorityInfoAccess = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
)

// RFC 9608 forbids noRevAvail on CAs and alongside a revocation pointer.
func validRevocationProfile(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(noRevAvail):
			if cert.IsCA || ext.Critical || !bytes.Equal(ext.Value, asn1.NullBytes) ||
				len(cert.CRLDistributionPoints)+len(cert.OCSPServer) > 0 {
				return false
			}
		case ext.Id.Equal(authorityInfoAccess) && len(cert.OCSPServer) == 0:
			// crypto/x509 skips non-URI access locations. An OCSP method
			// with no usable location must not silently disable the check.
			var descriptions []struct {
				Method   asn1.ObjectIdentifier
				Location asn1.RawValue
			}
			if rest, err := asn1.Unmarshal(ext.Value, &descriptions); err != nil || len(rest) != 0 {
				return false
			}
			for _, description := range descriptions {
				if description.Method.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}) {
					return false
				}
			}
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 46}):
			if len(cert.CRLDistributionPoints)+len(cert.OCSPServer) == 0 {
				return false
			}
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}):
			if len(cert.CRLDistributionPoints) == 0 {
				return false
			}
		}
	}
	return true
}

var nodeUsage = append(slices.Clone(meshOID), 1)

// ValidateRoot checks the ordinary, self-signed trust anchor for identity and grant chains.
func ValidateRoot(root *x509.Certificate) error {
	if root == nil || !validRevocationProfile(root) || !root.IsCA || root.CheckSignatureFrom(root) != nil || !bytes.Equal(root.RawSubject, root.RawIssuer) || len(root.PermittedIPRanges)+len(root.ExcludedIPRanges) != 0 {
		return errors.New("ordinary self-signed root required")
	}
	if _, present, err := CertificateScope(root); err != nil || present || !hasExactEKUs(root) {
		return errors.New("ordinary root must be free of mesh scope and extended key usages")
	}
	return nil
}

func hasExactEKUs(c *x509.Certificate, usages ...x509.ExtKeyUsage) bool {
	if len(c.ExtKeyUsage) != len(usages) || len(c.UnknownExtKeyUsage) != 0 {
		return false
	}
	for _, usage := range usages {
		if !slices.Contains(c.ExtKeyUsage, usage) {
			return false
		}
	}
	return true
}

func isIdentityCA(ca *x509.Certificate) bool {
	_, scoped, err := CertificateScope(ca)
	return ca.IsCA && validRevocationProfile(ca) && err == nil && !scoped && len(ca.PermittedIPRanges)+len(ca.ExcludedIPRanges) == 0 &&
		hasExactEKUs(ca, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth)
}

func validateIdentityIssuers(chain []*x509.Certificate) error {
	if err := ValidateRoot(chain[len(chain)-1]); err != nil {
		return err
	}
	for _, ca := range chain[:len(chain)-1] {
		if !isIdentityCA(ca) {
			return errors.New("identity CA requires only clientAuth and serverAuth usages and no network scope")
		}
	}
	return nil
}

// VerifyNode returns identity paths to the pinned root through identity CAs.
func VerifyNode(chain []*x509.Certificate, root *x509.Certificate, usage x509.ExtKeyUsage, now time.Time) (PeerID, [][]*x509.Certificate, error) {
	if len(chain) == 0 {
		return PeerID{}, nil, errors.New("empty identity chain")
	}
	leaf := chain[0]
	if err := ValidateRoot(root); err != nil {
		return PeerID{}, nil, err
	}
	if leaf == nil || !validRevocationProfile(leaf) || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		leaf.Subject.CommonName != nodeCommonName || len(leaf.Subject.Names) != 1 ||
		len(leaf.UnknownExtKeyUsage) != 1 || !leaf.UnknownExtKeyUsage[0].Equal(nodeUsage) ||
		len(leaf.ExtKeyUsage) != 2 || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		(usage != x509.ExtKeyUsageClientAuth && usage != x509.ExtKeyUsageServerAuth) {
		return PeerID{}, nil, errors.New("invalid node certificate profile")
	}
	// Keep the wire leaf free of SANs and mesh authorization extensions.
	for _, e := range leaf.Extensions {
		oid := e.Id
		if oid.Equal(authorityInfoAccess) || oid.Equal(noRevAvail) {
			continue
		}
		if len(oid) == 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29 {
			switch oid[3] {
			case 14, 15, 19, 31, 35, 37:
				continue
			}
		}
		return PeerID{}, nil, errors.New("unexpected node certificate extension")
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, ca := range chain[1:] {
		if ca == nil || !ca.IsCA {
			return PeerID{}, nil, errors.New("invalid identity intermediate")
		}
		if isIdentityCA(ca) {
			intermediates.AddCert(ca)
		}
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil {
		return PeerID{}, nil, err
	}
	id, err := NewPeerID(leaf.PublicKey)
	return id, paths, err
}
