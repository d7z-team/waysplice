// Package renewal defines signed, idempotent certificate renewal requests.
package renewal

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"time"
)

// Identity and Grant name independently renewed credential roles.
const (
	Identity = "identity"
	Grant    = "grant"
)

// MaxMessage bounds encoded renewal requests and responses.
const MaxMessage = 128 << 10

var bindingOID = asn1.ObjectIdentifier{1, 2, 840, 113556, 1, 8000, 2554, 0x6823, 0xcd53, 0xe1ed, 0x409b, 0x96d5, 0x90ce56, 0xaa0c3b, 2}

type binding struct {
	Version        int
	Purpose        string
	Issuer, Target []byte
}

// Request contains a CSR binding possession of the target key to one renewal.
type Request struct {
	CSR []byte `json:"csr"`
}

// Response contains the committed leaf-first chain and its renewal window.
type Response struct {
	Chain      [][]byte  `json:"chain"`
	RenewAfter time.Time `json:"renew_after"`
}

// Fingerprint encodes the SHA-256 digest of certificate DER as lowercase hexadecimal.
func Fingerprint(der []byte) string {
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:])
}

// WindowStart schedules renewal after two thirds of the signed lifetime.
func WindowStart(c *x509.Certificate) time.Time {
	return c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 3 * 2)
}

// NewRequest signs a request for one issuer and registered target certificate.
func NewRequest(key crypto.Signer, issuer, target []byte) (Request, error) {
	issuerHash, targetHash := sha256.Sum256(issuer), sha256.Sum256(target)
	value, err := asn1.Marshal(binding{1, "waysplice-renew", issuerHash[:], targetHash[:]})
	if err != nil {
		return Request{}, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{ExtraExtensions: []pkix.Extension{{Id: bindingOID, Value: value}}}, key)
	return Request{CSR: der}, err
}

// Verify authenticates the binding and returns its issuer, target and public key.
func (r Request) Verify() (string, string, crypto.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(r.CSR)
	if err != nil {
		return "", "", nil, err
	}
	if err = csr.CheckSignature(); err != nil {
		return "", "", nil, err
	}
	if len(csr.Extensions) != 1 || !csr.Extensions[0].Id.Equal(bindingOID) {
		return "", "", nil, errors.New("missing renewal binding")
	}
	var b binding
	rest, err := asn1.Unmarshal(csr.Extensions[0].Value, &b)
	if err != nil || len(rest) != 0 || b.Version != 1 || b.Purpose != "waysplice-renew" || len(b.Issuer) != sha256.Size || len(b.Target) != sha256.Size {
		return "", "", nil, errors.New("invalid renewal binding")
	}
	return hex.EncodeToString(b.Issuer), hex.EncodeToString(b.Target), csr.PublicKey, nil
}
