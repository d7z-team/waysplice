package issuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"time"

	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/pki/renewal"
)

var (
	ErrDenied       = errors.New("certificate operation denied")
	ErrCannotExtend = errors.New("issuer chain cannot extend validity")
	ErrExpired      = errors.New("certificate expired without a committed successor")
)

// ChainPEM encodes a leaf-first chain, optionally including the ordinary root.
func ChainPEM(chain []*x509.Certificate, includeRoot bool) []byte {
	var out []byte
	for i, c := range chain {
		if !includeRoot && i == len(chain)-1 && pki.ValidateRoot(c) == nil {
			break
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func (s *Store) revoked(c *x509.Certificate) bool {
	_, ok := s.withdrawn[c.SerialNumber.String()]
	return ok
}

// IssueNode records an independently approved, address-free identity.
func (s *Store) IssueNode(ctx context.Context, csr *x509.CertificateRequest, approved pki.PeerID, profile pki.NodeProfile) ([]byte, error) {
	return s.issue(ctx, approved, func() (*x509.Certificate, error) {
		return s.authority.IssueNode(csr, approved, profile.NotBefore, s.limitValidity(profile.NotAfter))
	})
}

// IssueCA records an independently approved subordinate authority.
func (s *Store) IssueCA(ctx context.Context, csr *x509.CertificateRequest, approved pki.PeerID, profile pki.CAProfile) ([]byte, error) {
	return s.issue(ctx, approved, func() (*x509.Certificate, error) {
		profile.NotAfter = s.limitValidity(profile.NotAfter)
		return s.authority.IssueCA(csr, profile, approved)
	})
}

// IssueGrant records an approved authorization without consulting identity services.
func (s *Store) IssueGrant(ctx context.Context, csr *x509.CertificateRequest, profile pki.GrantProfile) ([]byte, error) {
	return s.issue(ctx, profile.PublicKeyHash, func() (*x509.Certificate, error) {
		for _, certs := range []map[string]*x509.Certificate{s.allocations[profile.IPv4], s.allocations[profile.IPv6]} {
			for _, c := range certs {
				peer, err := pki.NewPeerID(c.PublicKey)
				if err != nil {
					return nil, err
				}
				if time.Now().Before(c.NotAfter) && !s.revoked(c) && peer != profile.PublicKeyHash {
					return nil, errors.New("primary address already allocated to another key")
				}
			}
		}
		profile.NotAfter = s.limitValidity(profile.NotAfter)
		return s.authority.IssueGrant(csr, profile)
	})
}

func (s *Store) issue(ctx context.Context, approved pki.PeerID, build func() (*x509.Certificate, error)) ([]byte, error) {
	var result []byte
	err := s.withState(ctx, func() error {
		if s.blocked[approved] {
			return ErrDenied
		}
		if err := s.authority.Validate(time.Now()); err != nil {
			return err
		}
		return s.mutate(ctx, "issue", false, func(r *record) error {
			c, err := build()
			if err != nil {
				return err
			}
			r.Certificate = c.Raw
			result = ChainPEM(append([]*x509.Certificate{c}, s.authority.Chain...), false)
			return nil
		})
	})
	return result, err
}

// Renew verifies a target-bound proof and commits at most one successor.
func (s *Store) Renew(ctx context.Context, request renewal.Request) (renewal.Response, error) {
	issuerID, targetID, key, err := request.Verify()
	if err != nil {
		return renewal.Response{}, ErrDenied
	}
	peer, err := pki.NewPeerID(key)
	if err != nil {
		return renewal.Response{}, ErrDenied
	}
	var result renewal.Response
	err = s.withState(ctx, func() error {
		if issuerID != renewal.Fingerprint(s.authority.Chain[0].Raw) || s.blocked[peer] {
			return ErrDenied
		}
		target := s.certificates[targetID]
		if target == nil || target.IsCA || sha256.Sum256(target.RawSubjectPublicKeyInfo) != peer {
			return ErrDenied
		}
		// Fetching a committed result grants no new validity, even after the old leaf expires.
		if nextID := s.successors[targetID]; nextID != "" {
			next := s.certificates[nextID]
			if next == nil || s.revoked(next) {
				return ErrDenied
			}
			result = s.renewalResponse(next)
			return nil
		}
		now := time.Now().UTC().Truncate(time.Second)
		if s.revoked(target) {
			return ErrDenied
		}
		if now.Before(target.NotBefore) || !now.Before(target.NotAfter) {
			return ErrExpired
		}
		if err := s.authority.Validate(now); err != nil {
			return err
		}
		if now.Before(renewal.WindowStart(target)) {
			result = s.renewalResponse(target)
			return nil
		}
		end := s.limitValidity(now.Add(target.NotAfter.Sub(target.NotBefore)))
		if !end.After(target.NotAfter) {
			return ErrCannotExtend
		}
		return s.mutate(ctx, "renew", false, func(r *record) error {
			template := *target
			template.Raw = nil
			template.RawTBSCertificate = nil
			n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
			if err != nil {
				return err
			}
			n.Add(n, big.NewInt(1))
			template.SerialNumber = n
			template.NotBefore = now
			template.NotAfter = end
			template.ExtraExtensions = target.Extensions
			r.Certificate, err = x509.CreateCertificate(rand.Reader, &template, s.authority.Chain[0], target.PublicKey, s.authority.Signer)
			if err != nil {
				return err
			}
			next, err := x509.ParseCertificate(r.Certificate)
			if err != nil {
				return err
			}
			if err := validateIssuedProfile(next, s.authority.Chain); err != nil {
				return err
			}
			r.Predecessor = target.Raw
			result = s.renewalResponse(next)
			return nil
		})
	})
	return result, err
}

func (s *Store) renewalResponse(leaf *x509.Certificate) renewal.Response {
	response := renewal.Response{Chain: [][]byte{bytes.Clone(leaf.Raw)}, RenewAfter: renewal.WindowStart(leaf)}
	for _, c := range s.authority.Chain {
		if pki.ValidateRoot(c) == nil {
			break
		}
		response.Chain = append(response.Chain, bytes.Clone(c.Raw))
	}
	return response
}

func (s *Store) limitValidity(end time.Time) time.Time {
	for _, c := range s.authority.Chain {
		if c.NotAfter.Before(end) {
			end = c.NotAfter
		}
	}
	return end
}
