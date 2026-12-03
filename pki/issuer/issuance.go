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
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/internal/pkihttp"
	"gopkg.d7z.net/waysplice/pki"
)

var (
	ErrDenied       = errors.New("certificate operation denied")
	ErrCannotExtend = errors.New("issuer chain cannot extend validity")
	ErrUnconfirmed  = errors.New("confirm installed successor before renewing again")
)

// ChainPEM encodes a leaf-first chain. Normally the separately installed root is omitted.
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

// IssueRequest contains independently approved public key and certificate permissions.
type IssueRequest struct {
	CSR       *x509.CertificateRequest
	Approved  pki.PeerID
	Role      string
	Profile   pki.CAProfile
	Addresses pki.Addresses
	Identity  []*x509.Certificate
	Replace   *x509.Certificate
}

func (s *Store) revoked(cert *x509.Certificate) bool { return s.withdrawn[cert.SerialNumber.String()] }

func (s *Store) root() *x509.Certificate { return s.authority.Chain[len(s.authority.Chain)-1] }

func (s *Store) validateLeaf(chain []*x509.Certificate, role string, peer pki.PeerID) ([]*x509.Certificate, error) {
	if len(chain) == 0 || chain[0] == nil || chain[0].IsCA {
		return nil, ErrDenied
	}
	var paths [][]*x509.Certificate
	var err error
	switch role {
	case pkihttp.Identity:
		var id pki.PeerID
		id, paths, err = pki.VerifyNode(chain, s.root(), x509.ExtKeyUsageClientAuth, time.Now())
		if err == nil && id != peer {
			err = ErrDenied
		}
		if err == nil {
			_, _, err = pki.VerifyNode(chain, s.root(), x509.ExtKeyUsageServerAuth, time.Now())
		}
	case pkihttp.Grant:
		var cluster *x509.Certificate
		for _, c := range s.authority.Chain {
			scope, present, e := pki.CertificateScope(c)
			if e != nil {
				return nil, e
			}
			if present && scope.Cluster {
				cluster = c
				break
			}
		}
		if cluster == nil {
			return nil, ErrDenied
		}
		plan, e := pki.ReadClusterCA(cluster)
		if e != nil {
			return nil, e
		}
		roots := x509.NewCertPool()
		roots.AddCert(s.root())
		paths, err = pki.VerifyGrant(chain, roots, plan, peer, time.Now())
	default:
		return nil, ErrDenied
	}
	if err != nil || len(paths) == 0 {
		return nil, ErrDenied
	}
	return paths[0], nil
}

func (s *Store) checkRemoteRevocations(ctx context.Context, paths ...[]*x509.Certificate) error {
	for _, path := range paths {
		for i := len(path) - 2; i >= 0; i-- {
			if bytes.Equal(path[i+1].Raw, s.authority.Chain[0].Raw) {
				continue
			}
			if _, err := s.verifier.Check(ctx, path[i:i+2], false); err != nil {
				if errors.Is(err, pkihttp.ErrRevoked) {
					return ErrDenied
				}
				return err
			}
		}
	}
	return nil
}

// Issue signs approved material and commits its receipt before returning it.
func (s *Store) Issue(ctx context.Context, in IssueRequest) ([]byte, error) {
	switch in.Role {
	case "ca":
		if in.Addresses.IPv4.IsValid() || in.Addresses.IPv6.IsValid() || len(in.Identity) > 0 || in.Replace != nil {
			return nil, errors.New("CA issuance takes no leaf addresses, identity proof or replacement")
		}
	case pkihttp.Identity:
		if in.Profile.Scope != nil || len(in.Profile.PermittedIPs) > 0 || in.Addresses.IPv4.IsValid() || in.Addresses.IPv6.IsValid() {
			return nil, errors.New("node certificate takes no network settings")
		}
		if len(in.Identity) > 0 || in.Profile.Subject.String() != "" {
			return nil, errors.New("node identity has a fixed subject and needs no identity proof")
		}
	case pkihttp.Grant:
		if in.Profile.Scope == nil {
			return nil, errors.New("grant scope required")
		}
		if len(in.Profile.PermittedIPs) > 0 {
			return nil, errors.New("-permit-ips requires a CA")
		}
		if in.Profile.Scope.Cluster || len(in.Profile.Scope.AnycastPools) > 0 {
			return nil, errors.New("grant cannot delegate CA permissions")
		}
	default:
		return nil, errors.New("unknown certificate role")
	}
	if in.Role != "ca" && (in.Profile.MaxPathLen != 0 || in.Profile.SignatureAlgorithm != 0) {
		return nil, errors.New("path length and signature algorithm require a CA")
	}
	if in.CSR == nil || in.CSR.CheckSignature() != nil || sha256.Sum256(in.CSR.RawSubjectPublicKeyInfo) != in.Approved {
		return nil, errors.New("CSR signature or approved SPKI fingerprint mismatch")
	}
	if in.Role == pkihttp.Grant {
		path, err := s.validateLeaf(in.Identity, pkihttp.Identity, in.Approved)
		if err != nil {
			return nil, errors.New("valid same-key identity chain required for grant issuance")
		}
		if err = s.checkRemoteRevocations(ctx, path); err != nil {
			return nil, err
		}
	}
	var result []byte
	err := s.withState(ctx, func() error {
		if err := s.authority.Validate(time.Now()); err != nil {
			return err
		}
		if s.list == nil {
			return errors.New("publish initial CRL before issuance")
		}
		if in.Role == pkihttp.Grant {
			if err := s.checkIdentityState(in.Identity, in.Approved); err != nil {
				return err
			}
		}
		for _, c := range s.authority.Chain {
			if in.Profile.NotAfter.After(c.NotAfter) {
				in.Profile.NotAfter = c.NotAfter
			}
		}
		if in.Replace != nil {
			old := in.Replace
			if in.Role == "ca" || old.IsCA || old.CheckSignatureFrom(s.authority.Chain[0]) != nil || !bytes.Equal(old.RawSubjectPublicKeyInfo, in.CSR.RawSubjectPublicKeyInfo) || s.revoked(old) {
				return ErrDenied
			}
			if _, err := s.validateLeaf(append([]*x509.Certificate{old}, s.authority.Chain...), in.Role, in.Approved); err != nil {
				return err
			}
			oldID := pkihttp.Fingerprint(old.Raw)
			if previous := s.predecessors[oldID]; previous != nil && !previous.Confirmed {
				return ErrUnconfirmed
			}
			if s.successors[oldID] != nil {
				return errors.New("certificate already has a successor")
			}
		}
		// Known allocations can be checked locally; externally issued addresses remain an operator responsibility.
		if in.Role == pkihttp.Grant {
			for _, c := range s.certificates {
				if c.IsCA || !time.Now().Before(c.NotAfter) || s.revoked(c) || bytes.Equal(c.RawSubjectPublicKeyInfo, in.CSR.RawSubjectPublicKeyInfo) {
					continue
				}
				for _, ip := range c.IPAddresses {
					if bytes.Equal(ip, in.Addresses.IPv4.AsSlice()) || bytes.Equal(ip, in.Addresses.IPv6.AsSlice()) {
						return errors.New("primary address already allocated to another key")
					}
				}
			}
		}
		return s.mutate(ctx, "issue", false, func(r *record) error {
			var c *x509.Certificate
			var err error
			ca := s.authority
			switch in.Role {
			case "ca":
				c, err = ca.IssueCA(in.CSR, in.Profile, in.Approved)
			case pkihttp.Identity:
				c, err = ca.IssueNode(in.CSR, in.Approved, in.Profile.NotBefore, in.Profile.NotAfter)
			case pkihttp.Grant:
				c, err = ca.IssueGrant(in.CSR, pki.Enrollment{Name: in.Profile.Subject.CommonName, IPv4: in.Addresses.IPv4, IPv6: in.Addresses.IPv6, Scope: *in.Profile.Scope, PublicKeyHash: in.Approved, NotBefore: in.Profile.NotBefore, NotAfter: in.Profile.NotAfter})
			default:
				return errors.New("unknown certificate role")
			}
			if err != nil {
				return err
			}
			r.Certificate = c.Raw
			if in.Replace != nil {
				r.Predecessor = in.Replace.Raw
			}
			result = ChainPEM(append([]*x509.Certificate{c}, ca.Chain...), false)
			return nil
		})
	})
	return result, err
}

func (s *Store) validateProof(ctx context.Context, request pkihttp.Request, action, role string) (*x509.Certificate, error) {
	csr, b, err := request.Verify(action, role)
	if err != nil || !bytes.Equal(b.Issuer, pkihttp.Digest(s.authority.Chain[0].Raw)) {
		return nil, ErrDenied
	}
	nodes, err := pki.ParseChain(request.Node)
	if err != nil {
		return nil, ErrDenied
	}
	targets, err := pki.ParseChain(request.Target)
	if err != nil {
		return nil, ErrDenied
	}
	peer, err := pki.NewPeerID(csr.PublicKey)
	if err != nil {
		return nil, ErrDenied
	}
	nodePath, err := s.validateLeaf(nodes, pkihttp.Identity, peer)
	if err != nil {
		return nil, err
	}
	target := targets[0]
	// The target path is fixed by the configured issuer, regardless of supplied roots or intermediates.
	if target.CheckSignatureFrom(s.authority.Chain[0]) != nil || !bytes.Equal(target.RawIssuer, s.authority.Chain[0].RawSubject) {
		return nil, ErrDenied
	}
	targetPath, err := s.validateLeaf(append([]*x509.Certificate{target}, s.authority.Chain...), role, peer)
	if err != nil {
		return nil, err
	}
	domain := s.root()
	if role == pkihttp.Grant {
		domain = targetPath[len(targetPath)-2]
	}
	if !bytes.Equal(b.Authority, pkihttp.Digest(domain.Raw)) {
		return nil, ErrDenied
	}
	if err = s.checkRemoteRevocations(ctx, nodePath, targetPath); err != nil {
		return nil, err
	}
	// Local withdrawals are checked again under the operation lock to close revoke races.
	return target, nil
}

// renew returns the same committed successor on retries; unconfirmed successors cannot be renewed again.
func (s *Store) renew(ctx context.Context, request pkihttp.Request, role string) ([]byte, error) {
	target, err := s.validateProof(ctx, request, "renew", role)
	if err != nil {
		return nil, err
	}
	var result []byte
	err = s.withState(ctx, func() error {
		if err := s.authority.Validate(time.Now()); err != nil {
			return err
		}
		if err := s.checkLocalCredentials(request, target); err != nil {
			return err
		}
		id := pkihttp.Fingerprint(target.Raw)
		if link := s.successors[id]; link != nil {
			if s.revoked(link.Next) || !time.Now().Before(link.Next.NotAfter) {
				return ErrDenied
			}
			result = ChainPEM(append([]*x509.Certificate{link.Next}, s.authority.Chain...), false)
			return nil
		}
		if link := s.predecessors[id]; link != nil && !link.Confirmed {
			return ErrUnconfirmed
		}
		if time.Now().Before(pkihttp.WindowStart(target)) {
			result = ChainPEM(append([]*x509.Certificate{target}, s.authority.Chain...), false)
			return nil
		}
		now := time.Now().UTC().Truncate(time.Second)
		end := now.Add(target.NotAfter.Sub(target.NotBefore))
		for _, c := range s.authority.Chain {
			if end.After(c.NotAfter) {
				end = c.NotAfter
			}
		}
		if !end.After(target.NotAfter) {
			return ErrCannotExtend
		}
		return s.mutate(ctx, "renew", false, func(r *record) error {
			template := *target
			template.Raw = nil
			template.RawTBSCertificate = nil
			template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
			if err != nil {
				return err
			}
			template.SerialNumber.Add(template.SerialNumber, big.NewInt(1))
			template.NotBefore, template.NotAfter = now, end
			// Preserve the signed extensions, including all permissions and CRL distribution points.
			template.ExtraExtensions = slices.Clone(target.Extensions)
			r.Certificate, err = x509.CreateCertificate(rand.Reader, &template, s.authority.Chain[0], target.PublicKey, s.authority.Signer)
			if err != nil {
				return err
			}
			r.Predecessor = target.Raw
			c, err := x509.ParseCertificate(r.Certificate)
			if err != nil {
				return err
			}
			if _, err = s.validateLeaf(append([]*x509.Certificate{c}, s.authority.Chain...), role, pki.PeerID(sha256.Sum256(c.RawSubjectPublicKeyInfo))); err != nil {
				return err
			}
			result = ChainPEM(append([]*x509.Certificate{c}, s.authority.Chain...), false)
			return nil
		})
	})
	return result, err
}

func (s *Store) checkLocalCredentials(request pkihttp.Request, target *x509.Certificate) error {
	if s.list == nil || !time.Now().Before(s.list.NextUpdate) || s.revoked(target) || !time.Now().Before(target.NotAfter) {
		return ErrDenied
	}
	node, err := pki.ParseChain(request.Node)
	if err != nil {
		return ErrDenied
	}
	peer, err := pki.NewPeerID(target.PublicKey)
	if err != nil {
		return err
	}
	return s.checkIdentityState(node, peer)
}

func (s *Store) checkIdentityState(chain []*x509.Certificate, peer pki.PeerID) error {
	path, err := s.validateLeaf(chain, pkihttp.Identity, peer)
	if err != nil {
		return err
	}
	for i := 0; i < len(path)-1; i++ {
		if bytes.Equal(path[i+1].Raw, s.authority.Chain[0].Raw) && (s.list == nil || !time.Now().Before(s.list.NextUpdate) || s.revoked(path[i])) {
			return ErrDenied
		}
	}
	return nil
}

// confirm records installation once. A repeated confirmation never extends the retirement delay.
func (s *Store) confirm(ctx context.Context, request pkihttp.Request, role string) error {
	target, err := s.validateProof(ctx, request, "confirm", role)
	if err != nil {
		return err
	}
	return s.withState(ctx, func() error {
		if err := s.checkLocalCredentials(request, target); err != nil {
			return err
		}
		id := pkihttp.Fingerprint(target.Raw)
		link := s.predecessors[id]
		if link == nil || link.Confirmed {
			return nil
		}
		return s.mutate(ctx, "confirm", false, func(r *record) error { r.Confirm = id; r.RetireAt = time.Now().UTC().Add(s.delay); return nil })
	})
}
