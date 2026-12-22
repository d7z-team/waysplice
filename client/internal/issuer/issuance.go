package issuer

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

type Record struct {
	Name, ClusterID, IdentityID, GrantID string
	CSR, Config                          []byte
	Node, Grant                          *x509.Certificate
	Member                               pki.Identity
	Issued, Expires                      time.Time
	Previous                             string
}

// Only combined issuance carries deployment settings, even before both signers are selected.
func (r Record) Combined() bool { return len(r.Config) != 0 }

func (r Record) ID() string {
	if r.Grant != nil {
		return Fingerprint(r.Grant)
	}
	if r.Node != nil {
		return Fingerprint(r.Node)
	}
	return ""
}

func (r Record) Inspection(v *Vault) Inspection {
	item := Inspection{Config: r.Config}
	if r.Node != nil {
		item.Node = pki.IssuedChain(r.Node, v.CAs[r.IdentityID].Chain)
	}
	if r.Grant != nil {
		item.Grant = pki.IssuedChain(r.Grant, v.CAs[r.GrantID].Chain)
	}
	if r.Node != nil && r.Grant != nil {
		item.Root = v.CAs[r.ClusterID].Chain[1:]
	}
	return item
}

// A site owns its delegated ranges even when its private key is held elsewhere.
func (v *Vault) exclusions(a Authority) []netip.Prefix {
	var excluded []netip.Prefix
	for _, ca := range v.CAs {
		if ca.Role == Site && ca.Chain[1].Equal(a.Chain[0]) {
			excluded = append(excluded, ca.Ranges()...)
		}
	}
	for _, c := range a.Chain {
		excluded = append(excluded, prefixes(c.ExcludedIPRanges)...)
	}
	return excluded
}

func (v *Vault) Suggest(a Authority) pki.Addresses {
	var pair pki.Addresses
	used := map[netip.Addr]bool{}
	for _, r := range v.History {
		if r.ClusterID == a.ClusterID {
			used[r.Member.IPv4], used[r.Member.IPv6] = true, true
		}
	}
	cluster := a.Plan()
	exclude := v.exclusions(a)
	for _, p := range a.Ranges() {
		dst := &pair.IPv4
		if p.Addr().Is6() {
			dst = &pair.IPv6
		}
		if dst.IsValid() {
			continue
		}
		for addr := range cluster.MemberAddresses(p, exclude...) {
			if !used[addr] && cluster.ValidPrimary(addr) {
				*dst = addr
				break
			}
		}
	}
	return pair
}

// A node-only certificate belongs to its identity issuer. Grants are unique
// per cluster, including grants issued through a site.
func (v *Vault) Latest(r Record) string {
	for _, old := range slices.Backward(v.History) {
		if r.Member.ID != old.Member.ID || r.ClusterID != old.ClusterID {
			continue
		}
		if r.ClusterID != "" || r.IdentityID == old.IdentityID {
			return old.ID()
		}
	}
	return ""
}

func (v *Vault) checkRecord(r Record) error {
	if r.Member.ID != (pki.PeerID{}) && r.Previous != v.Latest(r) {
		return i18n.Problem{Code: "ca.reissueRequired"}
	}
	if r.GrantID == "" {
		return nil
	}
	a, ok := v.CAs[r.GrantID]
	if !ok || a.ClusterID == "" || r.ClusterID != a.ClusterID {
		return errors.New("unknown grant issuer")
	}
	if err := a.Plan().ValidateMember(r.Member.Addresses); err != nil {
		return err
	}
	if len(r.CSR) > 0 {
		ranges, excluded := a.Ranges(), v.exclusions(a)
		for _, ip := range []netip.Addr{r.Member.IPv4, r.Member.IPv6} {
			if !slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(ip) }) || slices.ContainsFunc(excluded, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				return fmt.Errorf("outside available delegation: %s", ip)
			}
		}
	}
	for _, old := range v.History {
		if old.ClusterID != r.ClusterID {
			continue
		}
		if r.Member.ID != (pki.PeerID{}) && r.Member.ID == old.Member.ID {
			if r.GrantID != old.GrantID || r.Member.Addresses != old.Member.Addresses {
				return i18n.Problem{Code: "error.anchorChanged"}
			}
			continue
		}
		if r.Member.IPv4 == old.Member.IPv4 || r.Member.IPv6 == old.Member.IPv6 {
			return i18n.Problem{Code: "ca.allocated", Value: old.Name}
		}
	}
	return nil
}

func (v *Vault) Reserve(cluster, name string, pair pki.Addresses) error {
	if !workspace.ValidDisplayName(name) {
		return i18n.Problem{Code: "error.name"}
	}
	r := Record{ClusterID: cluster, GrantID: cluster, Name: name, Issued: time.Now(), Member: pki.Identity{Addresses: pair}}
	if err := v.checkRecord(r); err != nil {
		return err
	}
	v.History = append(v.History, r)
	return nil
}

type Request struct {
	Record
	Approved pki.PeerID
}

func (v *Vault) Prepare(req Request) (Record, *x509.CertificateRequest, error) {
	r := req.Record
	if r.Combined() != (r.IdentityID != "" && r.GrantID != "") {
		return Record{}, nil, errors.New("member deployment requires both signing authorities")
	}
	if !workspace.ValidDisplayName(r.Name) {
		return Record{}, nil, i18n.Problem{Code: "error.name"}
	}
	csr, err := ParseCSR(r.CSR)
	if err != nil {
		return Record{}, nil, err
	}
	if sha256.Sum256(csr.RawSubjectPublicKeyInfo) != req.Approved {
		return Record{}, nil, i18n.Problem{Code: "error.keyMismatch"}
	}
	r.Member.ID = req.Approved
	r.Node, r.Grant = nil, nil
	r.CSR = bytes.Clone(csr.Raw)
	r.Config = bytes.Clone(r.Config)
	r.Issued = time.Now().UTC().Truncate(time.Second)
	r.Expires = r.Expires.UTC().Truncate(time.Second)
	node, grant := v.CAs[r.IdentityID], v.CAs[r.GrantID]
	if r.IdentityID != "" {
		if !node.CanSign(r.Issued) || node.Role != Root && node.Role != Identity {
			return Record{}, nil, errors.New("identity signer required")
		}
		r.Expires = chainExpiry(node.Chain, r.Expires)
	}
	if r.GrantID != "" {
		if !grant.CanSign(r.Issued) || grant.ClusterID == "" || r.ClusterID != grant.ClusterID {
			return Record{}, nil, errors.New("grant signer required")
		}
		if r.IdentityID != "" && node.RootID() != grant.RootID() {
			return Record{}, nil, errors.New("unrelated signing roots")
		}
		r.Expires = chainExpiry(grant.Chain, r.Expires)
		cluster := grant.Plan()
		r.Member.Network = cluster.Network()
		r.Member.AnycastIPs = slices.Clone(r.Member.AnycastIPs)
		r.Member.RoutedPrefixes = slices.Clone(r.Member.RoutedPrefixes)
		r.Member.Groups, err = pki.CanonicalGroups(r.Member.Groups)
		if err != nil {
			return Record{}, nil, err
		}
		if err = pki.ValidateGrant(grant.Chain, r.Member); err != nil {
			return Record{}, nil, err
		}
		if r.IdentityID != "" {
			if _, err = service.InspectTemplate(&service.Profile{Config: r.Config}, cluster, r.Member); err != nil {
				return Record{}, nil, err
			}
		}
	} else {
		if r.IdentityID == "" || r.ClusterID != "" {
			return Record{}, nil, errors.New("no signing authority")
		}
		r.Member = pki.Identity{ID: req.Approved}
	}
	if !r.Expires.After(r.Issued) {
		return Record{}, nil, errors.New("invalid validity")
	}
	return r, csr, v.checkRecord(r)
}

func (v *Vault) Issue(req Request, nodePass, grantPass string) (Record, error) {
	r, csr, err := v.Prepare(req)
	if err != nil {
		return Record{}, err
	}
	if r.GrantID != "" {
		ca, err := v.CAs[r.GrantID].Unlock(grantPass)
		if err != nil {
			return Record{}, err
		}
		cert, err := ca.IssueGrant(csr, pki.GrantProfile{
			Name: r.Name, IPv4: r.Member.IPv4, IPv6: r.Member.IPv6, Scope: r.Member.Scope,
			PublicKeyHash: req.Approved, NotBefore: r.Issued, NotAfter: r.Expires,
		})
		if err != nil {
			return Record{}, err
		}
		r.Grant = cert
	}
	if r.IdentityID != "" {
		ca, err := v.CAs[r.IdentityID].Unlock(nodePass)
		if err != nil {
			return Record{}, err
		}
		cert, err := ca.IssueNode(csr, req.Approved, r.Issued, r.Expires)
		if err != nil {
			return Record{}, err
		}
		r.Node = cert
	}
	if err = r.verify(v); err != nil {
		return Record{}, err
	}
	v.History = append(v.History, r)
	return r, nil
}

func (r Record) checkReferences(cas map[string]Authority) error {
	if !workspace.ValidDisplayName(r.Name) || r.Issued.IsZero() {
		return zip.ErrFormat
	}
	if len(r.CSR) == 0 {
		if cas[r.ClusterID].Role != Cluster || r.GrantID != r.ClusterID || r.IdentityID != "" || r.Previous != "" ||
			r.Grant != nil || r.Node != nil || len(r.Config) > 0 || !r.Expires.IsZero() || !r.Member.Equal(pki.Identity{Addresses: r.Member.Addresses}) {
			return zip.ErrFormat
		}
		return nil
	}
	if (r.Node != nil) != (r.IdentityID != "") || (r.Grant != nil) != (r.GrantID != "") ||
		r.Combined() != (r.Node != nil && r.Grant != nil) {
		return zip.ErrFormat
	}
	if r.Node != nil && cas[r.IdentityID].Role != Identity && cas[r.IdentityID].Role != Root {
		return zip.ErrFormat
	}
	if r.Grant != nil {
		if cas[r.ClusterID].Role != Cluster || cas[r.GrantID].ClusterID != r.ClusterID {
			return zip.ErrFormat
		}
	} else if r.Node == nil || r.ClusterID != "" || !r.Member.Equal(pki.Identity{ID: r.Member.ID}) {
		return zip.ErrFormat
	}
	return nil
}

func (r Record) verify(v *Vault) error {
	if err := r.checkReferences(v.CAs); err != nil {
		return err
	}
	anchor := v.CAs[r.ClusterID]
	if r.Grant == nil {
		anchor = v.CAs[v.CAs[r.IdentityID].RootID()]
	}
	for _, part := range []struct {
		id   string
		leaf *x509.Certificate
	}{{r.IdentityID, r.Node}, {r.GrantID, r.Grant}} {
		if part.leaf == nil {
			continue
		}
		ca := v.CAs[part.id]
		if ca.RootID() != anchor.RootID() {
			return errors.New("unknown issuer")
		}
		leaf := part.leaf
		if leaf.IsCA || leaf.CheckSignatureFrom(ca.Chain[0]) != nil {
			return errors.New("certificate issuer mismatch")
		}
		if sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != r.Member.ID || !r.Expires.Equal(leaf.NotAfter) || !r.Issued.Equal(leaf.NotBefore) {
			return errors.New("incorrect issuance record")
		}
	}
	if r.Grant != nil {
		member, err := pki.ReadIdentity(r.Grant)
		if err != nil || !member.Equal(r.Member) || r.Grant.Subject.CommonName != r.Name {
			return errors.New("grant record mismatch")
		}
	}
	return r.Inspection(v).Verify(anchor, r.Issued)
}
