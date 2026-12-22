// Package issuer manages offline certificate issuance independently of running networks.
package issuer

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
)

const DefaultTemplate = "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\n"

type Role string

const (
	Root     Role = "root"
	Identity Role = "identity"
	Cluster  Role = "cluster"
	Site     Role = "site"
)

type Authority struct {
	Name      string
	directory string
	Chain     []*x509.Certificate
	Key       []byte
	Config    []byte
	CRL, OCSP []string
	Role      Role
	ClusterID string
}

func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func (a Authority) ID() string     { return Fingerprint(a.Chain[0]) }
func (a Authority) RootID() string { return Fingerprint(a.Chain[len(a.Chain)-1]) }

func (a Authority) ParentID() string {
	if len(a.Chain) < 2 {
		return ""
	}
	return Fingerprint(a.Chain[1])
}

func (a Authority) CanSign(now time.Time) bool {
	if len(a.Key) == 0 {
		return false
	}
	for _, cert := range a.Chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return false
		}
	}
	return true
}

// RemainingDepth returns -1 when no ancestor limits the path length.
func (a Authority) RemainingDepth() int {
	depth := -1
	for i, cert := range a.Chain {
		if (cert.MaxPathLenZero || cert.MaxPathLen > 0) && (depth < 0 || cert.MaxPathLen-i < depth) {
			depth = cert.MaxPathLen - i
		}
	}
	return depth
}

func (a Authority) Expires() time.Time {
	return chainExpiry(a.Chain, a.Chain[0].NotAfter)
}

func chainExpiry(chain []*x509.Certificate, requested time.Time) time.Time {
	for _, c := range chain {
		if c.NotAfter.Before(requested) {
			requested = c.NotAfter
		}
	}
	return requested
}

func (a Authority) Scope() pki.Scope {
	s, _, _ := pki.CertificateScope(a.Chain[0])
	return s
}

func (a Authority) Plan() pki.Cluster {
	if a.ClusterID == "" {
		return pki.Cluster{}
	}
	cluster, _ := pki.ReadClusterCA(a.Chain[len(a.Chain)-2])
	return cluster
}

func (a Authority) Ranges() []netip.Prefix {
	return prefixes(a.Chain[0].PermittedIPRanges)
}

func prefixes(ranges []*net.IPNet) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ranges))
	for _, r := range ranges {
		ip, ok := netip.AddrFromSlice(r.IP)
		bits, _ := r.Mask.Size()
		if ok {
			out = append(out, netip.PrefixFrom(ip, bits))
		}
	}
	return out
}

func (a Authority) Unlock(password string) (pki.Issuer, error) {
	key, err := pki.ParseKeyPEM(a.Key, password)
	if err != nil {
		return pki.Issuer{}, i18n.Problem{Code: "ca.unlock", Value: a.Name}
	}
	return a.issuer(key)
}

func (a Authority) issuer(key crypto.Signer) (pki.Issuer, error) {
	ca := pki.Issuer{Chain: a.Chain, Signer: key, CRLURLs: a.CRL, OCSPURLs: a.OCSP}
	return ca, ca.Validate(time.Now())
}

func (a *Authority) SetKey(data []byte, old, pass string) error {
	if pass == "" {
		return i18n.Problem{Code: "ca.passwordError"}
	}
	k, err := pki.ParseKeyPEM(data, old)
	if err != nil {
		return err
	}
	if !pki.MatchesKey(k, a.Chain[0]) {
		return i18n.Problem{Code: "error.keyMismatch"}
	}
	encoded, err := pki.EncodeKeyPEM(k, pass)
	if err != nil {
		return err
	}
	a.Key = encoded
	return nil
}

func ParseAuthority(chain []*x509.Certificate, now time.Time) (Authority, error) {
	var a Authority
	if err := pki.ValidateIssuerChain(chain, now); err != nil {
		return a, err
	}
	a.Chain = chain
	a.Name = chain[0].Subject.CommonName
	if !workspace.ValidDisplayName(a.Name) {
		a.Name = "CA " + a.ID()[:12]
	}
	a.Role = Root
	if len(chain) > 1 {
		a.Role = Identity
		cluster := chain[len(chain)-2]
		if s, ok, err := pki.CertificateScope(cluster); err == nil && ok && s.Cluster {
			a.ClusterID = Fingerprint(cluster)
			a.Role = Cluster
			if len(chain) > 2 {
				a.Role = Site
			}
		}
	}
	return a, nil
}

func (a Authority) checkMetadata() error {
	if !workspace.ValidDisplayName(a.Name) {
		return i18n.Problem{Code: "error.name"}
	}
	if len(a.Key) > 0 {
		if err := pki.ValidateEncryptedKeyPEM(a.Key); err != nil {
			return err
		}
	}
	for _, u := range slices.Concat(a.CRL, a.OCSP) {
		if !pki.ValidRevocationURL(u) {
			return fmt.Errorf("invalid CRL/OCSP URL: %s", u)
		}
	}
	if a.Role == Cluster {
		return a.validateTemplate(a.Config)
	}
	if len(a.Config) > 0 {
		return errors.New("unexpected CA template")
	}
	return nil
}

// Import also registers the public ancestors needed to verify or complete a chain.
func (v *Vault) Import(a Authority) error {
	if len(a.Chain) == 0 {
		return errors.New("empty CA chain")
	}
	pending := make(map[string]Authority, len(a.Chain))
	now := time.Now()
	for i := len(a.Chain) - 1; i >= 0; i-- {
		parent, err := ParseAuthority(a.Chain[i:], now)
		if err != nil {
			return err
		}
		id := parent.ID()
		old, exists := v.CAs[id]
		if exists {
			if !slices.EqualFunc(old.Chain, parent.Chain, (*x509.Certificate).Equal) {
				return errors.New("conflicting CA chain")
			}
			if i > 0 {
				continue
			}
			if len(a.Key) == 0 || len(old.Key) != 0 {
				return i18n.Problem{Code: "error.duplicate"}
			}
			old.Key, old.CRL, old.OCSP = a.Key, a.CRL, a.OCSP
			parent = old
		} else if i == 0 {
			parent.Key, parent.CRL, parent.OCSP, parent.Config = a.Key, a.CRL, a.OCSP, a.Config
			if a.Name != "" {
				parent.Name = a.Name
			}
		}
		if parent.Role == Cluster && len(parent.Config) == 0 {
			parent.Config = []byte(DefaultTemplate)
		}
		if err := parent.checkMetadata(); err != nil {
			return err
		}
		if !exists {
			if err := v.checkDelegation(parent); err != nil {
				return err
			}
		}
		pending[id] = parent
	}
	maps.Copy(v.CAs, pending)
	return nil
}

func (v *Vault) checkDelegation(site Authority) error {
	if site.Role != Site {
		return nil
	}
	ranges := site.Ranges()
	for _, other := range v.CAs {
		if other.Role != Site || !other.Chain[1].Equal(site.Chain[1]) {
			continue
		}
		for _, p := range other.Ranges() {
			if slices.ContainsFunc(ranges, p.Overlaps) {
				return fmt.Errorf("delegation overlaps %s", other.Name)
			}
		}
	}
	for _, r := range v.History {
		if r.ClusterID != site.ClusterID || len(r.CSR) == 0 {
			continue
		}
		for _, p := range ranges {
			if p.Contains(r.Member.IPv4) || p.Contains(r.Member.IPv6) {
				return i18n.Problem{Code: "ca.allocated", Value: r.Name}
			}
		}
	}
	return nil
}

type CARequest struct {
	Name, Algorithm, Password string
	Profile                   pki.CAProfile
	CSR                       []byte
	Approved                  pki.PeerID
	CRL, OCSP                 []string
}

func (r CARequest) generateKey() (crypto.Signer, []byte, error) {
	if r.Password == "" {
		return nil, nil, i18n.Problem{Code: "ca.passwordError"}
	}
	key, err := pki.GenerateKey(r.Algorithm)
	if err != nil {
		return nil, nil, err
	}
	encrypted, err := pki.EncodeKeyPEM(key, r.Password)
	return key, encrypted, err
}

func (v *Vault) CreateRoot(root CARequest, cluster *CARequest) (Authority, error) {
	if !workspace.ValidDisplayName(root.Name) {
		return Authority{}, i18n.Problem{Code: "error.name"}
	}
	if len(root.CSR) > 0 {
		return Authority{}, errors.New("root requires local key")
	}
	if cluster != nil && (cluster.Profile.Scope == nil || !cluster.Profile.Scope.Cluster) {
		return Authority{}, errors.New("cluster scope required")
	}
	key, encrypted, err := root.generateKey()
	if err != nil {
		return Authority{}, err
	}
	root.Profile.Subject = pkix.Name{CommonName: root.Name}
	cert, err := pki.CreateRoot(key, root.Profile)
	if err != nil {
		return Authority{}, err
	}
	a := Authority{Name: root.Name, Chain: []*x509.Certificate{cert}, Key: encrypted, CRL: root.CRL, OCSP: root.OCSP}
	if err := v.Import(a); err != nil {
		return Authority{}, err
	}
	if cluster == nil {
		return v.CAs[a.ID()], nil
	}
	var child Authority
	signer, err := a.issuer(key)
	if err == nil {
		child, err = v.CreateChild(signer, *cluster)
	}
	if err != nil {
		delete(v.CAs, a.ID())
	}
	return child, err
}

func (v *Vault) CreateChild(parent pki.Issuer, r CARequest) (Authority, error) {
	if !workspace.ValidDisplayName(r.Name) {
		return Authority{}, i18n.Problem{Code: "error.name"}
	}
	var csr *x509.CertificateRequest
	var encrypted []byte
	var err error
	if len(r.CSR) > 0 {
		csr, err = ParseCSR(r.CSR)
	} else {
		var key crypto.Signer
		key, encrypted, err = r.generateKey()
		if err != nil {
			return Authority{}, err
		}
		csr, err = pki.CreateCSR(key, pkix.Name{})
		if err == nil {
			r.Approved = sha256.Sum256(csr.RawSubjectPublicKeyInfo)
		}
	}
	if err != nil {
		return Authority{}, err
	}
	r.Profile.Subject = pkix.Name{CommonName: r.Name}
	r.Profile.NotAfter = chainExpiry(parent.Chain, r.Profile.NotAfter)
	cert, err := parent.IssueCA(csr, r.Profile, r.Approved)
	if err != nil {
		return Authority{}, err
	}
	a := Authority{Name: r.Name, Chain: pki.IssuedChain(cert, parent.Chain), Key: encrypted, CRL: r.CRL, OCSP: r.OCSP}
	if err := v.Import(a); err != nil {
		return Authority{}, err
	}
	return v.CAs[a.ID()], nil
}

func SuggestPrefixes() (netip.Prefix, netip.Prefix) {
	var b [16]byte
	rand.Read(b[:6])
	b[0] = 0xfd
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, b[1], b[2], 0}), 24), netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

func (a Authority) SameSettings(other Authority) bool {
	return a.Name == other.Name && slices.Equal(a.Key, other.Key) && slices.Equal(a.Config, other.Config) &&
		slices.Equal(a.CRL, other.CRL) && slices.Equal(a.OCSP, other.OCSP)
}

type Removal struct {
	id      string
	CAs     map[string]Authority
	records map[string]bool
}

func (v *Vault) ReviewRemoval(id string) (Removal, error) {
	a, ok := v.CAs[id]
	if !ok {
		return Removal{}, i18n.Problem{Code: "workspace.changed"}
	}
	plan := Removal{id: id, CAs: map[string]Authority{id: a}, records: make(map[string]bool)}
	for key, other := range v.CAs {
		if a.Role == Cluster {
			if other.ClusterID == id {
				plan.CAs[key] = other
			}
		} else if other.ParentID() == id {
			return Removal{}, i18n.Problem{Code: "ca.inUse"}
		}
	}
	for _, r := range v.History {
		if r.ownerID() == id {
			plan.records[r.storageID()] = true
		} else if r.IdentityID == id || r.GrantID == id {
			return Removal{}, i18n.Problem{Code: "ca.inUse"}
		}
	}
	return plan, nil
}

func (r Removal) RecordCount() int { return len(r.records) }

func (r Removal) Apply(v *Vault) error {
	current, err := v.ReviewRemoval(r.id)
	if err != nil {
		return err
	}
	if !maps.EqualFunc(current.CAs, r.CAs, Authority.SameSettings) || !maps.Equal(current.records, r.records) {
		return i18n.Problem{Code: "workspace.changed"}
	}
	for id := range r.CAs {
		delete(v.CAs, id)
	}
	v.History = slices.DeleteFunc(v.History, func(h Record) bool { return h.ownerID() == r.id })
	return nil
}

// A default template has no recipient yet. Validate it against the first usable
// address pair, then check it again with the actual grant at issuance.
func (a Authority) TemplateMember(cluster pki.Cluster) pki.Identity {
	m := pki.Identity{ID: sha256.Sum256(a.Chain[0].RawSubjectPublicKeyInfo), Scope: pki.Scope{Network: cluster.Network()}}
	v4, v6 := cluster.MemberPrefixes()
	for ip := range cluster.MemberAddresses(v4) {
		m.IPv4 = ip
		break
	}
	for ip := range cluster.MemberAddresses(v6) {
		m.IPv6 = ip
		break
	}
	return m
}

func (a Authority) validateTemplate(data []byte) error {
	if a.Role != Cluster {
		return errors.New("cluster CA required")
	}
	cluster := a.Plan()
	_, err := service.InspectTemplate(&service.Profile{Config: data}, cluster, a.TemplateMember(cluster))
	return err
}

func (a *Authority) SetTemplate(data []byte) error {
	if err := a.validateTemplate(data); err != nil {
		return err
	}
	a.Config = slices.Clone(data)
	return nil
}
