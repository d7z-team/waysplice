package pki

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// PeerID identifies a node public key by its canonical SPKI SHA-256 digest.
type PeerID [sha256.Size]byte

// NewPeerID hashes the DER SubjectPublicKeyInfo of key.
func NewPeerID(key crypto.PublicKey) (PeerID, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return PeerID{}, err
	}
	return sha256.Sum256(der), nil
}
func (id PeerID) String() string               { return hex.EncodeToString(id[:]) }
func (id PeerID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }
func (id *PeerID) UnmarshalText(b []byte) error {
	if len(b) != hex.EncodedLen(len(id)) {
		return errors.New("invalid peer ID length")
	}
	var next PeerID
	if _, err := hex.Decode(next[:], b); err != nil {
		return err
	}
	*id = next
	return nil
}

// Addresses holds the two exclusive primary addresses in a cluster grant.
type Addresses struct {
	IPv4 netip.Addr `json:"ipv4"`
	IPv6 netip.Addr `json:"ipv6"`
}

// ForIP returns the primary address matching ip's family, defaulting to IPv4.
func (a Addresses) ForIP(ip netip.Addr) netip.Addr {
	if ip.Is6() {
		return a.IPv6
	}
	return a.IPv4
}

// OID generated from GUID 6823cd53-e1ed-409b-96d5-90ce56aa0c3b using Microsoft's GUID OID arc.
var meshOID = asn1.ObjectIdentifier{1, 2, 840, 113556, 1, 8000, 2554, 0x6823, 0xcd53, 0xe1ed, 0x409b, 0x96d5, 0x90ce56, 0xaa0c3b}

var topologyReadOID = append(slices.Clone(meshOID), 2)

// Scope is a leaf's authority or a CA's delegation ceiling.
// A site CA without the extension inherits address limits but delegates no groups.
type Scope struct {
	Network string
	// An empty list delegates no routes.
	RoutedPrefixes []netip.Prefix
	// Cluster marks the CA whose IP name constraints define the two member prefixes.
	Cluster bool
	// AnycastPools delegates ranges to issuers; AnycastIPs grants exact addresses to leaves.
	AnycastPools []netip.Prefix
	AnycastIPs   []netip.Addr
	// Groups lists member groups or a site CA's delegation ceiling.
	Groups []string
	// TopologyRead permits a direct grantee of the cluster CA to query live topology.
	TopologyRead bool
}

// CanonicalGroups validates and sorts a private copy of the group names.
func CanonicalGroups(names []string) ([]string, error) {
	if len(names) > 16 {
		return nil, errors.New("at most 16 groups allowed")
	}
	groups := slices.Clone(names)
	slices.Sort(groups)
	for i, g := range groups {
		if len(g) < 1 || len(g) > 32 || strings.Trim(g, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			return nil, fmt.Errorf("invalid group %q: expected 1 to 32 ASCII letters or digits", g)
		}
		if i > 0 && g == groups[i-1] {
			return nil, fmt.Errorf("duplicate group %q", g)
		}
	}
	return groups, nil
}

// AllowsRoute reports whether the scope delegates all of p.
func (s Scope) AllowsRoute(p netip.Prefix) bool { return covers(s.RoutedPrefixes, p) }

type scopeDER struct {
	Network  string `asn1:"utf8"`
	Prefixes []prefixDER
	Cluster  bool
	Pools    []prefixDER
	VIPs     [][]byte
	Groups   string `asn1:"optional,ia5"`
}

type prefixDER struct {
	Address []byte
	Bits    int
}

func (s Scope) extension() (pkix.Extension, error) {
	groups, err := CanonicalGroups(s.Groups)
	if err != nil {
		return pkix.Extension{}, err
	}
	if s.Cluster && len(groups) != 0 {
		return pkix.Extension{}, errors.New("cluster CA cannot specify groups")
	}
	d := scopeDER{Network: s.Network, Groups: strings.Join(groups, ",")}
	if !ValidName(s.Network) {
		return pkix.Extension{}, errors.New("invalid mesh network")
	}
	for _, p := range s.RoutedPrefixes {
		if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() {
			return pkix.Extension{}, fmt.Errorf("invalid routed prefix %s", p)
		}
		d.Prefixes = append(d.Prefixes, prefixDER{p.Addr().AsSlice(), p.Bits()})
	}
	d.Cluster = s.Cluster
	for i, p := range s.AnycastPools {
		if !validUnicastPrefix(p) || slices.ContainsFunc(s.AnycastPools[:i], p.Overlaps) {
			return pkix.Extension{}, fmt.Errorf("invalid anycast pool %s", p)
		}
		d.Pools = append(d.Pools, prefixDER{p.Addr().AsSlice(), p.Bits()})
	}
	for i, a := range s.AnycastIPs {
		if !a.IsGlobalUnicast() || a.Zone() != "" || a.Is4In6() || slices.Contains(s.AnycastIPs[:i], a) {
			return pkix.Extension{}, fmt.Errorf("invalid anycast address %s", a)
		}
		d.VIPs = append(d.VIPs, a.AsSlice())
	}
	value, err := asn1.Marshal(d)
	return pkix.Extension{Id: meshOID, Value: value}, err
}

// CertificateScope reads the signed mesh extension. An unconstrained CA may omit it.
func CertificateScope(c *x509.Certificate) (Scope, bool, error) {
	if c == nil {
		return Scope{}, false, errors.New("missing certificate")
	}
	// The separate non-critical marker keeps the original mesh DER canonical
	// for peers that predate topology queries.
	var mesh *pkix.Extension
	var topologyRead bool
	for i := range c.Extensions {
		e := &c.Extensions[i]
		switch {
		case e.Id.Equal(meshOID):
			if mesh != nil {
				return Scope{}, true, errors.New("duplicate mesh extension")
			}
			mesh = e
		case e.Id.Equal(topologyReadOID):
			if topologyRead || c.IsCA || e.Critical || !bytes.Equal(e.Value, asn1.NullBytes) {
				return Scope{}, true, errors.New("invalid topology read extension")
			}
			topologyRead = true
		}
	}
	if mesh == nil {
		return Scope{}, false, nil
	}
	var d scopeDER
	rest, err := asn1.Unmarshal(mesh.Value, &d)
	if err != nil || len(rest) != 0 || !ValidName(d.Network) {
		return Scope{}, true, errors.New("invalid mesh extension")
	}
	s := Scope{Network: d.Network, Cluster: d.Cluster, TopologyRead: topologyRead}
	if c.IsCA && len(d.VIPs) > 0 || !c.IsCA && (d.Cluster || len(d.Pools) > 0) {
		return Scope{}, true, errors.New("mesh extension has invalid certificate role")
	}
	if d.Groups != "" {
		s.Groups = strings.Split(d.Groups, ",")
	}
	s.RoutedPrefixes = decodePrefixes(d.Prefixes)
	s.AnycastPools = decodePrefixes(d.Pools)
	for _, v := range d.VIPs {
		a, _ := netip.AddrFromSlice(v)
		s.AnycastIPs = append(s.AnycastIPs, a)
	}
	canonical, err := s.extension()
	if err != nil || !bytes.Equal(mesh.Value, canonical.Value) {
		return Scope{}, true, errors.New("invalid mesh extension encoding")
	}
	return s, true, nil
}

func decodePrefixes(encoded []prefixDER) []netip.Prefix {
	if len(encoded) == 0 {
		return nil
	}
	prefixes := make([]netip.Prefix, len(encoded))
	for i, p := range encoded {
		addr, _ := netip.AddrFromSlice(p.Address)
		prefixes[i] = netip.PrefixFrom(addr, p.Bits)
	}
	return prefixes
}

type Identity struct {
	ID PeerID
	Addresses
	Scope
}

// Equal compares the member key, addresses and signed scope in certificate order.
func (id Identity) Equal(other Identity) bool {
	return id.ID == other.ID && id.Addresses == other.Addresses && id.Network == other.Network &&
		id.Cluster == other.Cluster && id.TopologyRead == other.TopologyRead && slices.Equal(id.Groups, other.Groups) &&
		slices.Equal(id.RoutedPrefixes, other.RoutedPrefixes) && slices.Equal(id.AnycastPools, other.AnycastPools) &&
		slices.Equal(id.AnycastIPs, other.AnycastIPs)
}

// ReadIdentity extracts the address pair and mesh scope; VerifyGrant establishes trust.
func ReadIdentity(c *x509.Certificate) (Identity, error) {
	if c == nil || c.IsCA || c.Version != 3 || len(c.IPAddresses) != 2 || c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return Identity{}, errors.New("invalid mesh signing leaf")
	}
	a, _ := netip.AddrFromSlice(c.IPAddresses[0])
	b, _ := netip.AddrFromSlice(c.IPAddresses[1])
	if b.Is4() {
		a, b = b, a
	}
	id, err := NewPeerID(c.PublicKey)
	if err != nil {
		return Identity{}, err
	}
	s, ok, err := CertificateScope(c)
	if err != nil {
		return Identity{}, err
	}
	if !ok {
		return Identity{}, errors.New("missing mesh extension")
	}
	if !a.Is4() || !b.Is6() || b.Is4In6() {
		return Identity{}, errors.New("dual-stack grant required")
	}
	return Identity{id, Addresses{a, b}, s}, nil
}

// checkDelegation checks every mesh issuer on the path and returns its cluster CA, if present.
func checkDelegation(child *Scope, ancestors []*x509.Certificate) (*x509.Certificate, error) {
	var clusterCA *x509.Certificate
	issuingCluster := child != nil && child.Cluster
	for i, c := range ancestors {
		s, ok, err := CertificateScope(c)
		if err != nil {
			return nil, err
		}
		// An issuer without mesh scope cannot delegate groups or topology access.
		if child != nil && !s.Cluster {
			if child.TopologyRead {
				return nil, errors.New("topology read requires a direct cluster CA grant")
			}
			for _, group := range child.Groups {
				if !slices.Contains(s.Groups, group) {
					return nil, fmt.Errorf("issuer does not delegate group %q", group)
				}
			}
		}
		if !ok {
			continue
		}
		if s.Cluster {
			if issuingCluster || clusterCA != nil {
				return nil, errors.New("nested cluster CA")
			}
			if i+1 < len(ancestors) && (i+2 != len(ancestors) || ValidateRoot(ancestors[i+1]) != nil) {
				return nil, errors.New("expected cluster CA directly below ordinary root")
			}
			clusterCA = c
			for j, issuer := range ancestors[:i+1] {
				if !hasExactEKUs(issuer, x509.ExtKeyUsageCodeSigning) {
					return nil, errors.New("grant CA requires only the codeSigning extended key usage")
				}
				if err := checkDelegatedRanges(issuer, ancestors[j+1:], j < i); err != nil {
					return nil, err
				}
			}
		}
		if child == nil {
			child = &s
			continue
		}
		if s.Network != child.Network {
			return nil, errors.New("issuer network mismatch")
		}
		for _, p := range child.RoutedPrefixes {
			if !s.AllowsRoute(p) {
				return nil, fmt.Errorf("issuer does not delegate route %s", p)
			}
		}
		for _, a := range child.AnycastIPs {
			if !contains(s.AnycastPools, a) {
				return nil, fmt.Errorf("issuer does not delegate anycast address %s", a)
			}
		}
		for _, p := range child.AnycastPools {
			if !covers(s.AnycastPools, p) {
				return nil, fmt.Errorf("issuer does not delegate anycast pool %s", p)
			}
		}
		child = &s
	}
	return clusterCA, nil
}
