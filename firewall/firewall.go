// Package firewall implements allow lists for authenticated inner IP traffic.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"gopkg.d7z.net/waysplice/pki"
)

// Config denies new traffic in each direction unless a rule matches.
type Config struct {
	Inbound  []Rule `yaml:",omitempty"`
	Outbound []Rule `yaml:",omitempty"`
}

// Rule requires every specified condition, including every group. Port is
// the destination port. LocalCIDR defaults to the two local primary addresses.
type Rule struct {
	Proto     string   `yaml:",omitempty"`
	Port      string   `yaml:",omitempty"`
	Groups    []string `yaml:",omitempty"`
	Peer      string   `yaml:",omitempty"`
	CIDR      string   `yaml:",omitempty"`
	LocalCIDR string   `yaml:"local_cidr,omitempty"`
}

// Equal compares rule lists in order. A nil configuration disables filtering,
// while an empty configuration denies new traffic in both directions.
func (a *Config) Equal(b *Config) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	equal := func(x, y Rule) bool {
		return x.Proto == y.Proto && x.Port == y.Port && x.Peer == y.Peer && x.CIDR == y.CIDR && x.LocalCIDR == y.LocalCIDR && slices.Equal(x.Groups, y.Groups)
	}
	return slices.EqualFunc(a.Inbound, b.Inbound, equal) && slices.EqualFunc(a.Outbound, b.Outbound, equal)
}

type matcher struct {
	groups        []string
	peer          pki.PeerID
	remote, local netip.Prefix
	anyLocal      bool
	first, last   uint16
}

const (
	anyProto = iota
	tcp
	udp
	icmp
)

var protocolNames = [...]string{anyProto: "any", tcp: "tcp", udp: "udp", icmp: "icmp"}

type table [len(protocolNames)][]matcher

// Policy is an immutable compiled pair of rule tables.
type Policy struct {
	inbound, outbound table
	revision          *byte
}

// Compile takes a private copy. A nil configuration disables filtering.
func Compile(config *Config) (*Policy, error) {
	if config == nil {
		return nil, nil //nolint:nilnil // Absence disables filtering. An empty policy denies all traffic.
	}
	policy := Policy{revision: new(byte)}
	for _, dir := range []struct {
		name  string
		rules []Rule
		dest  *table
	}{
		{"inbound", config.Inbound, &policy.inbound},
		{"outbound", config.Outbound, &policy.outbound},
	} {
		for i, r := range dir.rules {
			proto, m, err := r.compile()
			if err != nil {
				return nil, fmt.Errorf("firewall.%s[%d]: %w", dir.name, i, err)
			}
			dir.dest[proto] = append(dir.dest[proto], m)
		}
	}
	return &policy, nil
}

func (r Rule) compile() (int, matcher, error) {
	var m matcher
	proto := slices.Index(protocolNames[:], r.Proto)
	if proto < 0 {
		return 0, m, fmt.Errorf("invalid proto %q", r.Proto)
	}
	if proto == tcp || proto == udp {
		if r.Port != "any" {
			first, last, span := strings.Cut(r.Port, "-")
			if !span {
				last = first
			}
			a, e1 := strconv.ParseUint(first, 10, 16)
			b, e2 := strconv.ParseUint(last, 10, 16)
			if e1 != nil || e2 != nil || a == 0 || b < a {
				return 0, m, fmt.Errorf("invalid destination port %q", r.Port)
			}
			m.first, m.last = uint16(a), uint16(b)
		}
	} else if r.Port != "" {
		return 0, m, errors.New("port requires tcp or udp")
	}
	if r.Peer == "" && r.CIDR == "" && len(r.Groups) == 0 {
		return 0, m, errors.New("peer, groups or cidr required")
	}
	if r.Peer != "" && r.Peer != "any" {
		if err := m.peer.UnmarshalText([]byte(r.Peer)); err != nil || m.peer == (pki.PeerID{}) {
			return 0, m, fmt.Errorf("invalid peer %q", r.Peer)
		}
	}
	var err error
	if m.groups, err = pki.CanonicalGroups(r.Groups); err != nil {
		return 0, m, err
	}
	m.anyLocal = r.LocalCIDR == "any"
	for _, field := range []struct {
		name, raw string
		dst       *netip.Prefix
	}{
		{"cidr", r.CIDR, &m.remote}, {"local_cidr", r.LocalCIDR, &m.local},
	} {
		if field.raw == "" || field.raw == "any" {
			continue
		}
		p, err := netip.ParsePrefix(field.raw)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return 0, m, fmt.Errorf("invalid %s %q", field.name, field.raw)
		}
		*field.dst = p
	}
	return proto, m, nil
}

// Peer binds traffic to the actual authenticated end-to-end member. Binding
// covers the member key, remote instance and both grant fingerprints.
type Peer struct {
	ID      pki.PeerID
	Groups  []string
	Local   pki.Addresses
	Binding [32]byte
}

func (p *Policy) matches(peer *Peer, k *flow, inbound, later bool) bool {
	rules := &p.outbound
	port := k.remotePort
	if inbound {
		rules = &p.inbound
		port = k.localPort
	}
	proto := anyProto
	switch k.protocol {
	case 6:
		proto = tcp
	case 17:
		proto = udp
	case 1, 58:
		proto = icmp
	}
	primary := k.local == peer.Local.IPv4 || k.local == peer.Local.IPv6
	for {
	nextRule:
		for i := range rules[proto] {
			r := &rules[proto][i]
			if r.first != 0 && (later || port < r.first || port > r.last) {
				continue
			}
			if r.peer != (pki.PeerID{}) && r.peer != peer.ID || r.remote.IsValid() && !r.remote.Contains(k.remote) {
				continue
			}
			if r.local.IsValid() {
				if !r.local.Contains(k.local) {
					continue
				}
			} else if !r.anyLocal && !primary {
				continue
			}
			for _, g := range r.groups {
				if !slices.Contains(peer.Groups, g) {
					continue nextRule
				}
			}
			return true
		}
		if proto == anyProto {
			return false
		}
		proto = anyProto
	}
}
