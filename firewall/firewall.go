// Package firewall filters local and downstream IP traffic by authenticated peer.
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

// Config allows new local outbound traffic by default. A non-nil Outbound
// list replaces that default, including when empty. Inbound and Forward
// traffic require a matching rule.
type Config struct {
	Inbound  []Rule
	Outbound []Rule
	Forward  []Rule
}

// MarshalYAML preserves an explicit empty outbound list.
func (c Config) MarshalYAML() (any, error) {
	out := struct {
		Inbound  []Rule  `yaml:",omitempty"`
		Outbound *[]Rule `yaml:",omitempty"`
		Forward  []Rule  `yaml:",omitempty"`
	}{Inbound: c.Inbound, Forward: c.Forward}
	if c.Outbound != nil {
		out.Outbound = &c.Outbound
	}
	return out, nil
}

const (
	ForwardIn  = "in"  // Mesh to downstream.
	ForwardOut = "out" // Downstream to mesh.
)

// Rule matches the authenticated peer and the inner IP packet. All conditions
// must match, including every group. Port matches the destination. CIDR matches
// the remote address and LocalCIDR the local or downstream address.
// Only Forward rules take a Direction (ForwardIn or ForwardOut).
type Rule struct {
	Direction string   `yaml:",omitempty"`
	Proto     string   `yaml:",omitempty"`
	Port      string   `yaml:",omitempty"`
	Groups    []string `yaml:",omitempty"`
	Peer      string   `yaml:",omitempty"`
	CIDR      string   `yaml:",omitempty"`
	LocalCIDR string   `yaml:"local_cidr,omitempty"`
}

// Equal compares rules in order and distinguishes default outbound from deny-all.
func (a Config) Equal(b Config) bool {
	equal := func(x, y Rule) bool {
		return x.Direction == y.Direction && x.Proto == y.Proto && x.Port == y.Port &&
			x.Peer == y.Peer && x.CIDR == y.CIDR && x.LocalCIDR == y.LocalCIDR && slices.Equal(x.Groups, y.Groups)
	}
	return (a.Outbound == nil) == (b.Outbound == nil) && slices.EqualFunc(a.Inbound, b.Inbound, equal) &&
		slices.EqualFunc(a.Outbound, b.Outbound, equal) && slices.EqualFunc(a.Forward, b.Forward, equal)
}

type matcher struct {
	groups        []string
	peer          *pki.PeerID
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

type ruleTable [len(protocolNames)][]matcher

// Policy is immutable after compilation.
type Policy struct {
	inbound, outbound, forwardIn, forwardOut ruleTable
	defaultOutbound                          bool
	// A flow can identify an old revision without retaining its rule tables.
	revision *byte
}

// Compile takes a private copy of the rule conditions.
func Compile(config Config) (*Policy, error) {
	policy := Policy{revision: new(byte), defaultOutbound: config.Outbound == nil}
	for _, list := range []struct {
		name  string
		rules []Rule
		table *ruleTable
	}{
		{"inbound", config.Inbound, &policy.inbound},
		{"outbound", config.Outbound, &policy.outbound},
		{"forward", config.Forward, nil},
	} {
		for i, r := range list.rules {
			table := list.table
			switch {
			case table != nil:
				if r.Direction != "" {
					return nil, fmt.Errorf("firewall.%s[%d]: direction requires a forward rule", list.name, i)
				}
			case r.Direction == ForwardIn:
				table = &policy.forwardIn
			case r.Direction == ForwardOut:
				table = &policy.forwardOut
			default:
				return nil, fmt.Errorf("firewall.forward[%d]: direction must be in or out", i)
			}
			proto, m, err := r.compile()
			if err != nil {
				return nil, fmt.Errorf("firewall.%s[%d]: %w", list.name, i, err)
			}
			table[proto] = append(table[proto], m)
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
		m.peer = new(pki.PeerID)
		if err := m.peer.UnmarshalText([]byte(r.Peer)); err != nil || *m.peer == (pki.PeerID{}) {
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
	ID        pki.PeerID
	Groups    []string
	Local     pki.Addresses
	LocalVIPs []netip.Addr
	Binding   [32]byte
}

// Forwards reports whether the authorized local-side address is downstream.
// A received multicast or broadcast packet is delivered locally.
func (p *Peer) Forwards(local netip.Addr, groupDestination bool) bool {
	return !groupDestination && local != p.Local.IPv4 && local != p.Local.IPv6 && !slices.Contains(p.LocalVIPs, local)
}

func (p *Policy) matches(peer *Peer, k *flow, inbound, later bool) bool {
	rules, port := &p.outbound, k.remotePort
	switch {
	case inbound && k.forward:
		rules, port = &p.forwardIn, k.localPort
	case inbound:
		rules, port = &p.inbound, k.localPort
	case k.forward:
		rules = &p.forwardOut
	case p.defaultOutbound:
		return true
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
	for {
	nextRule:
		for i := range rules[proto] {
			r := &rules[proto][i]
			if r.first != 0 && (later || port < r.first || port > r.last) {
				continue
			}
			if r.peer != nil && *r.peer != peer.ID || r.remote.IsValid() && !r.remote.Contains(k.remote) {
				continue
			}
			if r.local.IsValid() {
				if !r.local.Contains(k.local) {
					continue
				}
			} else if !r.anyLocal && k.groupDestination {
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
