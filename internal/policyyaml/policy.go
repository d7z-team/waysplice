// Package policyyaml maps node policies and client overrides to and from YAML.
package policyyaml

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"

	"go.yaml.in/yaml/v3"
)

func DecodePaths(node yaml.Node) (waysplice.PathPolicy, error) {
	var policy waysplice.PathPolicy
	if node.IsZero() {
		return policy, nil
	}
	if node.Kind != yaml.MappingNode {
		return policy, errors.New("expected a mapping")
	}
	var defaultMode string
	var peers *yaml.Node
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i].Value, node.Content[i+1]
		switch {
		case key == "default" && defaultMode == "" && scalar(value):
			defaultMode = value.Value
		case key == "peers" && peers == nil && value.Kind == yaml.MappingNode:
			peers = value
		default:
			return policy, fmt.Errorf("invalid or duplicate field %q", key)
		}
	}
	switch defaultMode {
	case "", waysplice.Auto.String():
	case waysplice.DirectOnly.String():
		policy.Default = waysplice.DirectOnly
	default:
		return policy, errors.New("default must be auto or direct-only")
	}
	if peers == nil {
		return policy, nil
	}
	policy.Peers = make(map[netip.Addr]waysplice.PathMode, len(peers.Content)/2)
	for i := 0; i < len(peers.Content); i += 2 {
		raw, mode := peers.Content[i].Value, peers.Content[i+1]
		ip, err := netip.ParseAddr(raw)
		if err != nil || !scalar(peers.Content[i]) {
			return policy, fmt.Errorf("peers: invalid address %q", raw)
		}
		if _, exists := policy.Peers[ip]; exists {
			return policy, fmt.Errorf("peers: duplicate address %s", ip)
		}
		if !scalar(mode) {
			return policy, fmt.Errorf("peers: invalid mode for %s", ip)
		}
		switch mode.Value {
		case waysplice.Auto.String():
			policy.Peers[ip] = waysplice.Auto
		case waysplice.DirectOnly.String():
			policy.Peers[ip] = waysplice.DirectOnly
		case waysplice.RelayOnly.String():
			policy.Peers[ip] = waysplice.RelayOnly
		default:
			return policy, fmt.Errorf("peers: %s must use auto, direct-only or relay-only", ip)
		}
	}
	return policy, nil
}

type PathPolicy waysplice.PathPolicy

func (p PathPolicy) MarshalYAML() (any, error) {
	if p.Default != waysplice.Auto && p.Default != waysplice.DirectOnly {
		return nil, errors.New("path_policy: default must be auto or direct-only")
	}
	out := struct {
		Default string
		Peers   map[string]string `yaml:",omitempty"`
	}{Default: p.Default.String(), Peers: make(map[string]string, len(p.Peers))}
	for ip, mode := range p.Peers {
		if !ip.IsValid() || mode > waysplice.RelayOnly {
			return nil, fmt.Errorf("path_policy: invalid peer %s with mode %s", ip, mode)
		}
		out.Peers[ip.String()] = mode.String()
	}
	return out, nil
}

type GroupFormat uint8

const (
	GroupCSV GroupFormat = iota
	GroupList
)

// Decode raw scalars so names like 007 survive YAML type inference. Explicit
// empty or null selectors must not silently broaden a rule.
func DecodeFirewall(node yaml.Node, format GroupFormat) (*firewall.Config, error) {
	if node.IsZero() {
		return nil, nil //nolint:nilnil // Only an omitted firewall disables filtering.
	}
	if node.Kind != yaml.MappingNode {
		return nil, errors.New("firewall must be a mapping")
	}
	var cfg firewall.Config
	for i := 0; i < len(node.Content); i += 2 {
		name, list := node.Content[i].Value, node.Content[i+1]
		var rules *[]firewall.Rule
		switch name {
		case "inbound":
			rules = &cfg.Inbound
		case "outbound":
			rules = &cfg.Outbound
		default:
			return nil, fmt.Errorf("unknown firewall field %q", name)
		}
		if *rules != nil || list.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("firewall.%s must be a single list", name)
		}
		*rules = make([]firewall.Rule, len(list.Content))
		for j, row := range list.Content {
			if row.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("firewall.%s[%d]: expected a rule", name, j)
			}
			if err := decodeRule(row, &(*rules)[j], format); err != nil {
				return nil, fmt.Errorf("firewall.%s[%d]: %w", name, j, err)
			}
		}
	}
	return &cfg, nil
}

func decodeRule(row *yaml.Node, r *firewall.Rule, format GroupFormat) error {
	fields := map[string]*string{"proto": &r.Proto, "port": &r.Port, "peer": &r.Peer, "cidr": &r.CIDR, "local_cidr": &r.LocalCIDR}
	for i := 0; i < len(row.Content); i += 2 {
		key, value := row.Content[i].Value, row.Content[i+1]
		if key != "groups" {
			target := fields[key]
			if target == nil || *target != "" || !scalar(value) {
				return fmt.Errorf("invalid or duplicate field %q", key)
			}
			*target = value.Value
			continue
		}
		if r.Groups != nil {
			return errors.New("duplicate groups")
		}
		switch {
		case format == GroupCSV && scalar(value):
			r.Groups = strings.Split(value.Value, ",")
		case format == GroupList && value.Kind == yaml.SequenceNode && len(value.Content) > 0:
			r.Groups = make([]string, len(value.Content))
			for j, group := range value.Content {
				if !scalar(group) {
					return errors.New("invalid group")
				}
				r.Groups[j] = group.Value
			}
		default:
			return errors.New("invalid groups")
		}
	}
	return nil
}

func scalar(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() != "!!null" && n.Value != ""
}

// NodeFirewall writes node.yml groups as a single comma-separated selector.
type NodeFirewall firewall.Config

func (f *NodeFirewall) MarshalYAML() (any, error) {
	// Validate first so a comma inside one name cannot turn into two groups.
	if _, err := firewall.Compile((*firewall.Config)(f)); err != nil {
		return nil, err
	}
	type rule struct {
		Proto, Port, Peer, Groups, CIDR string `yaml:",omitempty"`
		LocalCIDR                       string `yaml:"local_cidr,omitempty"`
	}
	encode := func(src []firewall.Rule) []rule {
		dst := make([]rule, len(src))
		for i, r := range src {
			dst[i] = rule{
				Proto: r.Proto, Port: r.Port, Peer: r.Peer, Groups: strings.Join(r.Groups, ","),
				CIDR: r.CIDR, LocalCIDR: r.LocalCIDR,
			}
		}
		return dst
	}
	return struct {
		Inbound, Outbound []rule `yaml:",omitempty"`
	}{Inbound: encode(f.Inbound), Outbound: encode(f.Outbound)}, nil
}
