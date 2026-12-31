// Package policyyaml maps node policies and client overrides to and from YAML.
package policyyaml

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"

	"go.yaml.in/yaml/v3"
)

func parsePathMode(value string, modes []waysplice.PathMode) (waysplice.PathMode, bool) {
	for _, mode := range modes {
		if mode.String() == value {
			return mode, true
		}
	}
	return 0, false
}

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
	defaultModes, peerModes := waysplice.PathPolicyModes()
	if defaultMode != "" {
		mode, ok := parsePathMode(defaultMode, defaultModes)
		if !ok {
			return policy, errors.New("default must be auto, prefer-direct or direct-only")
		}
		policy.Default = mode
	}
	if peers == nil {
		return policy, nil
	}
	policy.Peers = make(map[netip.Addr]waysplice.PathMode, len(peers.Content)/2)
	for i := 0; i < len(peers.Content); i += 2 {
		raw, value := peers.Content[i].Value, peers.Content[i+1]
		ip, err := netip.ParseAddr(raw)
		if err != nil || !scalar(peers.Content[i]) {
			return policy, fmt.Errorf("peers: invalid address %q", raw)
		}
		if _, exists := policy.Peers[ip]; exists {
			return policy, fmt.Errorf("peers: duplicate address %s", ip)
		}
		mode, ok := parsePathMode(value.Value, peerModes)
		if !ok || !scalar(value) {
			return policy, fmt.Errorf("peers: invalid path mode %q for %s", value.Value, ip)
		}
		policy.Peers[ip] = mode
	}
	return policy, nil
}

type PathPolicy waysplice.PathPolicy

func (p PathPolicy) MarshalYAML() (any, error) {
	defaultModes, peerModes := waysplice.PathPolicyModes()
	if !slices.Contains(defaultModes, p.Default) {
		return nil, errors.New("path_policy: default must be auto, prefer-direct or direct-only")
	}
	out := struct {
		Default string
		Peers   map[string]string `yaml:",omitempty"`
	}{Default: p.Default.String(), Peers: make(map[string]string, len(p.Peers))}
	for ip, mode := range p.Peers {
		if !ip.IsValid() || !slices.Contains(peerModes, mode) {
			return nil, fmt.Errorf("path_policy: invalid peer %s with mode %s", ip, mode)
		}
		out.Peers[ip.String()] = mode.String()
	}
	return out, nil
}

// DecodeFirewall preserves names like 007 and rejects empty or null selectors
// that would otherwise broaden a rule.
func DecodeFirewall(node yaml.Node) (firewall.Config, error) {
	var cfg firewall.Config
	if node.IsZero() {
		return cfg, nil
	}
	if node.Kind != yaml.MappingNode {
		return cfg, errors.New("firewall: expected a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		name, list := node.Content[i].Value, node.Content[i+1]
		var dst *[]firewall.Rule
		switch name {
		case "inbound":
			dst = &cfg.Inbound
		case "outbound":
			dst = &cfg.Outbound
		case "forward":
			dst = &cfg.Forward
		default:
			return firewall.Config{}, fmt.Errorf("firewall: unknown field %q", name)
		}
		if *dst != nil || list.Kind != yaml.SequenceNode {
			return firewall.Config{}, fmt.Errorf("firewall.%s: expected a single list", name)
		}
		rules := make([]firewall.Rule, len(list.Content))
		for j, row := range list.Content {
			if err := decodeRule(row, &rules[j]); err != nil {
				return firewall.Config{}, fmt.Errorf("firewall.%s[%d]: %w", name, j, err)
			}
		}
		*dst = rules
	}
	return cfg, nil
}

func decodeRule(row *yaml.Node, r *firewall.Rule) error {
	if row.Kind != yaml.MappingNode {
		return errors.New("expected a rule")
	}
	fields := map[string]*string{
		"direction": &r.Direction, "proto": &r.Proto, "port": &r.Port,
		"peer": &r.Peer, "cidr": &r.CIDR, "local_cidr": &r.LocalCIDR,
	}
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
		if value.Kind != yaml.SequenceNode || len(value.Content) == 0 {
			return errors.New("groups must be a non-empty list")
		}
		r.Groups = make([]string, len(value.Content))
		for j, group := range value.Content {
			if !scalar(group) {
				return errors.New("invalid group")
			}
			r.Groups[j] = group.Value
		}
	}
	return nil
}

func scalar(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() != "!!null" && n.Value != ""
}
