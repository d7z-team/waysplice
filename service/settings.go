package service

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/waysplicetun"

	"go.yaml.in/yaml/v3"
)

type credentialFiles struct {
	RootCA string `yaml:"root_ca,omitempty"`
	Cert   string `yaml:",omitempty"`
	Key    string `yaml:",omitempty"`
	Grant  string `yaml:",omitempty"`
}

type trustSettings struct {
	DenyPeers        []waysplice.PeerID `yaml:"deny_peers,omitempty"`
	DenyCertificates []string           `yaml:"deny_certificates,omitempty"`
}

type settings struct {
	nodeFields `yaml:",inline"`
	Firewall   yaml.Node
	path       string
	portable   bool
	policyMark uint32
}

// The common YAML fields have the same representation on input and output.
// Firewall input retains raw scalars until reload can validate it independently.
type nodeFields struct {
	PKI                 credentialFiles `yaml:",omitempty"`
	Trust               trustSettings   `yaml:",omitempty"`
	MaxSessions         int             `yaml:"max_sessions,omitempty"`
	MaxCircuits         int             `yaml:"max_circuits,omitempty"`
	CircuitsPerNeighbor int             `yaml:"circuits_per_neighbor,omitempty"`
	BytesPerSecond      int             `yaml:"bytes_per_second,omitempty"`
	Management          bool            `yaml:"management,omitempty"`
	StaticPeers         []string        `yaml:"static_peers,omitempty"`
	Relay               bool            `yaml:"relay,omitempty"`
	PathPolicy          pathSettings    `yaml:"path_policy,omitempty"`
	AnycastIPs          []netip.Addr    `yaml:"anycast_ips,omitempty"`
	Broadcast           bool            `yaml:"broadcast,omitempty"`
	Multicast           struct {
		Enabled bool         `yaml:",omitempty"`
		Groups  []netip.Addr `yaml:",omitempty"`
	} `yaml:",omitempty"`
	Interface struct {
		Mode       string `yaml:"mode,omitempty"`
		Name       string `yaml:"name,omitempty"`
		MTU        uint32 `yaml:"mtu,omitempty"`
		RouteTable uint32 `yaml:"route_table,omitempty"`
	} `yaml:",omitempty"`
	Forwards []ForwardRule `yaml:"forwards,omitempty"`
	Routes   struct {
		Advertise []netip.Prefix           `yaml:",omitempty"`
		Accept    waysplice.ImportedRoutes `yaml:",omitempty"`
	} `yaml:"routes,omitempty"`
	Transport struct {
		Listen           *endpoints `yaml:",omitempty"`
		Advertise        endpoints  `yaml:",omitempty"`
		HideEndpoints    bool       `yaml:"hide_endpoints,omitempty"`
		Interface        string     `yaml:",omitempty"`
		SocketMark       uint32     `yaml:"socket_mark,omitempty"`
		ALPN             string     `yaml:",omitempty"`
		CurvePreferences []string   `yaml:"curve_preferences,omitempty"`
	} `yaml:",omitempty"`
	Probe struct {
		Interval         time.Duration `yaml:",omitempty"`
		FailureThreshold int           `yaml:"failure_threshold,omitempty"`
	} `yaml:",omitempty"`
	DialTimeout time.Duration `yaml:"dial_timeout,omitempty"`
}

func (c *settings) tunOptions() waysplicetun.Options {
	return waysplicetun.Options{Name: c.Interface.Name, MTU: c.Interface.MTU, RouteTable: c.Interface.RouteTable, PolicyMark: c.policyMark}
}

type pathSettings struct {
	Default string            `yaml:",omitempty"`
	Peers   map[string]string `yaml:",omitempty"`
}

func (p pathSettings) parse() (waysplice.PathPolicy, error) {
	var policy waysplice.PathPolicy
	switch p.Default {
	case "", waysplice.Auto.String():
	case waysplice.DirectOnly.String():
		policy.Default = waysplice.DirectOnly
	default:
		return policy, errors.New("default must be auto or direct-only")
	}
	if len(p.Peers) == 0 {
		return policy, nil
	}
	policy.Peers = make(map[netip.Addr]waysplice.PathMode, len(p.Peers))
	for raw, value := range p.Peers {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return policy, fmt.Errorf("peers: invalid address %q", raw)
		}
		if _, exists := policy.Peers[ip]; exists {
			return policy, fmt.Errorf("peers: duplicate address %s", ip)
		}
		var mode waysplice.PathMode
		switch value {
		case waysplice.Auto.String():
			mode = waysplice.Auto
		case waysplice.DirectOnly.String():
			mode = waysplice.DirectOnly
		case waysplice.RelayOnly.String():
			mode = waysplice.RelayOnly
		default:
			return policy, fmt.Errorf("peers: %s must use auto, direct-only or relay-only", ip)
		}
		policy.Peers[ip] = mode
	}
	return policy, nil
}

func (c *settings) checkAdvertisements(id pki.Identity) error {
	for _, prefix := range c.Routes.Advertise {
		if !id.AllowsRoute(prefix) {
			return fmt.Errorf("routes.advertise: %s outside local grant", prefix)
		}
	}
	for _, vip := range c.AnycastIPs {
		if !slices.Contains(id.AnycastIPs, vip) {
			return fmt.Errorf("anycast_ips: %s outside local grant", vip)
		}
	}
	return nil
}

func (c *settings) topology(id pki.Identity) (waysplice.Topology, error) {
	if c.MaxSessions < 0 {
		return waysplice.Topology{}, errors.New("max_sessions must be non-negative")
	}
	if c.MaxCircuits < 0 || c.CircuitsPerNeighbor < 0 {
		return waysplice.Topology{}, errors.New("max_circuits and circuits_per_neighbor must be non-negative")
	}
	local := waysplice.Member{
		ID: id.ID, IPv4: id.IPv4, IPv6: id.IPv6,
		Transit: c.Relay, BytesPerSecond: c.BytesPerSecond,
		RoutedPrefixes: c.Routes.Advertise, AnycastIPs: c.AnycastIPs, MulticastGroups: c.Multicast.Groups,
	}
	if err := c.checkAdvertisements(id); err != nil {
		return waysplice.Topology{}, err
	}
	if !c.Multicast.Enabled && len(c.Multicast.Groups) > 0 {
		return waysplice.Topology{}, errors.New("multicast.groups requires multicast.enabled")
	}
	topology := waysplice.Topology{
		Automatic: true, Members: []waysplice.Member{local},
		AcceptRoutes: c.Routes.Accept, EnableBroadcast: c.Broadcast, EnableMulticast: c.Multicast.Enabled,
	}
	switch c.Interface.Mode {
	case "tun":
		if err := c.tunOptions().ValidateRoutes(c.Routes.Accept.Prefixes()); err != nil {
			return waysplice.Topology{}, err
		}
	case "netstack", "none", "external":
		if c.Interface.Name != "" || c.Interface.RouteTable != 0 {
			return waysplice.Topology{}, errors.New("interface.name and route_table require tun")
		}
	default:
		return waysplice.Topology{}, fmt.Errorf("interface.mode: unknown mode %q", c.Interface.Mode)
	}
	if len(c.Forwards) > 0 && c.Interface.Mode != "netstack" {
		return waysplice.Topology{}, errors.New("forwards require netstack")
	}
	if c.Interface.Mode == "none" && (len(c.Routes.Accept)+len(c.Routes.Advertise)+len(c.AnycastIPs) > 0 || c.Interface.MTU != 0) {
		return waysplice.Topology{}, errors.New("routes and MTU require an IP interface")
	}
	if mtu := c.Interface.MTU; mtu != 0 && (mtu < waysplice.MinMTU || mtu > waysplice.MaxIPPacketSize) {
		return waysplice.Topology{}, fmt.Errorf("interface.mtu must be between %d and %d", waysplice.MinMTU, waysplice.MaxIPPacketSize)
	}
	return topology, nil
}

// staticEndpoints parses physical entry points in order, coalescing equal addresses.
// A populated cluster also excludes its reserved mesh addresses.
func staticEndpoints(entries []string, cluster pki.Cluster) ([]waysplice.Endpoint, error) {
	var peers []waysplice.Endpoint
	seen := make(map[waysplice.Endpoint]bool, len(entries))
	for i, raw := range entries {
		proto, address, _ := strings.Cut(raw, "://")
		ap, err := netip.ParseAddrPort(address)
		ep := waysplice.Endpoint{Network: proto, Address: ap}
		ip := ap.Addr().WithZone("")
		if err != nil || !ep.Valid() || cluster.Contains(ip) {
			return nil, fmt.Errorf("static_peers[%d]: expected physical tcp:// or udp:// endpoint", i)
		}
		if !seen[ep] {
			seen[ep] = true
			peers = append(peers, ep)
		}
	}
	return peers, nil
}

// Decode raw scalars so names like 007 survive YAML type inference. Explicit
// empty or null selectors must not silently broaden a rule.
func parseFirewall(node yaml.Node) (*firewall.Config, error) {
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
			r := &(*rules)[j]
			var groups string
			fields := map[string]*string{"proto": &r.Proto, "port": &r.Port, "groups": &groups, "peer": &r.Peer, "cidr": &r.CIDR, "local_cidr": &r.LocalCIDR}
			for k := 0; k < len(row.Content); k += 2 {
				key, value := row.Content[k].Value, row.Content[k+1]
				target := fields[key]
				if target == nil || *target != "" || value.Kind != yaml.ScalarNode || value.ShortTag() == "!!null" || value.Value == "" {
					return nil, fmt.Errorf("firewall.%s[%d]: invalid or duplicate field %q", name, j, key)
				}
				*target = value.Value
			}
			if groups != "" {
				r.Groups = strings.Split(groups, ",")
			}
		}
	}
	return &cfg, nil
}
