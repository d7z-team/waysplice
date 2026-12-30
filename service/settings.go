package service

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/netlisten"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/waysplicetun"

	"go.yaml.in/yaml/v3"
)

// DenyList blocks public key identities and individual certificates.
// In-memory deployments require one PEM certificate per entry.
type DenyList struct {
	DenyPeers        []waysplice.PeerID `yaml:"deny_peers,omitempty"`
	DenyCertificates []string           `yaml:"deny_certificates,omitempty"`
}

type settings struct {
	pki             credentialSources
	credentialsOnly bool
	nodeFields      `yaml:",inline"`
	PathPolicy      yaml.Node `yaml:"path_policy"`
	Firewall        yaml.Node
	path            string
	socketPath      string
	vpn             bool
	policyMark      uint32
}

// Raw policy fields stay separate so reload can validate each one independently.
type nodeFields struct {
	Trust          DenyList `yaml:",omitempty"`
	Capacity       `yaml:",inline"`
	Management     *bool            `yaml:"management,omitempty"`
	KeepalivePeers []netip.Addr     `yaml:"keepalive_peers,omitempty"`
	UpstreamPeer   waysplice.PeerID `yaml:"-"`
	StaticPeers    []string         `yaml:"static_peers,omitempty"`
	Relay          bool             `yaml:"relay,omitempty"`
	AnycastIPs     []netip.Addr     `yaml:"anycast_ips,omitempty"`
	Broadcast      bool             `yaml:"broadcast,omitempty"`
	Multicast      struct {
		Enabled bool         `yaml:",omitempty"`
		Groups  []netip.Addr `yaml:",omitempty"`
	} `yaml:",omitempty"`
	Interface struct {
		Mode       string `yaml:"mode,omitempty"`
		Name       string `yaml:"name,omitempty"`
		MTU        uint32 `yaml:"mtu,omitempty"`
		RouteTable uint32 `yaml:"route_table,omitempty"`
	} `yaml:",omitempty"`
	Forwards   []ForwardRule `yaml:"forwards,omitempty"`
	Forwarding Forwarding    `yaml:"forwarding,omitempty"`
	Routes     struct {
		Advertise []netip.Prefix           `yaml:",omitempty"`
		Accept    waysplice.ImportedRoutes `yaml:",omitempty"`
	} `yaml:"routes,omitempty"`
	Transport struct {
		Listen        *ListenerConfig `yaml:",omitempty"`
		Advertise     Endpoints       `yaml:",omitempty"`
		HideEndpoints bool            `yaml:"hide_endpoints,omitempty"`
		Interface     string          `yaml:",omitempty"`
		SocketMark    uint32          `yaml:"socket_mark,omitempty"`
		TCPFallback   netip.AddrPort  `yaml:"tcp_fallback,omitempty"`
		UDPFallback   netip.AddrPort  `yaml:"udp_fallback,omitempty"`
		TLSOptions    `yaml:",inline"`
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

type staticPeers struct {
	ordered    []string
	endpoints  []waysplice.Endpoint
	webSockets []string
}

func (c *nodeFields) parseStaticPeers(cluster pki.Cluster, local waysplice.PeerID) (staticPeers, error) {
	var peers staticPeers
	if c.UpstreamPeer != (waysplice.PeerID{}) {
		if c.UpstreamPeer == local {
			return peers, errors.New("upstream_peer: cannot be the local member")
		}
		if len(c.StaticPeers) == 0 {
			return peers, errors.New("static_peers: upstream_peer requires at least one endpoint")
		}
	}
	seen := make(map[string]bool, len(c.StaticPeers))
	for i, raw := range c.StaticPeers {
		var ep waysplice.Endpoint
		var key string
		proto, address, _ := strings.Cut(raw, "://")
		if strings.EqualFold(proto, "ws") || strings.EqualFold(proto, "wss") {
			u, err := netlisten.ParseWebSocket(raw, false)
			if err != nil {
				return peers, fmt.Errorf("static_peers[%d]: %w", i, err)
			}
			if u.IP.IsValid() && cluster.Contains(u.IP.WithZone("")) {
				return peers, fmt.Errorf("static_peers[%d]: WebSocket host inside the mesh", i)
			}
			key = u.String()
		} else {
			ap, err := netip.ParseAddrPort(address)
			ep = waysplice.Endpoint{Network: proto, Address: ap}
			ip := ap.Addr().WithZone("")
			if err != nil || !ep.Valid() || cluster.Contains(ip) {
				return peers, fmt.Errorf("static_peers[%d]: expected physical tcp://, udp://, ws:// or wss:// endpoint", i)
			}
			if ep.Network == "udp" && !c.Transport.Listen.SupportsUDP(ip) {
				return peers, fmt.Errorf("static_peers[%d]: missing UDP listener for udp://%s", i, ep.Address)
			}
			raw = proto + "://" + ap.String()
			key = raw
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		peers.ordered = append(peers.ordered, raw)
		if ep.Address.IsValid() {
			peers.endpoints = append(peers.endpoints, ep)
		} else {
			peers.webSockets = append(peers.webSockets, raw)
		}
	}
	return peers, nil
}
