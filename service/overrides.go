package service

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"

	"go.yaml.in/yaml/v3"
)

// NodeOverrides replaces whole settings groups. Nil inherits the deployment.
// Local denials are added to the deployment's deny list.
type NodeOverrides struct {
	// A non-nil zero ID clears an inherited upstream.
	UpstreamPeer   *waysplice.PeerID   `yaml:"upstream_peer,omitempty"`
	KeepalivePeers *[]netip.Addr       `yaml:"keepalive_peers,omitempty"`
	Listen         *ListenerConfig     `yaml:",omitempty"`
	Publication    *EndpointPolicy     `yaml:",omitempty"`
	Relay          *bool               `yaml:",omitempty"`
	Announcements  *RouteAnnouncements `yaml:",omitempty"`
	Delivery       *GroupDelivery      `yaml:",omitempty"`
	MTU            *uint32             `yaml:",omitempty"`
	Timing         *Timing             `yaml:",omitempty"`
	Limits         *Capacity           `yaml:",omitempty"`
	TLS            *TLSOptions         `yaml:",omitempty"`
	Forwarding     *Forwarding         `yaml:",omitempty"`
	DenyList       `yaml:",inline"`
}

func (o NodeOverrides) Active() bool {
	return o.UpstreamPeer != nil || o.KeepalivePeers != nil || o.Listen != nil || o.Publication != nil || o.Relay != nil ||
		o.Announcements != nil || o.Delivery != nil || o.MTU != nil ||
		o.Timing != nil || o.Limits != nil || o.TLS != nil || o.Forwarding != nil ||
		len(o.DenyPeers) > 0 || len(o.DenyCertificates) > 0
}

type EndpointPolicy struct {
	Hide      bool `yaml:",omitempty"`
	Endpoints `yaml:",inline"`
}

type RouteAnnouncements struct {
	Prefixes   []netip.Prefix `yaml:",omitempty"`
	AnycastIPs []netip.Addr   `yaml:"anycast_ips,omitempty"`
}

type GroupDelivery struct {
	Broadcast bool         `yaml:",omitempty"`
	Multicast bool         `yaml:",omitempty"`
	Groups    []netip.Addr `yaml:",omitempty"`
}

type Timing struct {
	DialTimeout      time.Duration `yaml:"dial_timeout,omitempty"`
	Interval         time.Duration `yaml:",omitempty"`
	FailureThreshold int           `yaml:"failure_threshold,omitempty"`
}

type Capacity struct {
	MaxSessions         int `yaml:"max_sessions,omitempty"`
	MaxCircuits         int `yaml:"max_circuits,omitempty"`
	CircuitsPerNeighbor int `yaml:"circuits_per_neighbor,omitempty"`
	BytesPerSecond      int `yaml:"bytes_per_second,omitempty"`
}

// DefaultPerNeighbor returns half the circuit capacity, rounded up.
func (c Capacity) DefaultPerNeighbor() int {
	total := cmp.Or(c.MaxCircuits, waysplice.DefaultMaxCircuits)
	return total/2 + total%2
}

// ALPNList keeps the first protocol as the outbound choice.
type ALPNList []string

func (a *ALPNList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.SequenceNode {
		return errors.New("alpn: expected a list of protocols")
	}
	// The YAML decoder silently drops nulls from []string, which can
	// change the outbound protocol.
	for i, entry := range n.Content {
		if entry.ShortTag() == "!!null" {
			return fmt.Errorf("alpn[%d]: expected a protocol", i)
		}
	}
	return n.Decode((*[]string)(a))
}

type TLSOptions struct {
	ALPN             ALPNList `yaml:",omitempty"`
	CurvePreferences []string `yaml:"curve_preferences,omitempty"`
}

// NodeSettings preserves automatic values (including zero) for editing and export.
type NodeSettings struct {
	UpstreamPeer   waysplice.PeerID
	KeepalivePeers []netip.Addr
	// Nil selects DefaultUDPPort on each available address family.
	Listen        *ListenerConfig
	Publication   EndpointPolicy
	Relay         bool
	Announcements RouteAnnouncements
	Delivery      GroupDelivery
	MTU           uint32
	Timing        Timing
	Limits        Capacity
	TLS           TLSOptions
	Forwarding    Forwarding
	DenyList
}

func (c *nodeFields) applyOverrides(o NodeOverrides) {
	if o.UpstreamPeer != nil {
		c.UpstreamPeer = *o.UpstreamPeer
	}
	if v := o.KeepalivePeers; v != nil {
		c.KeepalivePeers = *v
	}
	if v := o.Listen; v != nil {
		c.Transport.Listen = v
	}
	if v := o.Publication; v != nil {
		c.Transport.Advertise, c.Transport.HideEndpoints = v.Endpoints, v.Hide
	}
	if o.Relay != nil {
		c.Relay = *o.Relay
	}
	if v := o.Announcements; v != nil {
		c.Routes.Advertise, c.AnycastIPs = v.Prefixes, v.AnycastIPs
	}
	if v := o.Delivery; v != nil {
		c.Broadcast, c.Multicast.Enabled, c.Multicast.Groups = v.Broadcast, v.Multicast, v.Groups
	}
	if o.MTU != nil {
		c.Interface.MTU = *o.MTU
	}
	if v := o.Timing; v != nil {
		c.DialTimeout, c.Probe.Interval, c.Probe.FailureThreshold = v.DialTimeout, v.Interval, v.FailureThreshold
	}
	if v := o.Limits; v != nil {
		c.Capacity = *v
	}
	if v := o.TLS; v != nil {
		c.Transport.TLSOptions = *v
	}
	if o.Forwarding != nil {
		c.Forwarding = *o.Forwarding
	}
	c.Trust.DenyPeers = mergeDenied(c.Trust.DenyPeers, o.DenyPeers)
	c.Trust.DenyCertificates = mergeDenied(c.Trust.DenyCertificates, o.DenyCertificates)
}

func mergeDenied[T comparable](base, local []T) []T {
	if len(local) == 0 {
		return base
	}
	combined := slices.Concat(base, local)
	seen := make(map[T]bool, len(combined))
	return slices.DeleteFunc(combined, func(v T) bool {
		duplicate := seen[v]
		seen[v] = true
		return duplicate
	})
}

// Settings applies edits to the inspected values without validating them.
// Treat shared pointers and slices as read-only.
func (info ProfileInfo) Settings(o NodeOverrides) NodeSettings {
	var c nodeFields
	if info.fields != nil {
		c = *info.fields
	}
	c.applyOverrides(o)
	return NodeSettings{
		UpstreamPeer:   c.UpstreamPeer,
		KeepalivePeers: c.KeepalivePeers,
		Listen:         c.Transport.Listen,
		Publication:    EndpointPolicy{c.Transport.HideEndpoints, c.Transport.Advertise},
		Relay:          c.Relay,
		Announcements:  RouteAnnouncements{c.Routes.Advertise, c.AnycastIPs},
		Delivery:       GroupDelivery{c.Broadcast, c.Multicast.Enabled, c.Multicast.Groups},
		MTU:            c.Interface.MTU,
		Timing:         Timing{c.DialTimeout, c.Probe.Interval, c.Probe.FailureThreshold},
		Limits:         c.Capacity,
		TLS:            c.Transport.TLSOptions,
		Forwarding:     c.Forwarding,
		DenyList:       c.Trust,
	}
}
