package service

import (
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
)

// NodeOverrides replaces whole settings groups. Nil inherits the deployment.
// DenyPeers adds local entries to the deployment's deny list.
type NodeOverrides struct {
	Listen        *ListenerConfig     `yaml:",omitempty"`
	Publication   *EndpointPolicy     `yaml:",omitempty"`
	Relay         *bool               `yaml:",omitempty"`
	Announcements *RouteAnnouncements `yaml:",omitempty"`
	Delivery      *GroupDelivery      `yaml:",omitempty"`
	MTU           *uint32             `yaml:",omitempty"`
	Timing        *Timing             `yaml:",omitempty"`
	Limits        *Capacity           `yaml:",omitempty"`
	TLS           *TLSOptions         `yaml:",omitempty"`
	DenyPeers     []waysplice.PeerID  `yaml:"deny_peers,omitempty"`
}

func (o NodeOverrides) Active() bool {
	return o.Listen != nil || o.Publication != nil || o.Relay != nil ||
		o.Announcements != nil || o.Delivery != nil || o.MTU != nil ||
		o.Timing != nil || o.Limits != nil || o.TLS != nil || len(o.DenyPeers) > 0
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

type TLSOptions struct {
	ALPN             string   `yaml:",omitempty"`
	CurvePreferences []string `yaml:"curve_preferences,omitempty"`
}

// NodeSettings preserves automatic values (including zero) for editing and export.
type NodeSettings struct {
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
	DenyPeers     []waysplice.PeerID
}

func (c *nodeFields) applyOverrides(o NodeOverrides) {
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
	if len(o.DenyPeers) > 0 {
		combined := slices.Concat(c.Trust.DenyPeers, o.DenyPeers)
		seen := make(map[waysplice.PeerID]bool, len(combined))
		c.Trust.DenyPeers = slices.DeleteFunc(combined, func(id waysplice.PeerID) bool {
			duplicate := seen[id]
			seen[id] = true
			return duplicate
		})
	}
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
		Listen:        c.Transport.Listen,
		Publication:   EndpointPolicy{c.Transport.HideEndpoints, c.Transport.Advertise},
		Relay:         c.Relay,
		Announcements: RouteAnnouncements{c.Routes.Advertise, c.AnycastIPs},
		Delivery:      GroupDelivery{c.Broadcast, c.Multicast.Enabled, c.Multicast.Groups},
		MTU:           c.Interface.MTU,
		Timing:        Timing{c.DialTimeout, c.Probe.Interval, c.Probe.FailureThreshold},
		Limits:        c.Capacity,
		TLS:           c.Transport.TLSOptions,
		DenyPeers:     c.Trust.DenyPeers,
	}
}
