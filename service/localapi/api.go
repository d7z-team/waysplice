// Package localapi provides the Unix management client and service diagnostics.
package localapi

import (
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/portmap"
)

// Snapshot contains local node diagnostics.
type Snapshot struct {
	Exits   []waysplice.ExitStatus `json:"exits,omitempty"`
	Traffic waysplice.PortStats    `json:"traffic"`
	Revocations
	Node            waysplice.ControlStatus `json:"node"`
	Addresses       pki.Addresses           `json:"addresses"`
	DirectPaths     int                     `json:"direct_paths"`
	DirectNeighbors int                     `json:"direct_neighbors"`
	RelayPaths      int                     `json:"relay_paths"`
	Relay           waysplice.RelayStatus   `json:"relay"`
	Advertised      []waysplice.Endpoint    `json:"advertised"`
	Listeners       []waysplice.Endpoint    `json:"listeners,omitempty"`
	Forwards        []ForwardStatus         `json:"forwards,omitempty"`
}

// Routes describes the running node's route configuration and default gateways.
type Routes struct {
	Members   []netip.Prefix           `json:"members"`
	Anycast   []netip.Addr             `json:"anycast,omitempty"`
	Advertise []netip.Prefix           `json:"advertise,omitempty"`
	Accept    waysplice.ImportedRoutes `json:"accept,omitempty"`
	Exits     []waysplice.ExitStatus   `json:"exits,omitempty"`
}

// ForwardStatus describes one bound listener, including its assigned port.
// Direction is "host_to_mesh" or "mesh_to_host".
type ForwardStatus struct {
	Direction     string                `json:"direction"`
	Protocol      string                `json:"protocol"`
	Listen        netip.AddrPort        `json:"listen"`
	Target        netip.AddrPort        `json:"target"`
	ProxyProtocol portmap.ProxyProtocol `json:"proxy_protocol,omitempty"`
}

// Destination describes local observations for one address.
type Destination struct {
	IP                netip.Addr                  `json:"ip"`
	Kind              string                      `json:"kind"`
	Local             bool                        `json:"local,omitempty"`
	Candidates        []waysplice.PeerID          `json:"candidates,omitempty"`
	Route             *waysplice.ImportedRoute    `json:"route,omitempty"`
	Gateway           *waysplice.PeerID           `json:"gateway,omitempty"`
	Owner             *waysplice.PeerID           `json:"owner,omitempty"`
	PathPolicy        *PathPolicy                 `json:"path_policy,omitempty"`
	Path              *waysplice.PathStatus       `json:"preferred_path,omitempty"`
	Paths             []waysplice.DestinationPath `json:"paths,omitempty"`
	Observations      []waysplice.IPObservation   `json:"observations"`
	LastLookupFailure string                      `json:"last_lookup_failure,omitempty"`
}

// GatewayAddress returns the candidate's primary address when known.
func (d *Destination) GatewayAddress() netip.Addr {
	if d.Gateway == nil {
		return netip.Addr{}
	}
	if d.Route != nil && d.Route.Via.IsValid() {
		return d.Route.Via
	}
	if d.Path != nil {
		if addr := d.Path.Addresses.ForIP(d.IP); addr.IsValid() {
			return addr
		}
	}
	for _, o := range d.Observations {
		if o.Peer == *d.Gateway && o.Decision == "discovered" {
			return o.Addresses.ForIP(d.IP)
		}
	}
	return netip.Addr{}
}

// TraceEvent carries the initial authenticated path, one physical hop or a terminal error.
type TraceEvent struct {
	Path  *waysplice.PathStatus `json:"path,omitempty"`
	Hop   *TraceHop             `json:"hop,omitempty"`
	Error string                `json:"error,omitempty"`
}

// TraceHop records one ICMP probe. Status is hop, reached, unreachable or timeout.
type TraceHop struct {
	TTL     int           `json:"ttl"`
	Status  string        `json:"status"`
	Address netip.Addr    `json:"address,omitzero"`
	RTT     time.Duration `json:"rtt,omitempty"`
	Code    int           `json:"code,omitempty"`
}

// PathPolicy reports the configured mode and the effective mode for a known peer.
type PathPolicy struct {
	Configured string `json:"configured"`
	Effective  string `json:"effective,omitempty"`
}

// Revocations summarizes the policies loaded by the running process.
type Revocations struct {
	DeniedPeers        int                          `json:"denied_peers"`
	DeniedCertificates int                          `json:"denied_certificates"`
	Evidence           []waysplice.RevocationStatus `json:"evidence,omitempty"`
}

// Report is the result of one serialized management operation.
type Report struct {
	Applied   []string `json:"applied,omitempty"`
	Unchanged []string `json:"unchanged,omitempty"`
	Failed    []string `json:"failed,omitempty"`
	Restart   []string `json:"restart_required,omitempty"`

	Revocations
}
