// Package localapi provides the Unix management client and service diagnostics.
package localapi

import (
	"net/netip"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/pki"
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
	Listeners       []waysplice.Endpoint    `json:"listeners,omitempty"`
	Forwards        []ForwardStatus         `json:"forwards,omitempty"`
	Destination     *Destination            `json:"destination,omitempty"`
}

// ForwardStatus describes one bound listener, including its assigned port.
// Direction is "host_to_mesh" or "mesh_to_host".
type ForwardStatus struct {
	Direction string         `json:"direction"`
	Protocol  string         `json:"protocol"`
	Listen    netip.AddrPort `json:"listen"`
	Target    netip.AddrPort `json:"target"`
}

// Destination describes local observations for one address.
type Destination struct {
	IP           netip.Addr                `json:"ip"`
	Kind         string                    `json:"kind"`
	Route        *waysplice.ImportedRoute  `json:"route,omitempty"`
	Gateway      *waysplice.PeerID         `json:"gateway,omitempty"`
	Owner        *waysplice.PeerID         `json:"owner,omitempty"`
	PathPolicy   *PathPolicy               `json:"path_policy,omitempty"`
	Path         *waysplice.PathStatus     `json:"preferred_path,omitempty"`
	Observations []waysplice.IPObservation `json:"observations"`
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
