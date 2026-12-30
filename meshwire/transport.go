// Package meshwire defines the TLS protocol identifier and the shared UDP socket contract for mesh transports.
package meshwire

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net"
	"slices"

	"gopkg.d7z.net/waysplice/internal/protocol"

	"github.com/quic-go/quic-go"
)

// ALPN is the default TLS application protocol identifier for mesh connections.
const ALPN = protocol.DefaultALPN

// ResolveALPN validates and copies an ordered protocol list. With no explicit
// list, a cluster CA adds its fingerprint to the standard protocol.
func ResolveALPN(ids []string, cluster *x509.Certificate) ([]string, error) {
	if len(ids) == 0 {
		ids = []string{ALPN}
		if cluster != nil {
			sum := sha256.Sum256(cluster.Raw)
			ids = append(ids, fmt.Sprintf("%x", sum[:8]))
		}
		return ids, nil
	}
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		if len(id) == 0 || len(id) > 255 {
			return nil, fmt.Errorf("ALPN[%d]: expected 1 to 255 bytes", i)
		}
		if seen[id] {
			return nil, fmt.Errorf("ALPN[%d]: duplicate protocol", i)
		}
		seen[id] = true
	}
	return slices.Clone(ids), nil
}

// SharedSocket is the mesh branch of a shared UDP socket.
type SharedSocket interface {
	net.PacketConn
	// ConfigureMeshQUIC sets up packet routing for the transport and config.
	// The node calls it before using either for listening or dialing.
	ConfigureMeshQUIC(*quic.Transport, *quic.Config)
}
