package waysplice

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/meshwire"
	"gopkg.d7z.net/waysplice/pki"
)

// Defaults for node maintenance, probing and connection setup.
const (
	DefaultMaintenanceInterval = 2 * time.Second
	DefaultFailureThreshold    = 3
	DefaultDialTimeout         = 4 * time.Second
	DefaultMaxSessions         = 2048
)

// Options configures one node. Durations and limits use defaults when zero
// and reject negative values.
type Options struct {
	Auth      AuthOptions
	Transport TransportOptions
	Topology  Topology
	Probe     ProbeOptions
	// UpstreamPeer limits direct mesh traffic to this identity at trusted physical or WebSocket entrypoints.
	// All other peers require a relay circuit. A nonzero value hides local endpoints.
	UpstreamPeer PeerID
	// KeepalivePeers maintains a path to each remote primary address even
	// without IP traffic. This grants no additional trust or routing rights.
	KeepalivePeers []netip.Addr
	// PathPolicy limits direct and relayed paths to certified member addresses.
	PathPolicy PathPolicy
	// Firewall filters authenticated inner packets. By default only local
	// outbound traffic and its tracked replies are allowed.
	Firewall firewall.Config
	// MaintenanceInterval controls neighbor retries, expiry cleanup and the
	// active interval for automatic probes. Zero selects two seconds.
	MaintenanceInterval time.Duration
	// DialTimeout bounds individual dials, handshakes, control exchanges and
	// stream writes. Connecting a peer can span multiple attempts and circuit
	// hops. Zero selects four seconds.
	DialTimeout time.Duration
	// MaxInboundHandshakes limits concurrent inbound direct session setup across
	// both address families. TCP and WebSockets reserve a slot before mesh TLS, QUIC after TLS.
	// The slot is released when setup finishes. Zero selects 256.
	MaxInboundHandshakes int
	// MaxSessions caps registered direct and relayed paths. At capacity, a new
	// path can replace an idle direct path. Zero selects 2048.
	MaxSessions int
	// MaxCircuits limits concurrent relay circuits originating, terminating or
	// forwarding at this node, including circuits under construction. Zero selects 512.
	MaxCircuits int
	// InboundCircuitLimits caps circuit reservations made by authenticated neighbors.
	InboundCircuitLimits InboundCircuitLimits
	// RelayWeights sets relative byte shares for backlogged relay traffic by
	// authenticated ingress neighbor. All circuits from the neighbor share its
	// weight. Missing or zero values use weight one.
	RelayWeights map[PeerID]uint16
	// MaxIPSize bounds a complete inner packet in bytes and is advertised to authenticated peers.
	// The range is [MinMTU] through [MaxIPPacketSize]. Zero selects the upper bound.
	MaxIPSize int
	// InboundPolicy optionally filters authenticated, address-authorized IP packets.
	// Calls run on receive tasks and may overlap.
	InboundPolicy func(peer PeerID, source, destination netip.Addr) bool
}

// ProbeOptions configures authenticated health checks for each established path.
type ProbeOptions struct {
	// Interval fixes the target time between probes. Zero uses MaintenanceInterval
	// and raises the target to at least ten seconds after a minute of stable
	// inactivity. Signed introductions refresh independently.
	Interval time.Duration
	// FailureThreshold closes a path after this many consecutive failed probes.
	// A successful probe resets the count. Zero selects three.
	FailureThreshold int
}

// AuthOptions sets the node's trust anchors, local credentials and chain policy.
type AuthOptions struct {
	// RevocationCacheDir persists signed evidence and withdrawals. Empty uses memory only.
	RevocationCacheDir string
	// TrustedEntrypoints identifies approved first contacts in this cluster by public key.
	TrustedEntrypoints []PeerID
	// TrustedEndpoints approves physical contacts for ConnectEndpoint after TLS
	// identity verification. With UpstreamPeer, only that peer can use these addresses.
	TrustedEndpoints []Endpoint
	// TrustedWebSockets authorizes explicit ws and wss entrypoints. These
	// URLs stay local and never become signed contact addresses.
	TrustedWebSockets []string
	// RootCA is the ordinary, self-signed trust anchor for identity and grant chains.
	RootCA *x509.Certificate
	// ClusterCA pins the certificate defining this mesh under RootCA.
	ClusterCA *x509.Certificate
	// Certificates supplies the initial credentials for this identity.
	// Use Node.ReloadCertificates to replace them.
	Certificates LocalCertificates
	// CheckChain may deny a verified chain or shorten its lifetime. A zero deadline
	// accepts the chain until expiry. Calls may run concurrently. Call Node.Revalidate
	// after changing the host policy to recheck existing authorizations.
	CheckChain func(context.Context, ChainCheck) (time.Time, error)
}

// EndpointSource identifies how the node obtained a local address for advertisement.
type EndpointSource uint8

const (
	EndpointFromConfig      EndpointSource = iota // TransportOptions.AdvertiseEndpoints.
	EndpointFromTopology                          // The local Member.Endpoints.
	EndpointFromListener                          // A local UDP socket or TCP listener.
	EndpointFromObservation                       // A report from an authenticated QUIC neighbor.
	EndpointFromUplink                            // The physical IPv6 source of a wildcard listener.
)

// EndpointCandidate describes a physical address considered for the local signed introduction.
type EndpointCandidate struct {
	Endpoint Endpoint
	Source   EndpointSource
	// Observer is the reporting peer for EndpointFromObservation and zero otherwise.
	Observer PeerID
}

// TransportOptions configures mesh handshakes, physical transports and advertised endpoints.
type TransportOptions struct {
	// ALPN lists accepted mesh protocols. Dialers offer only the first.
	// Empty selects meshwire.ALPN and the cluster CA fingerprint prefix.
	ALPN []string
	// CurvePreferences is the set of TLS key exchange groups allowed for inbound
	// and outbound TCP, WebSocket, QUIC and end-to-end relay sessions. An empty set uses
	// the crypto/tls defaults. Go chooses the group in its own preference order.
	CurvePreferences []tls.CurveID
	// UDP sockets carry QUIC and hole punches for their respective address families.
	// Sockets implementing meshwire.SharedSocket configure the node's QUIC transport at startup.
	UDP4, UDP6 net.PacketConn
	// TCP listeners accept inbound TLS connections, including from portshare.TCP.Mesh.
	TCP4, TCP6 net.Listener
	// DialTCP opens outbound TCP connections. Each connection must support
	// setting and clearing deadlines. The default is net.Dialer.DialContext.
	DialTCP func(context.Context, string, string) (net.Conn, error)
	// LookupIP resolves WebSocket hosts on the physical network.
	LookupIP func(context.Context, string, string) ([]netip.Addr, error)
	// AdvertiseEndpoints adds reachable physical addresses outside the certified
	// member subnets and anycast pools to signed introductions.
	AdvertiseEndpoints []Endpoint
	// AllowAdvertiseEndpoint selects candidates for the local, forwardable signed
	// introduction. Observations are also checked before replacing a prior report.
	// Nil accepts all valid candidates. HideEndpoints takes precedence.
	AllowAdvertiseEndpoint func(EndpointCandidate) bool
	// AllowOutboundEndpoint permits active physical contact for ConnectEndpoint,
	// WebSocket destinations, automatic dials, path probes and UDP hole punches. Nil permits
	// all destinations allowed by path policy. Existing sessions keep their paths.
	// Both endpoint callbacks may run concurrently and should return promptly.
	AllowOutboundEndpoint func(Endpoint) bool
	// HideEndpoints omits physical endpoints from signed introductions and
	// suppresses UDP punches in response to rendezvous requests and reverse
	// UDP dials on incoming circuits. The node can still initiate direct
	// connections, which expose its address to the neighbor.
	HideEndpoints bool
}

// prepareRuntime validates limits and takes ownership of the runtime option slices and maps.
func (o *Options) prepareRuntime(view *topologyView) error {
	if o.MaintenanceInterval < 0 {
		return errors.New("negative MaintenanceInterval")
	}
	o.MaintenanceInterval = cmp.Or(o.MaintenanceInterval, DefaultMaintenanceInterval)
	if o.Probe.Interval < 0 {
		return errors.New("negative Probe.Interval")
	}
	o.Probe.Interval = cmp.Or(o.Probe.Interval, o.MaintenanceInterval)
	if o.Probe.FailureThreshold < 0 {
		return errors.New("negative Probe.FailureThreshold")
	}
	o.Probe.FailureThreshold = cmp.Or(o.Probe.FailureThreshold, DefaultFailureThreshold)
	if o.DialTimeout < 0 {
		return errors.New("negative DialTimeout")
	}
	o.DialTimeout = cmp.Or(o.DialTimeout, DefaultDialTimeout)
	if o.MaxInboundHandshakes < 0 {
		return errors.New("negative MaxInboundHandshakes")
	}
	o.MaxInboundHandshakes = cmp.Or(o.MaxInboundHandshakes, 256)
	if o.MaxSessions < 0 {
		return errors.New("negative MaxSessions")
	}
	o.MaxSessions = cmp.Or(o.MaxSessions, DefaultMaxSessions)
	if o.MaxCircuits < 0 {
		return errors.New("negative MaxCircuits")
	}
	o.MaxCircuits = cmp.Or(o.MaxCircuits, DefaultMaxCircuits)
	if o.InboundCircuitLimits.Default < 0 {
		return errors.New("negative default inbound circuit limit")
	}
	for peer, limit := range o.InboundCircuitLimits.ByPeer {
		if peer == (PeerID{}) || limit < 0 {
			return errors.New("invalid inbound circuit limit for peer")
		}
	}
	o.InboundCircuitLimits.ByPeer = maps.Clone(o.InboundCircuitLimits.ByPeer)
	if _, ok := o.RelayWeights[PeerID{}]; ok {
		return errors.New("invalid neighbor in RelayWeights")
	}
	o.RelayWeights = maps.Clone(o.RelayWeights)
	o.MaxIPSize = cmp.Or(o.MaxIPSize, MaxIPPacketSize)
	if o.MaxIPSize < MinMTU || o.MaxIPSize > MaxIPPacketSize {
		return errors.New("invalid IP size")
	}
	alpn, err := meshwire.ResolveALPN(o.Transport.ALPN, o.Auth.ClusterCA)
	if err != nil {
		return err
	}
	o.Transport.ALPN = alpn
	o.Transport.CurvePreferences = slices.Clone(o.Transport.CurvePreferences)
	if o.Transport.DialTCP == nil {
		o.Transport.DialTCP = (&net.Dialer{}).DialContext
	}
	if o.Transport.LookupIP == nil {
		o.Transport.LookupIP = net.DefaultResolver.LookupNetIP
	}
	o.Auth.TrustedWebSockets = slices.Clone(o.Auth.TrustedWebSockets)
	for _, field := range []struct {
		name      string
		endpoints []Endpoint
	}{
		{"trusted", o.Auth.TrustedEndpoints},
		{"advertised physical", o.Transport.AdvertiseEndpoints},
	} {
		for _, ep := range field.endpoints {
			if !view.physicalEndpoint(ep) {
				return fmt.Errorf("invalid %s endpoint %v", field.name, ep)
			}
		}
	}
	o.Transport.AdvertiseEndpoints = slices.Clone(o.Transport.AdvertiseEndpoints)
	o.Auth.TrustedEndpoints = slices.Clone(o.Auth.TrustedEndpoints)
	o.Auth.TrustedEntrypoints = slices.Clone(o.Auth.TrustedEntrypoints)
	return nil
}

// ValidateDeployment checks runtime options for a proposed member without
// a private key or sockets and returns the initial interface prefixes.
// With public chains, it also checks the member key, scope and handshake
// and control frame sizes. A supplied RootCA also verifies the chains for
// offline inspection. Current authorization is checked only by a running node.
func (o Options) ValidateDeployment(cluster pki.Cluster, member pki.Identity) ([]netip.Prefix, error) {
	view, _, err := o.prepareDeployment(cluster, member)
	if err != nil {
		return nil, err
	}
	n := Node{id: member.ID, o: o}
	if err := n.prepareWebSockets(cluster); err != nil {
		return nil, err
	}
	certs := o.Auth.Certificates
	if len(certs.Grant)+len(certs.Node.Certificate) > 0 {
		cred, err := certs.parseChains(cluster, o.Auth.RootCA)
		if err != nil {
			return nil, err
		}
		if !cred.identity.Equal(member) || sha256.Sum256(cred.Node.Leaf.RawSubjectPublicKeyInfo) != member.ID {
			return nil, errors.New("certificate chains do not match member")
		}
		if root := o.Auth.RootCA; root != nil {
			ca := cred.grantChain[len(cred.grantChain)-1]
			if err := ca.CheckSignatureFrom(root); err != nil {
				return nil, fmt.Errorf("cluster CA signature: %w", err)
			}
			n.roots = x509.NewCertPool()
			n.roots.AddCert(root)
			if err := n.validateCredentialStructure(view, cred); err != nil {
				return nil, err
			}
		}
		if err := n.checkControlCapacity(view, cred); err != nil {
			return nil, err
		}
	} else if _, _, err := n.introductionEndpoints(view, false); err != nil {
		return nil, err
	}
	return view.interfacePrefixes(), nil
}

func (o *Options) prepareDeployment(cluster pki.Cluster, member pki.Identity) (*topologyView, *firewall.Policy, error) {
	view, err := o.Topology.compile(cluster, member.ID)
	if err != nil {
		return nil, nil, err
	}
	if err = o.PathPolicy.Validate(cluster, member.Addresses); err != nil {
		return nil, nil, fmt.Errorf("path_policy: %w", err)
	}
	o.KeepalivePeers = slices.Clone(o.KeepalivePeers)
	slices.SortFunc(o.KeepalivePeers, netip.Addr.Compare)
	o.KeepalivePeers = slices.Compact(o.KeepalivePeers)
	for _, ip := range o.KeepalivePeers {
		if !cluster.ValidPrimary(ip) || ip == member.IPv4 || ip == member.IPv6 {
			return nil, nil, fmt.Errorf("keepalive_peers: %s must be another member's cluster primary address", ip)
		}
	}
	filter, err := firewall.Compile(o.Firewall)
	if err != nil {
		return nil, nil, err
	}
	if err = o.prepareRuntime(view); err != nil {
		return nil, nil, err
	}
	if upstream := o.UpstreamPeer; upstream != (PeerID{}) {
		if upstream == member.ID {
			return nil, nil, errors.New("upstream_peer: cannot be the local member")
		}
		if len(o.Auth.TrustedEndpoints)+len(o.Auth.TrustedWebSockets) == 0 {
			return nil, nil, errors.New("upstream_peer: at least one trusted endpoint is required")
		}
		o.Transport.HideEndpoints = true
		if !slices.Contains(o.Auth.TrustedEntrypoints, upstream) {
			o.Auth.TrustedEntrypoints = append(o.Auth.TrustedEntrypoints, upstream)
		}
	}
	return view, filter, nil
}
