package waysplice

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"math"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	lite "github.com/aperturerobotics/protobuf-go-lite"
)

func (n *Node) sealTopologyReport(r TopologyReport, cred *credentials, key hpke.PublicKey, digest [sha256.Size]byte) ([]byte, error) {
	m := protocol.TopologyReport{RequestDigest: digest[:], Instance: r.Instance[:], SampledAt: r.SampledAt.UnixNano(), Truncated: true}
	network := cred.identity.Network
	// Preflight once with the largest signature. Allow for DER length growth
	// and X25519 encapsulation plus the GCM tag, even with the pinned CA restored.
	const limit = protocol.MaxControlFrame - 32 - 16
	base, err := cms.Encode(network, "topology-report", make([]byte, m.SizeVT()), cred.cmsSigner, false, limit)
	if err != nil {
		return nil, err
	}
	remaining := limit - len(base.DER) - 32
	for i := range r.Paths {
		p := &r.Paths[i]
		row := &protocol.TopologyPath{
			Peer: p.Peer[:], Instance: p.Instance[:], Ipv4: p.Addresses.IPv4.AsSlice(), Ipv6: p.Addresses.IPv6.AsSlice(),
			Transport: p.Transport, UnderlayIpv6: p.UnderlayIPv6, Circuit: appendPath(nil, p.Circuit),
			Outgoing: p.Outgoing, Active: p.Active, Sending: p.Sending, Rtt: int64(p.RTT), Jitter: int64(p.Jitter),
			Failures: uint32(p.Failures), Degraded: p.Degraded, Measured: p.Measured,
		}
		remaining -= lite.SizeBytesValue(1, row.SizeVT())
		if remaining < 0 {
			break
		}
		m.Paths = append(m.Paths, row)
	}
	m.Truncated = len(m.Paths) != len(r.Paths)
	body, err := m.MarshalVT()
	if err != nil {
		return nil, err
	}
	obj, err := cms.Encode(network, "topology-report", body, cred.cmsSigner, true, limit)
	if err != nil {
		return nil, err
	}
	wire, err := obj.Forward(n.o.Auth.ClusterCA)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES128GCM(), digest[:], wire)
}

// Only the origin opens replies. The digest covers the complete signed request,
// including its temporary public key and the original membership evidence.
func (n *Node) openTopologyReport(ctx context.Context, policy *topologyView, key hpke.PrivateKey, digest [sha256.Size]byte, issued time.Time, from *session, data []byte) (TopologyReport, error) {
	plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES128GCM(), digest[:], data)
	if err != nil {
		return TopologyReport{}, err
	}
	obj, err := cms.Restore(plain, n.o.Auth.ClusterCA, nil, nil)
	if err != nil {
		return TopologyReport{}, err
	}
	body, chain, err := obj.Verify(policy.cluster.Network(), "topology-report")
	if err != nil {
		return TopologyReport{}, err
	}
	var m protocol.TopologyReport
	if m.UnmarshalVTUnsafe(body) != nil || !bytes.Equal(m.RequestDigest, digest[:]) ||
		m.SampledAt < issued.Add(-introductionClockSkew).UnixNano() || m.SampledAt > time.Now().Add(introductionClockSkew).UnixNano() {
		return TopologyReport{}, ErrPathPolicy
	}
	signer, _, until, err := n.authorizeObjectSigner(ctx, policy, chain)
	if err != nil {
		return TopologyReport{}, err
	}
	n.mu.Lock()
	_, mode := n.peerPathModesLocked(signer.ID, signer.Addresses)
	allowed := signer.ID != n.id && n.ready(policy) && !n.reviewing.Load() && n.usableLocked(from) &&
		time.Now().Before(until) && !n.addressConflictLocked(signer) &&
		(signer.ID == from.peer && bytes.Equal(m.Instance, from.instance[:]) || signer.ID != from.peer && mode.allowsRelay())
	n.mu.Unlock()
	if !allowed {
		return TopologyReport{}, ErrPathPolicy
	}
	return decodeTopologyReport(&m, signer, policy.cluster)
}

func decodeTopologyReport(m *protocol.TopologyReport, id pki.Identity, cluster pki.Cluster) (TopologyReport, error) {
	if len(m.Instance) != len(InstanceID{}) || InstanceID(m.Instance) == (InstanceID{}) {
		return TopologyReport{}, ErrPathPolicy
	}
	r := TopologyReport{
		Peer: id.ID, Instance: InstanceID(m.Instance), Addresses: id.Addresses,
		SampledAt: time.Unix(0, m.SampledAt).UTC(), Truncated: m.Truncated, Paths: make([]TopologyPath, 0, len(m.Paths)),
	}
	for _, p := range m.Paths {
		v4, _ := netip.AddrFromSlice(p.Ipv4)
		v6, _ := netip.AddrFromSlice(p.Ipv6)
		addresses := pki.Addresses{IPv4: v4, IPv6: v6}
		if len(p.Peer) != len(PeerID{}) || PeerID(p.Peer) == (PeerID{}) || PeerID(p.Peer) == r.Peer ||
			len(p.Instance) != len(InstanceID{}) || InstanceID(p.Instance) == (InstanceID{}) ||
			cluster.ValidateMember(addresses) != nil || p.Rtt < 0 || p.Jitter < 0 || p.Failures > math.MaxInt32 || p.Active && !p.Sending ||
			(p.Transport != "udp" && p.Transport != "tcp" && p.Transport != "ws" && p.Transport != "wss") {
			return TopologyReport{}, ErrPathPolicy
		}
		path := parsePath(p.Circuit)
		if len(p.Circuit) != 0 && (len(path) < 3 || path[0] != r.Peer || path[len(path)-1] != PeerID(p.Peer)) {
			return TopologyReport{}, ErrPathPolicy
		}
		r.Paths = append(r.Paths, TopologyPath{
			Peer: PeerID(p.Peer), Instance: InstanceID(p.Instance), Addresses: addresses, Transport: p.Transport,
			UnderlayIPv6: p.UnderlayIpv6, Circuit: path, Outgoing: p.Outgoing, Active: p.Active, Sending: p.Sending,
			RTT: time.Duration(p.Rtt), Jitter: time.Duration(p.Jitter), Failures: int(p.Failures), Degraded: p.Degraded, Measured: p.Measured,
		})
	}
	return r, nil
}
