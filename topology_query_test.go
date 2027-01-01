package waysplice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/cms"
	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestTopologyQuery(t *testing.T) {
	f := newFixture(t, "tcp", "both", "udp", "udp")
	plain := f.opts[0].Auth.Certificates
	f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{TopologyRead: true})
	f.cfg.Automatic = true
	f.cfg.Members[1].Transit = true
	upstream := f.cfg.Members[1].Endpoints[1]
	f.opts[0].Topology = Topology{Automatic: true, Members: f.cfg.Members[:1]}
	f.opts[0].UpstreamPeer = f.cfg.Members[1].ID
	f.opts[0].Auth.TrustedEndpoints = []Endpoint{upstream}
	// B knows the observer's certified address but has no session or cached introduction for it.
	f.opts[2].Topology = Topology{Automatic: true, Members: f.cfg.Members[1:]}
	f.opts[2].PathPolicy = PathPolicy{Default: DirectOnly, Peers: map[netip.Addr]PathMode{f.ips[0]: RelayOnly}}
	var denyObserver atomic.Bool
	f.opts[2].Auth.CheckChain = func(_ context.Context, check ChainCheck) (time.Time, error) {
		if denyObserver.Load() && check.Purpose == ClusterGrant && check.Member == f.cfg.Members[0].ID {
			return time.Time{}, ErrPathPolicy
		}
		return time.Time{}, nil
	}
	f.start()
	a, h, b, c := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
	require.NoError(t, a.ConnectPeerEndpoint(t.Context(), h.id, upstream))
	waitForSession(t, h, a.id)
	for _, pair := range [][2]*Node{{b, h}, {c, h}, {b, c}} {
		require.NoError(t, pair[0].ConnectPeerID(t.Context(), pair[1].id))
		waitForSession(t, pair[1], pair[0].id)
	}
	session := waitForSession(t, a, h.id)
	before := a.InspectIP(b.Addresses().IPv4)
	_, err := h.QueryTopology(t.Context())
	require.ErrorIs(t, err, ErrTopologyDenied)
	snap, err := a.QueryTopology(t.Context())
	require.NoError(t, err)
	require.False(t, snap.Partial, "%+v", snap)
	require.Len(t, snap.Reports, 4)
	found := false
	for _, r := range snap.Reports {
		for _, p := range r.Paths {
			require.Equal(t, "both", p.Evidence)
			if r.Peer == b.id && p.Peer == c.id {
				found = true
				require.Equal(t, "udp", p.Transport)
				require.Equal(t, "primary", p.Role())
			}
		}
	}
	require.True(t, found)
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "127.0.0.1")
	require.Len(t, a.Paths(), 1)
	require.Equal(t, before, a.InspectIP(b.Addresses().IPv4))
	require.Zero(t, h.RelayStatus().TransitCircuits)
	denyObserver.Store(true)
	part, err := a.QueryTopology(t.Context())
	require.NoError(t, err)
	require.True(t, part.Partial)
	require.Equal(t, []PeerID{b.id}, part.Missing)
	require.NoError(t, h.SetTransitDraining(true))
	part, err = a.QueryTopology(t.Context())
	require.NoError(t, err)
	require.True(t, part.Partial)
	require.ElementsMatch(t, []PeerID{b.id, c.id}, part.Missing)
	require.NoError(t, a.ReloadCertificates(t.Context(), plain))
	_, err = a.QueryTopology(t.Context())
	require.ErrorIs(t, err, ErrTopologyDenied)
	require.Same(t, session, a.preferredSession(h.id, true))
}

func TestTopologyEvidence(t *testing.T) {
	a := TopologyReport{Peer: PeerID{1}, Instance: InstanceID{1}, Addresses: labAddresses(netip.MustParseAddr("10.42.0.1"))}
	b := TopologyReport{Peer: PeerID{2}, Instance: InstanceID{2}, Addresses: labAddresses(netip.MustParseAddr("10.42.0.2"))}
	h, j := PeerID{3}, PeerID{4}
	forward := TopologyPath{Peer: b.Peer, Instance: b.Instance, Addresses: b.Addresses, Transport: "tcp"}
	back := TopologyPath{Peer: a.Peer, Instance: a.Instance, Addresses: a.Addresses, Transport: "ws"}
	a.Paths = []TopologyPath{forward, forward, forward}
	b.Paths = []TopologyPath{back, back}
	a.Paths[1].Circuit = []PeerID{a.Peer, h, j, b.Peer}
	b.Paths[1].Circuit = []PeerID{b.Peer, j, h, a.Peer}
	a.Paths[2].Circuit = []PeerID{a.Peer, j, h, b.Peer}
	b.Truncated = true
	snap := TopologySnapshot{Reports: []TopologyReport{b, a}}
	snap.summarize(make(map[PeerID]bool))
	require.True(t, snap.Partial)
	require.Equal(t, []PeerID{h, j}, snap.Missing)
	require.Equal(t, "both", a.Paths[0].Evidence)
	require.Equal(t, "both", a.Paths[1].Evidence)
	require.Equal(t, "single", a.Paths[2].Evidence)

	b.Truncated = false
	b.Paths[0].Instance = InstanceID{9}
	snap = TopologySnapshot{Reports: []TopologyReport{a, b}}
	snap.summarize(make(map[PeerID]bool))
	require.Equal(t, "conflict", a.Paths[0].Evidence)
	require.Equal(t, "conflict", b.Paths[0].Evidence)
	require.Equal(t, "conflict", a.Paths[2].Evidence)
	require.Equal(t, "both", b.Paths[1].Evidence)
}

func TestTopologyConflictingAddresses(t *testing.T) {
	a := labAddresses(netip.MustParseAddr("10.42.0.1"))
	b := labAddresses(netip.MustParseAddr("10.42.0.2"))
	b.IPv6 = a.IPv6
	snap := TopologySnapshot{Reports: []TopologyReport{{Peer: PeerID{1}, Addresses: a}, {Peer: PeerID{2}, Addresses: b}}}
	snap.summarize(make(map[PeerID]bool))
	require.True(t, snap.Partial)
	require.True(t, snap.Reports[0].Conflict)
	require.True(t, snap.Reports[1].Conflict)
}

func TestTopologyRequestAndReplyBinding(t *testing.T) {
	f := newFixture(t, "tcp", "tcp", "tcp")
	f.cfg.Automatic = true
	f.cfg.Members[2].Transit = true
	f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{TopologyRead: true})
	f.start()
	a, b := f.nodes[0], f.nodes[1]
	ctx := t.Context()
	require.NoError(t, a.ConnectPeerID(ctx, b.id))
	waitForSession(t, b, a.id)
	s := waitForSession(t, a, b.id)
	key, err := topologyKEM.GenerateKey()
	require.NoError(t, err)
	var id [queryIDSize]byte
	rand.Read(id[:])
	now := time.Now()
	req := protocol.TopologyRequest{Cluster: a.clusterFingerprint[:], Origin: a.id[:], Instance: a.instance[:], Id: id[:], Issued: now.UnixNano(), Expires: now.Add(queryLifetime).UnixNano(), ReplyKey: key.PublicKey().Bytes()}
	send := func(cred *credentials, via *session, path ...PeerID) ([]byte, [32]byte, error) {
		body, err := req.MarshalVT()
		require.NoError(t, err)
		obj, err := cms.Encode("lab", "topology-query", body, cred.cmsSigner, true, protocol.MaxControlFrame)
		require.NoError(t, err)
		wire, err := obj.Forward(f.ca)
		require.NoError(t, err)
		data, err := via.request(ctx, protocol.Op_TOPOLOGY, &protocol.TopologyQuery{SignedRequest: wire, Visited: appendPath(nil, path)}, protocol.MaxControlFrame)
		return data, sha256.Sum256(obj.DER), err
	}
	plain, err := prepareCertificates(f.issue(f.ips[0], pki.Scope{}), f.cluster, f.root.Chain[0])
	require.NoError(t, err)
	_, _, err = send(plain, s, a.id)
	require.Error(t, err)
	data, digest, err := send(a.cred.Load(), s, a.id)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	r, err := a.openTopologyReport(ctx, a.policy.Load(), key, digest, now, s, data)
	require.NoError(t, err)
	require.Equal(t, b.id, r.Peer)
	another, err := topologyKEM.GenerateKey()
	require.NoError(t, err)
	_, err = a.openTopologyReport(ctx, a.policy.Load(), another, digest, now, s, data)
	require.Error(t, err)
	_, err = a.openTopologyReport(ctx, a.policy.Load(), key, [32]byte{}, now, s, data)
	require.Error(t, err)
	relay := f.nodes[2]
	require.NoError(t, relay.ConnectPeerID(ctx, b.id))
	waitForSession(t, b, relay.id)
	duplicate, _, err := send(a.cred.Load(), waitForSession(t, relay, b.id), a.id, relay.id)
	require.NoError(t, err)
	require.Empty(t, duplicate)

	req.Instance = b.instance[:]
	rand.Read(id[:])
	_, _, err = send(a.cred.Load(), s, a.id)
	require.Error(t, err)
	req.Instance = a.instance[:]

	large := b.topologyReport(b.cred.Load())
	spare := large.Paths[0]
	spare.Active, spare.Sending = false, false
	large.Paths = append(large.Paths, slices.Repeat([]TopologyPath{spare}, 1100)...)
	data, err = b.sealTopologyReport(large, b.cred.Load(), key.PublicKey(), digest)
	require.NoError(t, err)
	require.LessOrEqual(t, len(data), protocol.MaxControlFrame)
	r, err = a.openTopologyReport(ctx, a.policy.Load(), key, digest, now, s, data)
	require.NoError(t, err)
	require.True(t, r.Truncated)
	require.True(t, r.Paths[0].Active)
	require.Less(t, len(r.Paths), len(large.Paths))

	rand.Read(id[:])
	req.Issued, req.Expires = now.Add(-queryLifetime).UnixNano(), now.UnixNano()
	_, _, err = send(a.cred.Load(), s, a.id)
	require.Error(t, err)
}

func TestTopologyConcurrentCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "")
		old := f.opts[0].Auth.Certificates
		f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{TopologyRead: true})
		var slow atomic.Bool
		f.opts[2].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
			if !c.Local && c.Purpose == ClusterGrant && slow.Load() {
				<-ctx.Done()
				return time.Time{}, ctx.Err()
			}
			return time.Time{}, nil
		}
		f.start()
		a, b, stall := f.nodes[0], f.nodes[1], f.nodes[2]
		connectPipe(t, a, b)
		connectPipe(t, a, stall)
		synctest.Wait()
		slow.Store(true)
		type result struct {
			view TopologySnapshot
			err  error
		}
		query := func(ctx context.Context) <-chan result {
			done := make(chan result, 1)
			go func() {
				view, err := a.QueryTopology(ctx)
				done <- result{view, err}
			}()
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first, second, third := query(ctx), query(t.Context()), query(t.Context())
		synctest.Wait()
		require.Equal(t, 3, a.topologyQueries.active.waiters)
		cancel()
		require.ErrorIs(t, (<-first).err, context.Canceled)
		got, other := <-second, <-third
		require.NoError(t, got.err)
		require.NoError(t, other.err)
		require.True(t, got.view.Partial)
		require.Equal(t, []PeerID{stall.id}, got.view.Missing)
		require.Len(t, got.view.Reports, 2)
		require.Equal(t, got.view, other.view)
		got.view.Reports[0].Paths[0].Transport = "changed"
		require.NotEqual(t, got.view, other.view)
		pending := query(t.Context())
		synctest.Wait()
		require.NoError(t, a.ReloadCertificates(t.Context(), old))
		denied := <-pending
		require.ErrorIs(t, denied.err, ErrTopologyDenied)
		require.Empty(t, denied.view.Reports)
	})
}

func TestChaosTopologyPathAndInstanceChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "", "", "")
		f.cfg.Automatic = true
		f.cfg.Members[1].Transit = true
		f.cfg.Members = f.cfg.Members[:3]
		f.opts[0].Auth.Certificates = f.issue(f.ips[0], pki.Scope{TopologyRead: true})
		f.opts[3].Auth.Certificates = f.opts[2].Auth.Certificates
		f.start()
		a, h, b, next := f.nodes[0], f.nodes[1], f.nodes[2], f.nodes[3]
		connectPipe(t, a, h)
		connectPipe(t, h, b)
		connectPipe(t, a, b)
		connectPipe(t, b, a)
		synctest.Wait()
		route := []PeerID{a.id, h.id, b.id}
		require.NoError(t, a.startCircuit(t.Context(), route, false, nil))
		synctest.Wait()
		all, err := a.QueryTopology(t.Context())
		require.NoError(t, err)
		require.False(t, all.Partial)
		require.Len(t, all.Reports, 3)
		for _, r := range all.Reports {
			if r.Peer == a.id {
				require.Len(t, r.Paths, 4)
				require.True(t, slices.ContainsFunc(r.Paths, func(p TopologyPath) bool { return p.Outgoing && slices.Equal(p.Circuit, route) && p.Evidence == "both" }))
			}
		}
		require.NoError(t, a.SetPeerPathPolicy(b.id, RelayOnly))
		synctest.Wait()
		relay, err := a.QueryTopology(t.Context())
		require.NoError(t, err)
		require.False(t, relay.Partial)
		require.Len(t, relay.Reports, 3)
		require.NoError(t, b.Close())
		synctest.Wait()
		missing, err := a.QueryTopology(t.Context())
		require.NoError(t, err)
		require.Equal(t, []PeerID{b.id}, missing.Missing)
		connectPipe(t, next, h)
		synctest.Wait()
		after, err := a.QueryTopology(t.Context())
		require.NoError(t, err)
		require.False(t, after.Partial)
		require.Len(t, after.Reports, 3)
		for _, r := range after.Reports {
			if r.Peer == b.id {
				require.Equal(t, next.instance, r.Instance)
				require.NotEqual(t, b.instance, r.Instance)
			}
		}
	})
}
