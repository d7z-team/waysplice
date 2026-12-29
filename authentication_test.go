package waysplice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice/internal/protocol"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/stretchr/testify/require"
)

func TestIntroductionAfterSignerReload(t *testing.T) {
	// Multiple reloads can share one clock tick. Each new record needs a distinct acknowledgement.
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		sender, receiver := f.nodes[0], f.nodes[1]
		original := sender.cred.Load()
		to := &session{n: sender, peer: receiver.id, instance: receiver.instance, localNode: original.nodeChain, localGrant: original.grantChain}
		from := &session{n: receiver, peer: sender.id, instance: sender.instance, remoteGrant: original.grantChain, state: tls.ConnectionState{PeerCertificates: original.nodeChain}}
		first := sender.newHello(to)
		require.False(t, bytes.Contains(first.Record, to.localGrant[0].Raw))
		restored, err := from.restoreIntroduction(first.Record)
		require.NoError(t, err)
		initial := sender.localIntroduction(sender.policy.Load())
		require.EqualValues(t, 1, initial.Revision)
		require.NoError(t, sender.Revalidate(t.Context()))
		require.NoError(t, sender.ApplyTopology(t.Context(), f.cfg))
		require.NoError(t, sender.ReloadCertificates(t.Context(), f.opts[0].Auth.Certificates))
		require.Equal(t, initial.record, sender.localIntroduction(sender.policy.Load()).record)
		require.Equal(t, initial.record, restored.DER)
		receiver.receiveHello(from, first)
		ack := receiver.newHello(from)
		require.Equal(t, initial.Revision, ack.SeenRevision)

		set := f.opts[0].Auth.Certificates
		reissued := f.issue(sender.Addresses().IPv4, pki.Scope{})
		for _, next := range []LocalCertificates{{Node: reissued.Node, Grant: set.Grant}, {Node: set.Node, Grant: reissued.Grant}} {
			to.ackedRevision = ack.SeenRevision
			ad := sender.newHello(to)
			require.Empty(t, ad.Record)
			require.NoError(t, sender.ReloadCertificates(t.Context(), next))
			ad = sender.newHello(to)
			require.True(t, bytes.Contains(ad.Record, next.Node.Certificate[0]))
			require.True(t, bytes.Contains(ad.Record, next.Grant[0]))
			require.False(t, bytes.Contains(ad.Record, f.ca.Raw))
			record, err := from.restoreIntroduction(ad.Record)
			require.NoError(t, err)
			local := sender.localIntroduction(sender.policy.Load())
			require.Equal(t, initial.Expires, local.Expires)
			require.Equal(t, ack.SeenRevision+1, local.Revision)
			require.Equal(t, local.record, record.DER)
			receiver.receiveHello(from, ad)
			ack = receiver.newHello(from)
			require.Equal(t, local.Revision, ack.SeenRevision)
			wrong, err := from.restoreIntroduction(local.wire.direct)
			require.NoError(t, err)
			require.False(t, cacheSignedIntroduction(t, receiver, wrong))
		}
		require.NoError(t, sender.ReloadCertificates(t.Context(), set))
		again := sender.newHello(to)
		require.False(t, bytes.Contains(again.Record, set.Grant[0]))
		record, err := from.restoreIntroduction(again.Record)
		require.NoError(t, err)
		require.Equal(t, sender.localIntroduction(sender.policy.Load()).record, record.DER)
	})
}

// Model an outgoing handshake after TLS has authenticated the remote node.
func startGrantWrite(local, remote *Node, w io.Writer) <-chan error {
	s := session{n: local, peer: remote.ID(), outgoing: true, state: tls.ConnectionState{
		PeerCertificates: remote.cred.Load().nodeChain,
	}}
	done := make(chan error, 1)
	go func() { done <- s.writeGrant(local.ctx, w, local.cred.Load()) }()
	return done
}

func TestGrantWriteRechecksPolicy(t *testing.T) {
	f := newFixture(t, "", "")
	peer := f.cfg.Members[1].ID
	entered := make(chan struct{})
	pause, resume := context.WithCancel(t.Context())
	defer resume()
	var denied atomic.Bool
	f.opts[0].Auth.CheckChain = func(ctx context.Context, check ChainCheck) (time.Time, error) {
		if check.Member == peer {
			if denied.Load() {
				return time.Time{}, ErrPathPolicy
			}
			close(entered)
			<-pause.Done()
		}
		return time.Time{}, ctx.Err()
	}
	f.start()
	n := f.nodes[0]
	var sent bytes.Buffer
	write := startGrantWrite(n, f.nodes[1], &sent)
	select {
	case <-entered:
	case err := <-write:
		t.Fatalf("grant write finished before the host check: %v", err)
	}
	denied.Store(true)
	require.NoError(t, n.Revalidate(t.Context()))
	resume()
	require.ErrorIs(t, <-write, ErrPathPolicy)
	require.Zero(t, sent.Len())
}

func TestRevalidateDuringGrantWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "", "")
		f.start()
		n, peer := f.nodes[0], f.nodes[1]
		w, r := net.Pipe()
		defer w.Close()
		defer r.Close()
		first := startGrantWrite(n, peer, w)
		synctest.Wait()

		// The second writer waits behind the committed review.
		reviews := make(chan error, 2)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { reviews <- n.Revalidate(ctx) }()
		synctest.Wait()
		cancel()
		go func() { reviews <- n.ApplyTopology(t.Context(), f.cfg) }()
		synctest.Wait()
		require.Empty(t, reviews)

		// The later handshake is admitted after the first commit.
		later, reader := net.Pipe()
		defer later.Close()
		defer reader.Close()
		require.NoError(t, later.SetWriteDeadline(time.Now().Add(time.Second)))
		second := startGrantWrite(n, peer, later)
		synctest.Wait()
		body, err := protocol.ReadFrame(r, protocol.MaxControlFrame)
		require.NoError(t, err)
		var grant protocol.SessionGrant
		require.NoError(t, grant.UnmarshalVT(body))
		require.Equal(t, n.cred.Load().Grant[0], grant.ChainDer)
		require.Equal(t, n.instance[:], grant.Instance)
		require.EqualValues(t, n.o.MaxIPSize, grant.MaxIpSize)
		require.NoError(t, <-first)
		synctest.Wait()
		require.Len(t, reviews, 1)
		require.NoError(t, <-reviews)
		time.Sleep(time.Second)
		require.ErrorIs(t, <-second, os.ErrDeadlineExceeded)
		require.NoError(t, <-reviews)
	})
}

func TestReloadDuringTLSHandshake(t *testing.T) {
	for _, kind := range []string{"udp", "tcp", "relay"} {
		t.Run(kind, func(t *testing.T) {
			var f *fixture
			if kind == "relay" {
				f = newFixture(t, "tcp", "tcp", "tcp")
				f.link(0, 1)
				f.link(1, 2)
				f.cfg.Members[1].Transit = true
			} else {
				f = newFixture(t, kind, kind)
			}
			last := len(f.opts) - 1
			addr := f.ips[last]
			id := f.cfg.Members[last].ID
			old := f.opts[last].Auth.Certificates.Node.Leaf
			// Pause the dialer after it receives the target's old TLS leaf.
			// Neighbor introductions use the same signing key as TLS.
			entered := make(chan struct{})
			paused, resume := context.WithCancel(t.Context())
			defer resume()
			pause := sync.OnceFunc(func() {
				close(entered)
				<-paused.Done()
			})
			f.opts[0].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
				if c.Usage == x509.ExtKeyUsageServerAuth && c.Chain[0].Equal(old) {
					pause()
				}
				return time.Time{}, ctx.Err()
			}
			var denied atomic.Bool
			f.opts[last].Auth.CheckChain = func(_ context.Context, c ChainCheck) (time.Time, error) {
				if denied.Load() && c.Local && c.Chain[0].Equal(old) {
					return time.Time{}, errors.New("withdrawn local leaf")
				}
				return time.Time{}, nil
			}
			for i := range f.opts {
				f.opts[i].MaintenanceInterval = time.Hour
				f.opts[i].DialTimeout = 4 * time.Second
			}
			f.start()
			a, b := f.nodes[0], f.nodes[last]
			if kind == "relay" {
				require.NoError(t, a.SetPeerPathPolicy(id, RelayOnly))
			}
			dial := make(chan error, 1)
			go func() { dial <- a.ConnectPeer(t.Context(), addr) }()
			select {
			case <-entered:
			case err := <-dial:
				t.Fatalf("dial completed before checking the target's TLS certificate: %v", err)
			case <-time.After(4 * time.Second):
				t.Fatal("dialer did not receive the target's TLS certificate")
			}
			replacement := f.issue(addr, pki.Scope{})
			replacement.Grant = f.opts[last].Auth.Certificates.Grant
			wrong := replacement
			wrong.Node.PrivateKey = f.key
			require.Error(t, b.ReloadCertificates(t.Context(), wrong))
			require.NoError(t, b.ReloadCertificates(t.Context(), replacement))
			resume()
			require.NoError(t, <-dial)
			s := a.preferredSession(id, false)
			require.NotNil(t, s)
			require.Equal(t, kind, s.kind)
			require.True(t, s.state.PeerCertificates[0].Equal(old))
			response, err := s.request(t.Context(), protocol.Op_PING, protocol.Raw("old session"), 16)
			require.NoError(t, err)
			require.Equal(t, "old session", string(response))
			path, ok := b.PreferredPath(a.id)
			require.True(t, ok)
			require.Equal(t, old.SerialNumber.String(), path.LocalNodeSerial)
			denied.Store(true)
			require.NoError(t, b.Revalidate(t.Context()))
			require.True(t, b.ControlStatus().Ready)
			// Withdrawal also closes the relay's physical connection to the target.
			// Each observer sees its own connection close before it can redial.
			for _, observer := range f.nodes[:last] {
				require.Eventually(t, func() bool {
					return !slices.ContainsFunc(observer.Paths(), func(p PathStatus) bool {
						return p.Peer == id && p.NodeSerial == old.SerialNumber.String()
					})
				}, 2*time.Second, 5*time.Millisecond, "old path at %s", observer.ID())
			}
			require.NoError(t, a.ConnectPeer(t.Context(), addr))
			require.True(t, a.preferredSession(id, false).state.PeerCertificates[0].Equal(replacement.Node.Leaf))
		})
	}
}

func TestReloadRejectsExpiredHostDecision(t *testing.T) {
	f := newFixture(t, "tcp")
	var cut time.Time
	var expireDecision atomic.Bool
	f.opts[0].Auth.CheckChain = func(ctx context.Context, c ChainCheck) (time.Time, error) {
		if !expireDecision.Load() {
			return time.Time{}, nil
		}
		if c.Usage == x509.ExtKeyUsageClientAuth {
			cut = time.Now().Add(25 * time.Millisecond)
			return cut, nil
		}
		if c.Usage == x509.ExtKeyUsageServerAuth {
			select {
			case <-time.After(time.Until(cut)):
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			}
		}
		return time.Time{}, nil
	}
	f.start()
	n := f.nodes[0]
	before := n.ControlStatus()
	cert := f.issue(n.Addresses().IPv4, pki.Scope{})
	expireDecision.Store(true)
	err := n.ReloadCertificates(t.Context(), cert)
	require.ErrorIs(t, err, ErrPathPolicy)
	require.Equal(t, before.GrantSerial, n.ControlStatus().GrantSerial)
	require.True(t, n.ControlStatus().Ready)
	require.NoError(t, n.Revalidate(t.Context()))
	require.False(t, n.ControlStatus().Ready)
}

// Retain the decrypted writes on the reserved stream so disclosure is checked
// at the wire boundary, including when the remote side aborts admission.
func TestGrantDisclosure(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			f := newFixture(t, transport, transport)
			f.start()
			a, b := f.nodes[0], f.nodes[1]
			require.NoError(t, a.ConnectPeerID(t.Context(), b.ID()))
			require.Eventually(t, func() bool { return b.preferredSession(a.ID(), false) != nil }, time.Second, time.Millisecond)
			clientState := a.preferredSession(b.ID(), false).state
			serverState := b.preferredSession(a.ID(), false).state
			fingerprint := sha256.Sum256(f.ca.Raw)
			tags, err := clientState.ExportKeyingMaterial("EXPORTER-waysplice-mesh-v1", fingerprint[:], 64)
			require.NoError(t, err)
			for _, st := range []tls.ConnectionState{clientState, serverState} {
				require.Equal(t, "waysplice-mesh/1", st.NegotiatedProtocol)
				require.Len(t, st.PeerCertificates, 1)
				leaf := st.PeerCertificates[0]
				require.Empty(t, leaf.IPAddresses)
				_, scoped, err := pki.CertificateScope(leaf)
				require.NoError(t, err)
				require.False(t, scoped)
			}

			t.Run("full frame with a grant extension", func(t *testing.T) {
				grant := protocol.SessionGrant{MaxIpSize: uint32(b.MaxIPSize()), Instance: b.instance[:], ChainDer: b.cred.Load().Grant[0]}
				body, err := grant.MarshalVT()
				require.NoError(t, err)
				// Unknown fields consume frame capacity independently of the restored chain.
				padding := protocol.MaxControlFrame - len(body) - 4
				body = binary.AppendUvarint(append(body, 0x7a), uint64(padding))
				body = append(body, make([]byte, padding)...)
				require.Len(t, body, protocol.MaxControlFrame)
				var incoming bytes.Buffer
				incoming.Write(tags[32:])
				require.NoError(t, protocol.WriteFrame(&incoming, 0, protocol.Raw(body)))
				stream := struct {
					io.Reader
					io.Writer
				}{&incoming, io.Discard}
				out := &session{n: a, state: clientState, outgoing: true}
				require.NoError(t, out.exchangeGrants(t.Context(), stream, a.cred.Load()))
				require.Equal(t, b.instance, out.instance)
				require.Equal(t, b.id, out.remoteIdentity.ID)
			})

			// Give a second cluster the same ordinary root and node key. Only
			// its grant and pinned issuing CA differ from the original server.
			_, key, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			req, err := pki.CreateCSR(key, pkix.Name{})
			require.NoError(t, err)
			scope, _, err := pki.CertificateScope(f.ca)
			require.NoError(t, err)
			v4, v6 := f.cluster.MemberPrefixes()
			otherCA, err := f.root.IssueCA(req, pki.CAProfile{
				Subject: f.ca.Subject, NotBefore: f.ca.NotBefore, NotAfter: f.ca.NotAfter,
				Scope: &scope, PermittedIPs: []netip.Prefix{v4, v6},
			}, sha256.Sum256(req.RawSubjectPublicKeyInfo))
			require.NoError(t, err)
			second := *f
			second.ca, second.key = otherCA, key
			opts := f.opts[1]
			opts.Auth.ClusterCA = otherCA
			addresses := b.Addresses()
			opts.Auth.Certificates.Grant = second.issue(b.Addresses().IPv4, pki.Scope{}, addresses).Grant
			opts.Transport = TransportOptions{}
			opts.Topology = Topology{Network: "lab", Members: []Member{{ID: b.ID(), IPv4: addresses.IPv4, IPv6: addresses.IPv6}}}
			other, err := New(t.Context(), opts)
			require.NoError(t, err)
			defer other.Close()
			require.NoError(t, other.Start())

			for _, tc := range []struct {
				name                   string
				server                 *Node
				trust                  bool
				clientGrant            [][]byte
				wantClient, wantServer bool
			}{
				{"known member", b, true, nil, true, true},
				{"same key at other cluster", other, true, nil, false, false},
				{"unknown entry", b, false, nil, false, false},
				{"another member's grant", b, true, b.cred.Load().Grant, true, false},
				{"same key with foreign grant", b, true, second.issue(a.Addresses().IPv4, pki.Scope{}).Grant, true, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					view := f.cfg
					if !tc.trust {
						view.Members = view.Members[:1]
					}
					// A detached test node has no previously learned introductions.
					o := f.opts[0]
					o.Topology = view
					o.Transport = TransportOptions{}
					local, err := New(t.Context(), o)
					require.NoError(t, err)
					defer local.Close()
					require.NoError(t, local.Start())
					left, right := net.Pipe()
					defer left.Close()
					defer right.Close()
					deadline := time.Now().Add(2 * time.Second)
					require.NoError(t, left.SetDeadline(deadline))
					require.NoError(t, right.SetDeadline(deadline))
					var sent, replied bytes.Buffer
					type stream struct {
						io.Reader
						io.Writer
					}
					out := &session{n: local, state: clientState, outgoing: true}
					in := &session{n: tc.server, state: serverState}
					done := make(chan error, 1)
					go func() {
						defer right.Close()
						done <- in.exchangeGrants(t.Context(), stream{right, io.MultiWriter(&replied, right)}, tc.server.cred.Load())
					}()
					creds := *local.cred.Load()
					if tc.clientGrant != nil {
						creds.Grant = tc.clientGrant
					}
					clientErr := out.exchangeGrants(t.Context(), stream{left, io.MultiWriter(&sent, left)}, &creds)
					left.Close()
					serverErr := <-done
					require.Equal(t, tc.wantClient, bytes.Contains(sent.Bytes(), creds.Grant[0]))
					require.Equal(t, tc.wantServer, bytes.Contains(replied.Bytes(), tc.server.cred.Load().Grant[0]))
					if tc.wantServer {
						require.NoError(t, clientErr)
						require.NoError(t, serverErr)
						require.True(t, bytes.HasPrefix(sent.Bytes(), tags[:32]))
						require.True(t, bytes.HasPrefix(replied.Bytes(), tags[32:]))
						require.False(t, bytes.Contains(sent.Bytes(), f.ca.Raw))
						require.False(t, bytes.Contains(replied.Bytes(), f.ca.Raw))
						require.True(t, f.ca.Equal(in.remoteGrant[len(in.remoteGrant)-1]))
						require.True(t, f.ca.Equal(out.remoteGrant[len(out.remoteGrant)-1]))
					} else {
						require.Error(t, clientErr)
						require.Error(t, serverErr)
					}
				})
			}
		})
	}
}
