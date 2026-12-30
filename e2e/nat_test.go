package e2e_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"

	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type ports struct{ src, dst uint16 }

func (p ports) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	b := pkt.TransportHeader().Slice()
	return len(b) >= 4 && (p.src == 0 || p.src == binary.BigEndian.Uint16(b)) && (p.dst == 0 || p.dst == binary.BigEndian.Uint16(b[2:])), false
}

// More specific remote endpoints precede the default binding for a client.
type binding struct {
	inside netip.AddrPort
	port   uint16
	remote netip.AddrPort
}
type gateway struct {
	lan, wan        string
	private, public netip.Prefix // interface addresses, including subnet lengths
	upstream        string
	filter          natFilter
	bindings        []binding
	hairpin         bool
}

func (g gateway) install(t *testing.T, n *network) {
	t.Helper()
	s := newStack(t)
	lan, wan := g.private.Addr().String(), g.public.Addr().String()
	n.attach(t, s, 1, g.lan, lan, "")
	n.attach(t, s, 2, g.wan, wan, g.upstream)
	routes := []tcpip.Route{route(g.private.Masked().String(), "", 1), route(g.public.Masked().String(), "", 2)}
	if g.upstream != "" {
		routes = append(routes, route("0.0.0.0/0", g.upstream, 2))
	}
	s.SetRouteTable(routes)
	for _, id := range []tcpip.NICID{1, 2} {
		_, err := s.SetNICForwarding(id, ipv4.ProtocolNumber, true)
		require.Nil(t, err)
	}
	n.mu.Lock()
	n.gates[linkAddress{g.wan, g.public.Addr()}] = &natGate{g.filter, make(map[netip.AddrPort]map[netip.AddrPort]bool)}
	n.mu.Unlock()
	retainIPv4Headers(s, func(pkt *stack.PacketBuffer, h *buffer.View) {
		n.forwardHeaders.Store(pkt, h)
	})
	table := s.IPTables().GetTable(stack.NATID, false)
	all := addr("255.255.255.255")
	filter := stack.EmptyFilter4()
	filter.CheckProtocol = true
	filter.Protocol = 17
	var pre, post []stack.Rule
	for _, b := range g.bindings {
		out := filter
		out.Src, out.SrcMask = addr(b.inside.Addr().String()), all
		if b.remote.IsValid() {
			out.Dst, out.DstMask = addr(b.remote.Addr().String()), all
		}
		post = append(post, stack.Rule{Filter: out, Matchers: []stack.Matcher{ports{src: b.inside.Port(), dst: b.remote.Port()}}, Target: &stack.SNATTarget{
			Addr: addr(wan), Port: b.port, ChangeAddress: true, ChangePort: true, NetworkProtocol: ipv4.ProtocolNumber,
		}})
		in := filter
		in.Dst, in.DstMask = addr(wan), all
		pre = append(pre, stack.Rule{Filter: in, Matchers: []stack.Matcher{ports{dst: b.port}}, Target: &stack.DNATTarget{
			Addr: addr(b.inside.Addr().String()), Port: b.inside.Port(), ChangeAddress: true, ChangePort: true, NetworkProtocol: ipv4.ProtocolNumber,
		}})
	}
	if g.hairpin {
		local := filter
		local.Dst = gvisorAddr(g.private.Masked().Addr())
		local.DstMask = tcpip.AddrFromSlice(net.CIDRMask(g.private.Bits(), 32))
		post = append([]stack.Rule{{Filter: local, Target: &stack.SNATTarget{Addr: addr(lan), ChangeAddress: true, NetworkProtocol: ipv4.ProtocolNumber}}}, post...)
	}
	// TCP connections use ordinary stateful masquerading.
	tcpFilter := stack.EmptyFilter4()
	tcpFilter.CheckProtocol = true
	tcpFilter.Protocol = 6
	post = append(post, stack.Rule{Filter: tcpFilter, Target: &stack.MasqueradeTarget{NetworkProtocol: ipv4.ProtocolNumber}})
	accept := stack.Rule{Filter: stack.EmptyFilter4(), Target: &stack.AcceptTarget{NetworkProtocol: ipv4.ProtocolNumber}}
	for hook, rules := range map[stack.Hook][]stack.Rule{stack.Prerouting: pre, stack.Postrouting: post} {
		table.BuiltinChains[hook] = len(table.Rules)
		table.Rules = append(table.Rules, rules...)
		table.Underflows[hook] = len(table.Rules)
		table.Rules = append(table.Rules, accept)
	}
	s.IPTables().ReplaceTable(stack.NATID, table, false)
}

func edge(lan, private, public, inside string, port uint16, filter natFilter) gateway {
	return gateway{
		lan: lan, wan: "wan", private: netip.MustParsePrefix(private), public: netip.MustParsePrefix(public), filter: filter,
		bindings: []binding{{inside: netip.MustParseAddrPort(inside), port: port}},
	}
}

func TestNATCalibration(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		filter                natFilter
		otherPort, sameIPPort uint16
	}{
		{"endpoint-independent", openFilter, 45001, 45001},
		{"address-restricted", addressFilter, 45001, 45001},
		{"port-restricted", portFilter, 45001, 45001},
		{"address-dependent", portFilter, 45002, 45001},
		{"address-and-port-dependent", portFilter, 45002, 45003},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newNetwork()
			g := edge("inside", "10.1.0.1/24", "192.0.2.1/24", "10.1.0.2:4242", 45001, tc.filter)
			inside := g.bindings[0].inside
			if tc.otherPort != 45001 {
				g.bindings = append([]binding{{inside: inside, port: tc.otherPort, remote: netip.MustParseAddrPort("192.0.2.11:0")}}, g.bindings...)
			}
			if tc.sameIPPort != 45001 {
				g.bindings = append([]binding{{inside: inside, port: tc.sameIPPort, remote: netip.MustParseAddrPort("192.0.2.10:5001")}}, g.bindings...)
			}
			g.install(t, n)
			socket := func(s *stack.Stack, ip string, port uint16) *gonet.UDPConn {
				conn, err := gonet.DialUDP(s, &tcpip.FullAddress{Addr: addr(ip), Port: port}, nil, ipv4.ProtocolNumber)
				require.NoError(t, err)
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			host := func(seg, ip, via string) *stack.Stack {
				s := newStack(t)
				n.attach(t, s, 1, seg, ip, via)
				s.SetRouteTable([]tcpip.Route{route("0.0.0.0/0", via, 1)})
				return s
			}
			private := socket(host("inside", "10.1.0.2", "10.1.0.1"), "10.1.0.2", 4242)
			r1 := host("wan", "192.0.2.10", "")
			contact := socket(r1, "192.0.2.10", 5000)
			sameAddr := socket(r1, "192.0.2.10", 5001)
			other := socket(host("wan", "192.0.2.11", ""), "192.0.2.11", 5000)
			exchange := func(from, to *gonet.UDPConn, dest net.Addr, allowed bool, tag string) net.Addr {
				t.Helper()
				_, err := from.WriteTo([]byte(tag), dest)
				require.NoError(t, err)
				wait := time.Second
				if !allowed {
					wait = 80 * time.Millisecond
				}
				require.NoError(t, to.SetReadDeadline(time.Now().Add(wait)))
				var b [64]byte
				size, peer, err := to.ReadFrom(b[:])
				if !allowed {
					var timeout net.Error
					require.ErrorAs(t, err, &timeout)
					require.True(t, timeout.Timeout())
					return nil
				}
				require.NoError(t, err)
				require.Equal(t, tag, string(b[:size]))
				return peer
			}
			public := exchange(private, contact, contact.LocalAddr(), true, "mapping")
			require.Equal(t, "192.0.2.1:45001", public.String())
			exchange(contact, private, public, true, "reply")
			exchange(sameAddr, private, public, tc.filter != portFilter, "same address")
			exchange(other, private, public, tc.filter == openFilter, "other address")
			for _, target := range []struct {
				socket *gonet.UDPConn
				port   uint16
			}{{other, tc.otherPort}, {sameAddr, tc.sameIPPort}} {
				mapped := exchange(private, target.socket, target.socket.LocalAddr(), true, "second destination")
				require.Equal(t, netip.AddrPortFrom(g.public.Addr(), target.port).String(), mapped.String())
				exchange(target.socket, private, mapped, true, "second reply")
			}
		})
	}
}

var (
	natPublicA = netip.MustParseAddrPort("192.0.2.1:45001")
	natPublicB = netip.MustParseAddrPort("192.0.2.2:45002")
)

func (l *lab) natPeers(filter natFilter, dependentA, dependentB bool) (a, b, observer *host) {
	l.t.Helper()
	install := func(g gateway, dependent bool) {
		if dependent {
			g.filter = portFilter
			mapping := g.bindings[0]
			mapping.port += 1000
			mapping.remote = netip.MustParseAddrPort("192.0.2.50:4242")
			g.bindings = append([]binding{mapping}, g.bindings...)
		}
		g.install(l.t, l.net)
	}
	install(edge("a", "10.1.0.1/24", "192.0.2.1/24", "10.1.0.2:4242", natPublicA.Port(), filter), dependentA)
	install(edge("b", "10.2.0.1/24", "192.0.2.2/24", "10.2.0.2:4242", natPublicB.Port(), filter), dependentB)
	a = l.host("a", "10.1.0.2", "10.1.0.1", "udp", false)
	b = l.host("b", "10.2.0.2", "10.2.0.1", "udp", false)
	observer = l.host("wan", "192.0.2.50", "", "udp", true)
	l.top.Members[observer.index].Transit = true
	l.link(a, observer)
	l.link(b, observer)
	return a, b, observer
}

func (l *lab) connectObserver(observer *host, clients ...*host) {
	l.t.Helper()
	for _, h := range clients {
		l.connect(h, observer, "udp")
		path := waitPath(l.t, observer, h, "udp")
		mapping := waysplice.Endpoint{Network: "udp", Address: path.Endpoint}
		// Registration can precede the Hello that publishes the observed mapping.
		require.Eventually(l.t, func() bool {
			for _, entry := range observer.node.InspectIP(h.ip) {
				if entry.Source == "introduction" && entry.Decision == "discovered" &&
					entry.Peer == path.Peer && entry.Instance == path.Instance && slices.Contains(entry.Advertised, mapping) {
					return true
				}
			}
			return false
		}, 3*time.Second, 10*time.Millisecond, "%s did not advertise %s", h.ip, path.Endpoint)
	}
}

// Check the first selected path before a background probe can replace it.
func (l *lab) checkNATConnection(a, b, observer *host, transport string, timeout time.Duration) {
	t := l.t
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	require.NoError(t, a.node.ConnectPeer(ctx, b.ip))
	path, ok := a.node.PreferredPath(b.node.ID())
	require.True(t, ok)
	require.Equal(t, transport, path.Transport)
	if transport == "relay" {
		require.Equal(t, []waysplice.PeerID{a.node.ID(), observer.node.ID(), b.node.ID()}, path.Circuit)
	} else {
		require.Equal(t, natPublicB, path.Endpoint)
		require.Equal(t, natPublicA, waitPath(t, b, a, "udp").Endpoint)
	}
	c, d := tcpPair(t, l.business(a), l.business(b), b.ip.String(), ipv4.ProtocolNumber)
	roundTrip(t, c, d)
}

func TestNATPaths(t *testing.T) {
	for _, tc := range []struct {
		name      string
		filter    natFilter
		timeout   time.Duration
		delay     time.Duration
		dependent bool
	}{
		{name: "open", filter: openFilter},
		{name: "address", filter: addressFilter},
		{name: "port", filter: portFilter},
		{name: "configured-port", filter: portFilter, timeout: waysplice.DefaultDialTimeout},
		{name: "short-budget", filter: portFilter, timeout: 600 * time.Millisecond},
		{name: "late-punch", filter: portFilter, timeout: 600 * time.Millisecond, delay: 40 * time.Millisecond},
		{name: "destination-specific", filter: portFilter, dependent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			a, b, observer := l.natPeers(tc.filter, tc.dependent, tc.dependent)
			if tc.timeout > 0 {
				a.options.DialTimeout = tc.timeout
				l.top.Members[a.index].Endpoints = []waysplice.Endpoint{{Network: "udp", Address: natPublicA}}
				l.top.Members[b.index].Endpoints = []waysplice.Endpoint{{Network: "udp", Address: natPublicB}}
			}
			l.start()
			require.NoError(t, a.node.SetPeerPathPolicy(b.node.ID(), waysplice.DirectOnly))
			require.NoError(t, b.node.SetPeerPathPolicy(a.node.ID(), waysplice.DirectOnly))
			l.connectObserver(observer, a, b)
			if !tc.dependent {
				timeout := 10 * time.Second
				if tc.delay > 0 {
					l.net.disturb(func(d datagram) disturbance {
						if d.segment == "wan" {
							return disturbance{delay: tc.delay}
						}
						return disturbance{}
					})
				} else if tc.timeout > 0 {
					// Rendezvous should precede the first UDP timeout.
					timeout = min(tc.timeout, 2*time.Second)
				}
				l.checkNATConnection(a, b, observer, "udp", timeout)
				require.Equal(t, 1, l.net.punches(flow{"wan", natPublicA, natPublicB, 17}))
				require.Equal(t, 1, l.net.punches(flow{"wan", natPublicB, natPublicA, 17}))
				return
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			require.ErrorIs(t, a.node.ConnectPeer(ctx, b.ip), waysplice.ErrPeerUnavailable)
			probe := flow{"wan", natPublicA, netip.MustParseAddrPort("192.0.2.2:46002"), 17}
			require.Positive(t, l.net.punches(probe))
			require.Greater(t, l.net.packets(probe), l.net.punches(probe))
			require.Positive(t, l.net.punches(flow{"wan", natPublicB, netip.MustParseAddrPort("192.0.2.1:46001"), 17}))
			require.NoError(t, a.node.SetPeerPathPolicy(b.node.ID(), waysplice.Auto))
			require.NoError(t, b.node.SetPeerPathPolicy(a.node.ID(), waysplice.Auto))
			l.checkNATConnection(a, b, observer, "relay", 10*time.Second)
		})
	}
}

func TestNATMappingDuringDial(t *testing.T) {
	privateA := netip.MustParseAddrPort("10.1.0.2:4242")
	privateB := netip.MustParseAddrPort("10.2.0.2:4242")
	for _, tc := range []struct {
		name       string
		filter     natFilter
		transport  string
		wantRounds int
	}{
		{"during-query", portFilter, "udp", 2},
		{"during-lan-dial", portFilter, "udp", 2},
		{"unpublished-open", openFilter, "udp", 1},
		{"unpublished-restricted", portFilter, "relay", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			a, b, observer := l.natPeers(tc.filter, false, false)
			var withheld atomic.Bool
			a.options.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
				return c.Source != waysplice.EndpointFromObservation || !withheld.Load()
			}
			switch tc.name {
			case "during-query":
				// B punches the signed origin before it replies to the first query.
				b.options.Transport.AllowOutboundEndpoint = func(ep waysplice.Endpoint) bool {
					if ep.Address == privateA {
						withheld.Store(false)
					}
					return true
				}
			case "during-lan-dial":
				l.net.disturb(func(d datagram) disturbance {
					if d.from == privateA && d.to == privateB && d.protocol == 17 && d.size >= 1200 {
						withheld.Store(false)
					}
					return disturbance{}
				})
			default:
				withheld.Store(true)
			}
			l.start()
			if withheld.Load() {
				l.connect(a, observer, "udp")
				waitPath(t, observer, a, "udp")
			} else {
				// Cache the real mapping, then withhold it from A's first query to B.
				l.connectObserver(observer, a)
				withheld.Store(true)
			}
			l.connectObserver(observer, b)
			l.checkNATConnection(a, b, observer, tc.transport, 10*time.Second)
			require.Equal(t, tc.wantRounds, l.net.punches(flow{"b", privateB, privateA, 17}))
			require.Equal(t, tc.wantRounds-1, l.net.punches(flow{"wan", natPublicB, natPublicA, 17}))
		})
	}
}

func TestGatewayLayouts(t *testing.T) {
	for _, layout := range []string{"single-udp", "single-tcp", "double-nat", "same-lan", "hairpin", "ipv6-udp", "ipv6-tcp"} {
		t.Run(layout, func(t *testing.T) {
			l := newLab(t)
			var a, b *host
			kind := "udp"
			var want string
			switch layout {
			case "ipv6-udp", "ipv6-tcp":
				if layout == "ipv6-tcp" {
					kind = "tcp"
				}
				a = l.host("wan", "2001:db8::a", "", "both", true)
				b = l.host("wan", "2001:db8::b", "", "both", true)
				if kind == "tcp" {
					l.net.disturb(func(d datagram) disturbance { return disturbance{drop: d.protocol == 17} })
				}
				want = "[2001:db8::b]:4242"
			case "same-lan", "hairpin":
				g := edge("lan", "10.1.0.1/24", "192.0.2.1/24", "10.1.0.2:4242", 45001, openFilter)
				g.bindings = append(g.bindings, binding{inside: netip.MustParseAddrPort("10.1.0.3:4242"), port: 45002})
				g.hairpin = true
				g.install(t, l.net)
				a = l.host("lan", "10.1.0.2", "10.1.0.1", "udp", false)
				b = l.host("lan", "10.1.0.3", "10.1.0.1", "udp", layout == "same-lan")
				want = "10.1.0.3:4242"
				if layout == "hairpin" {
					want = "192.0.2.1:45002"
					l.top.Members[b.index].Endpoints = []waysplice.Endpoint{{Network: "udp", Address: netip.MustParseAddrPort(want)}}
				}
			default:
				g := edge("lan", "10.1.0.1/24", "192.0.2.1/24", "10.1.0.2:4242", 45001, portFilter)
				if layout == "double-nat" {
					g.wan = "carrier"
					g.public = netip.MustParsePrefix("100.64.0.2/24")
					g.upstream = "100.64.0.1"
					outer := edge("carrier", "100.64.0.1/24", "192.0.2.1/24", "100.64.0.2:45001", 48000, portFilter)
					outer.install(t, l.net)
				}
				g.install(t, l.net)
				if layout == "single-tcp" {
					kind = "tcp"
				}
				a = l.host("lan", "10.1.0.2", "10.1.0.1", kind, false)
				b = l.host("wan", "192.0.2.10", "", kind, true)
				want = "192.0.2.10:4242"
			}
			l.start()
			path := l.connect(a, b, kind)
			require.Equal(t, want, path.Endpoint.String())
			reverse := waitPath(t, b, a, kind)
			switch layout {
			case "single-udp":
				require.Equal(t, "192.0.2.1:45001", reverse.Endpoint.String())
			case "single-tcp":
				require.Equal(t, "192.0.2.1", reverse.Endpoint.Addr().String())
			case "double-nat":
				require.Equal(t, "192.0.2.1:48000", reverse.Endpoint.String())
			case "hairpin":
				require.Equal(t, "10.1.0.1", reverse.Endpoint.Addr().String())
			}
			c, d := tcpPair(t, l.business(a), l.business(b), "fd42::2", ipv6.ProtocolNumber)
			roundTrip(t, c, d)
		})
	}
}

func TestNATReverseDialAfterRelay(t *testing.T) {
	l := newLab(t)
	a, b, h := l.natPeers(addressFilter, false, true)
	l.top.Automatic = true
	for _, x := range []*host{a, b} {
		x.options.Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool { return c.Source == waysplice.EndpointFromObservation }
	}
	l.start()
	l.connectObserver(h, a, b)
	l.connect(a, b, "relay")
	observer := l.top.Members[h.index].Endpoints[0].Address
	l.net.disturb(func(d datagram) disturbance {
		if d.from == observer || d.to == observer {
			return disturbance{delay: 12 * time.Millisecond}
		}
		return disturbance{}
	})
	// Only the accepting peer can initiate a working handshake. Its source
	// port towards A differs from the one visible at H.
	c, d := tcpPair(t, l.business(a), l.business(b), b.ip.String(), ipv4.ProtocolNumber)
	roundTrip(t, c, d)
	require.Eventually(t, func() bool {
		p, ok := a.node.PreferredPath(b.node.ID())
		return ok && p.Transport == "udp" && p.Endpoint == natPublicB
	}, 3*time.Second, 10*time.Millisecond)
	roundTrip(t, c, d)
}

func TestDualStackDialFallback(t *testing.T) {
	for _, tc := range []struct {
		network, want string
		blockUDP      bool
	}{
		{"udp", "udp", false}, {"tcp", "tcp", false}, {"both", "udp", false}, {"both", "tcp", true},
	} {
		t.Run(tc.network+"-to-"+tc.want, func(t *testing.T) {
			network := tc.network
			l := newLab(t)
			a := l.host("wan", "192.0.2.1", "", network, true)
			b := l.host("wan", "192.0.2.2", "", network, true)
			l.addUnderlay(a, "wan6", "2001:db8::1", "", network, true)
			l.addUnderlay(b, "wan6", "2001:db8::2", "", network, true)
			a.options.DialTimeout = waysplice.DefaultDialTimeout
			l.net.disturb(func(d datagram) disturbance {
				return disturbance{drop: d.segment == "wan6" || tc.blockUDP && d.protocol == 17}
			})
			l.start()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			require.NoError(t, a.node.ConnectPeer(ctx, b.ip))
			path, ok := a.node.PreferredPath(b.node.ID())
			require.True(t, ok)
			require.Equal(t, tc.want, path.Transport)
			require.Equal(t, netip.MustParseAddrPort("192.0.2.2:4242"), path.Endpoint)
		})
	}
}
