// Command discovery finds a gateway and exchanges IP packets through a pinned upstream.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	neighbor, client, gateway := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	neighbor.Transit = true
	gateway.RoutedPrefixes = []netip.Prefix{netip.MustParsePrefix("172.30.0.0/24")}
	gateway.CertificateRoutes = gateway.RoutedPrefixes
	options, err := demo.NodeOptions(neighbor, client, gateway)
	if err != nil {
		return err
	}
	for i := range options {
		options[i].Topology.Automatic = true
		options[i].Topology.Members = []waysplice.Member{options[i].Topology.Members[i]}
		options[i].Transport.AllowAdvertiseEndpoint = func(c waysplice.EndpointCandidate) bool {
			return c.Source == waysplice.EndpointFromTopology ||
				c.Source == waysplice.EndpointFromObservation && c.Observer == neighbor.ID
		}
		options[i].Transport.AllowOutboundEndpoint = func(ep waysplice.Endpoint) bool {
			return ep.Address.Addr().IsLoopback()
		}
	}
	options[1].UpstreamPeer = neighbor.ID
	options[1].Firewall.Inbound = []firewall.Rule{{Proto: "any", Peer: gateway.ID.String()}}
	options[2].Firewall.Inbound = []firewall.Rule{{Proto: "any", Peer: client.ID.String()}}
	options[1].Topology.AcceptRoutes = waysplice.ImportedRoutes{{Prefix: gateway.RoutedPrefixes[0]}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entrance, err := demo.Listen(ctx, "udp", options[:1])
	if err != nil {
		return err
	}
	defer entrance[0].Close()
	ep := options[0].Topology.Members[0].Endpoints[0]
	for i := 1; i < len(options); i++ {
		options[i].Auth.TrustedEndpoints = []waysplice.Endpoint{ep}
	}
	joining, err := demo.Listen(ctx, "udp", options[1:])
	if err != nil {
		return err
	}
	nodes := slices.Concat(entrance, joining)
	for _, n := range joining {
		defer n.Close()
	}
	for _, n := range nodes {
		if err := n.Start(); err != nil {
			return err
		}
	}
	for _, node := range joining {
		id, err := node.ConnectEndpoint(ctx, ep)
		if err != nil {
			return err
		}
		neighbors, direct, relayed := node.PathCounts()
		fmt.Printf("%s connected to %s (%d neighbors, %d direct paths, %d relayed paths)\n", node.ID(), id, neighbors, direct, relayed)
	}
	dst := netip.MustParseAddr("172.30.0.42")
	for {
		_, err := nodes[1].ResolveIP(ctx, dst)
		if err == nil {
			break
		}
		if !errors.Is(err, waysplice.ErrPeerUnavailable) {
			return err
		}
		// A newly connected member may still be registering at the neighbor.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	rule, peer := nodes[1].DownstreamGateway(dst)
	if peer != gateway.ID {
		return fmt.Errorf("no eligible gateway for %s", rule.Prefix)
	}
	fmt.Printf("%s via %s (%s)\n", dst, gateway.IPv4, peer)
	if err := nodes[1].ConnectPeerID(ctx, peer); err != nil {
		return err
	}
	path, ok := nodes[1].PreferredPath(peer)
	if !ok || !slices.Equal(path.Circuit, []waysplice.PeerID{client.ID, neighbor.ID, gateway.ID}) {
		return fmt.Errorf("unexpected gateway path: %v", path.Circuit)
	}
	fmt.Printf("Gateway circuit via %s\n", path.Circuit[1])
	if err := demo.ExchangeIPv6(ctx, nodes[1], nodes[2], peer); err != nil {
		return err
	}
	fmt.Printf("IPv6 reply from %s\n", peer)
	for _, row := range nodes[1].InspectIP(dst) {
		if row.RouteState != "" {
			fmt.Printf("gateway %s: %s\n", row.Addresses.ForIP(dst), row.RouteState)
		}
		fmt.Printf("%s %s: peer=%s instance=%s node-sha256=%s grant-sha256=%s\n",
			row.Source, row.Decision, row.Peer, row.Instance, row.NodeSHA256, row.GrantSHA256)
	}
	return nil
}
