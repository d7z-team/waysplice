// Command relay carries an IP request and reply through a relay with unpublished endpoints.
package main

import (
	"context"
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
	a, r, b := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	circuit := []waysplice.PeerID{a.ID, r.ID, b.ID}
	r.Restricted = true
	r.Transit = true
	a.Links = []waysplice.PeerID{circuit[1]}
	b.Links = []waysplice.PeerID{circuit[1]}
	r.Links = []waysplice.PeerID{circuit[0], circuit[2]}
	options, err := demo.NodeOptions(a, r, b)
	if err != nil {
		return err
	}
	options[0].Firewall.Inbound = []firewall.Rule{{Proto: "any", Peer: b.ID.String()}}
	options[2].Firewall.Inbound = []firewall.Rule{{Proto: "any", Peer: a.ID.String()}}
	options[1].Transport.HideEndpoints = true
	options[1].InboundCircuitLimits.Default = 8
	// The relay probes every five seconds and retries offline neighbors every two.
	options[1].Probe.Interval = 5 * time.Second
	options[0].PathPolicy = waysplice.PathPolicy{
		Default: waysplice.PreferDirect,
		Peers:   map[netip.Addr]waysplice.PathMode{b.IPv4: waysplice.RelayOnly},
	}
	options[2].PathPolicy = waysplice.PathPolicy{
		Default: waysplice.PreferDirect,
		Peers:   map[netip.Addr]waysplice.PathMode{a.IPv4: waysplice.RelayOnly},
	}
	nodes, err := demo.Listen(context.Background(), "udp", options)
	if err != nil {
		return err
	}
	for _, node := range nodes {
		defer node.Close()
	}
	for _, node := range nodes {
		if err := node.Start(); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// R opens both authorized adjacencies. Either side can then open a circuit stream.
	for _, neighbor := range []waysplice.PeerID{circuit[0], circuit[2]} {
		if err := nodes[1].ConnectPeerID(ctx, neighbor); err != nil {
			return err
		}
	}
	// The hidden relay has no dialable endpoint. Wait for its incoming
	// connections to be registered at both ends before opening the circuit.
	for _, edge := range []*waysplice.Node{nodes[0], nodes[2]} {
		for {
			if _, ok := edge.PreferredPath(r.ID); ok {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if err := nodes[0].ConnectPeer(ctx, b.IPv6); err != nil {
		return fmt.Errorf("connect A to B through R: %w", err)
	}
	path, ok := nodes[0].PreferredPath(nodes[2].ID())
	if !ok || !slices.Equal(path.Circuit, circuit) || path.FirstHop == nil {
		return fmt.Errorf("unexpected path to B: %v", path)
	}
	next := path.Circuit[1]
	matches, err := nodes[0].ResolveIP(ctx, r.IPv4)
	if err != nil {
		return err
	}
	if len(matches) != 1 || matches[0].Peer != next || len(matches[0].Endpoints) != 0 {
		return fmt.Errorf("unexpected introduction for R: %v", matches)
	}
	mode := options[0].PathPolicy.ModeFor(b.IPv4, b.IPv6)
	fmt.Printf("active circuit (%s): A -> R -> B, first hop %s at %s://%s advertises no endpoints\n", mode, next, path.FirstHop.Transport, path.FirstHop.Endpoint)

	if err := nodes[1].SetTransitDraining(true); err != nil {
		return err
	}
	fmt.Printf("draining relay with %d transit circuit(s)\n", nodes[1].RelayStatus().TransitCircuits)
	// Raw ports opt into the hop counting used by native TUN devices.
	hops := make(chan waysplice.PeerID, 1)
	port, err := nodes[0].OpenIPPort(waysplice.IPPortOptions{
		CountRelayHops: true,
		Deliver: func(from waysplice.PeerID, packet []byte) {
			if len(packet) >= 48 && packet[6] == 58 && packet[40] == 3 && packet[41] == 0 {
				hops <- from
			}
		},
	})
	if err != nil {
		return err
	}
	probe := make([]byte, 40)
	probe[0], probe[6], probe[7] = 0x60, 59, 1 // IPv6, no next header, Hop Limit 1.
	copy(probe[8:24], a.IPv6.AsSlice())
	copy(probe[24:], b.IPv6.AsSlice())
	if err := port.WriteIP(b.ID, probe); err != nil {
		return err
	}
	select {
	case id := <-hops:
		if id != next {
			return fmt.Errorf("unexpected first hop %s", id)
		}
		fmt.Printf("hop 1: %s\n", r.IPv6)
	case <-ctx.Done():
		for _, current := range nodes[0].Paths() {
			if current.Peer == b.ID && current.Sending {
				fmt.Printf("path %s: %d failed probes, %d queued, %d B/s delivered\n", current.Transport, current.Failures, current.PathQueued, current.DeliveryBytesPerSecond)
			}
		}
		return fmt.Errorf("waiting for hop 1: %w", ctx.Err())
	}
	port.Close()

	if err := demo.ExchangeIPv6(ctx, nodes[0], nodes[2], circuit[2]); err != nil {
		return err
	}
	fmt.Println("IP request and reply delivered")
	return nil
}
