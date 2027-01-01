// Command service starts a deployment in-process and reads its live status.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/service"
)

func main() {
	path := flag.String("c", "", "deployment file (defaults to a temporary loopback node)")
	flag.Parse()
	if err := run(context.Background(), *path); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, path string) (result error) {
	if path == "" {
		dir, err := os.MkdirTemp("", "waysplice-service-*")
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, os.RemoveAll(dir)) }()
		options, err := demo.NodeOptions(demo.NewHost(1))
		if err != nil {
			return err
		}
		if err := demo.WriteCredentials(dir, options[0].Auth); err != nil {
			return err
		}
		path = filepath.Join(dir, "node.yml")
		const deployment = `max_sessions: 512
max_circuits: 1024
circuits_per_neighbor: 256
path_policy: {default: prefer-direct}
forwarding: {tcp_idle_timeout: 10m}
firewall:
  inbound:
    - {proto: tcp, port: 443, groups: [Clients]}
transport:
  listen:
    udp:
      - 127.0.0.1:0
    ws:
      - ws://127.0.0.1:0/mesh
forwards:
  - direction: host_to_mesh
    protocol: tcp
    listen: 127.0.0.1:0
    target: 10.13.0.2:8080
  - direction: mesh_to_host
    protocol: tcp
    listen: ':443'
    target: 127.0.0.1:8443
    proxy_protocol: v2
`
		if err := os.WriteFile(path, []byte(deployment), 0o600); err != nil {
			return err
		}
	}
	svc, err := service.Start(ctx, path, service.Options{})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, svc.Close()) }()
	status, err := svc.Status(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("peer=%s ipv4=%s ipv6=%s ready=%t\n", status.Node.Peer, status.Addresses.IPv4, status.Addresses.IPv6, status.Node.Ready)
	for _, ep := range status.Listeners {
		fmt.Printf("physical listener %s://%s\n", ep.Network, ep.Address)
	}
	for _, f := range status.Forwards {
		fmt.Printf("%s %s %s -> %s", f.Direction, f.Protocol, f.Listen, f.Target)
		if f.ProxyProtocol != "" {
			fmt.Printf("  proxy_protocol=%s", f.ProxyProtocol)
		}
		fmt.Println()
	}
	return nil
}
