// Command tun connects a host TCP socket to a mesh service using a TUN device.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/waysplicegvisor"
	"gopkg.d7z.net/waysplice/waysplicetun"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes, err := demo.NewNodes(ctx, "udp", demo.NewHost(1), demo.NewHost(2))
	if err != nil {
		return err
	}
	for _, n := range nodes {
		defer n.Close()
	}
	if err := nodes[1].ApplyFirewall(firewall.Config{Inbound: []firewall.Rule{{Proto: "tcp", Port: "8443", Peer: nodes[0].ID().String()}}}); err != nil {
		return err
	}
	device, err := waysplicetun.Open(nodes[0], waysplicetun.Options{})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, device.Close()) }()
	service, err := waysplicegvisor.NewNetwork(nodes[1], waysplicegvisor.Options{}, waysplice.RouteTable{})
	if err != nil {
		return err
	}
	defer service.Close()
	for _, n := range nodes {
		if err := n.Start(); err != nil {
			return err
		}
	}
	done := make(chan error, 1)
	go func() { done <- device.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; result == nil && !errors.Is(err, context.Canceled) {
			result = err
		}
	}()
	remote := nodes[1].Addresses()
	for _, ip := range []netip.Addr{remote.IPv4, remote.IPv6} {
		if err := exchange(ctx, service, ip); err != nil {
			return err
		}
	}
	return nil
}

func exchange(ctx context.Context, service *waysplicegvisor.Network, ip netip.Addr) error {
	l, err := service.ListenTCP(netip.AddrPortFrom(ip, 8443))
	if err != nil {
		return err
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.WriteString(c, "hello from the mesh\n")
		}
	}()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return err
	}
	b, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	fmt.Printf("%s: %s", ip, b)
	return nil
}
