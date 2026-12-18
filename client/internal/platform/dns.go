package platform

import (
	"context"
	"net"
	"net/netip"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
)

// The outer transport and revocation client must keep the physical socket
// policy for both name resolution and dialing after a VPN becomes the default.
type uplinkLookup func(context.Context, *net.Dialer, string) ([]netip.Addr, error)

func (lookup uplinkLookup) dialTCP(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, address)
	}
	ips, err := lookup(ctx, d, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, i18n.Problem{Code: "error.resolve", Value: host}
	}
	for _, ip := range ips {
		var conn net.Conn
		conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}
