//go:build (linux && !android) || windows || (darwin && !ios)

package platform

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
)

func configureVPN(ctx context.Context, opts *service.Options, dns profile.DNS) error {
	if len(dns.Servers) == 0 && len(dns.Search) == 0 {
		return nil
	}
	// Capture physical resolvers before the interface changes the system defaults.
	servers, err := uplinkDNS(ctx)
	if err != nil {
		return err
	}
	vpnServers := make(map[netip.Addr]bool, len(dns.Servers))
	for _, raw := range dns.Servers {
		if addr, err := netip.ParseAddr(raw); err == nil {
			vpnServers[addr] = true
		}
	}
	// DHCP may change the physical DNS servers without changing interfaces.
	var lookup uplinkLookup = func(ctx context.Context, d *net.Dialer, host string) ([]netip.Addr, error) {
		current, err := uplinkDNS(ctx)
		current = slices.DeleteFunc(current, func(addr netip.AddrPort) bool {
			return vpnServers[addr.Addr()]
		})
		if err != nil || len(current) == 0 {
			current = servers
		}
		return current.lookup(ctx, d, host)
	}
	opts.LookupIP = lookup
	opts.DialTCP = lookup.dialTCP
	opts.ConfigureLink = func(index int, routes []netip.Prefix) (func() error, error) {
		valid, err := dns.Validate(routes)
		if err != nil {
			return nil, err
		}
		return installDNS(ctx, index, valid)
	}
	return nil
}

type resolverList []netip.AddrPort

func (servers *resolverList) add(ip netip.Addr, index int) {
	ip = ip.Unmap()
	if ip.Is6() && ip.IsLinkLocalUnicast() {
		if index > 0 {
			ip = ip.WithZone(strconv.Itoa(index))
		}
		if ip.Zone() == "" {
			return
		}
	} else if !ip.IsGlobalUnicast() {
		return
	}
	server := netip.AddrPortFrom(ip, 53)
	if !slices.Contains(*servers, server) {
		*servers = append(*servers, server)
	}
}

// Always dial a numeric upstream with the same socket policy as the outer transport.
func (servers resolverList) lookup(ctx context.Context, d *net.Dialer, host string) ([]netip.Addr, error) {
	var failure error = i18n.Problem{Code: "error.uplinkDNS"}
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server.String())
		}}
		attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := resolver.LookupNetIP(attempt, "ip", strings.TrimSuffix(host, ".")+".")
		cancel()
		if len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			failure = err
		}
	}
	return nil, failure
}
