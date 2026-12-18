//go:build (linux && !android) || windows

package platform

import (
	"context"
	"net"
	"net/netip"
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
	opts.DialTCP = physicalResolver(servers).dialTCP
	opts.ConfigureLink = func(index int, routes []netip.Prefix) (func() error, error) {
		valid, err := dns.Validate(routes)
		if err != nil {
			return nil, err
		}
		return installDNS(ctx, index, valid)
	}
	return nil
}

// Always dial a numeric upstream with the same socket policy as the outer transport.
func physicalResolver(servers []netip.AddrPort) uplinkLookup {
	return func(ctx context.Context, d *net.Dialer, host string) ([]netip.Addr, error) {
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
}
