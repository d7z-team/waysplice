package platform

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/netlisten"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func uplinkDNS(_ context.Context) ([]netip.AddrPort, error) {
	links, err := netlisten.PhysicalUplinks("waysplice0")
	if err != nil {
		return nil, err
	}
	var servers []netip.AddrPort
	for i, link := range links {
		if link.Index == 0 {
			continue
		}
		luid, err := winipcfg.LUIDFromIndex(link.Index)
		if err != nil {
			return nil, err
		}
		addresses, err := luid.DNS()
		if err != nil {
			return nil, err
		}
		for _, ip := range addresses {
			ip = ip.Unmap()
			if ip.Is4() != (i == 0) {
				continue
			}
			// LUID.DNS returns just the address bytes, without the IPv6 scope.
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				ip = ip.WithZone(strconv.FormatUint(uint64(link.Index), 10))
			} else if !ip.IsGlobalUnicast() {
				continue
			}
			server := netip.AddrPortFrom(ip, 53)
			if !slices.Contains(servers, server) {
				servers = append(servers, server)
			}
		}
	}
	return servers, nil
}

func installDNS(ctx context.Context, index int, dns profile.DNS) (func() error, error) {
	luid, err := winipcfg.LUIDFromIndex(uint32(index))
	if err != nil {
		return nil, err
	}
	servers := make([]netip.Addr, 0, len(dns.Servers))
	for _, ip := range dns.Servers {
		servers = append(servers, netip.MustParseAddr(ip))
	}
	undo := func() error {
		return errors.Join(luid.FlushDNS(windows.AF_INET), luid.FlushDNS(windows.AF_INET6))
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := ctx.Err(); err != nil {
			return undo, err
		}
		if err := luid.SetDNS(family, servers, dns.Search); err != nil {
			return undo, err
		}
	}
	return undo, nil
}
