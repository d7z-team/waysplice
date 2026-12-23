package platform

import (
	"context"
	"errors"
	"net/netip"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/internal/netlisten"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func interfaceDNS(link netlisten.Uplink) ([]netip.Addr, error) {
	luid, err := winipcfg.LUIDFromIndex(uint32(link.Index))
	if err != nil {
		return nil, err
	}
	return luid.DNS()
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
