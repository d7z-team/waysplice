//go:build windows || (darwin && !ios)

package platform

import (
	"context"
	"net/netip"

	"gopkg.d7z.net/waysplice/internal/netlisten"
)

func uplinkDNS(ctx context.Context) ([]netip.AddrPort, error) {
	links, err := netlisten.PhysicalUplinks("")
	if err != nil {
		return nil, err
	}
	var servers resolverList
	for i, link := range links {
		if link.Index == 0 || i == 1 && link.Index == links[0].Index {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		addresses, err := interfaceDNS(link)
		if err != nil {
			return nil, err
		}
		// The transport binds each family to its own default interface.
		for _, ip := range addresses {
			family := 0
			if ip.Unmap().Is6() {
				family = 1
			}
			if link.Index == links[family].Index {
				servers.add(ip, link.Index)
			}
		}
	}
	return servers, nil
}
