//go:build (!linux || android) && !windows

package waysplicetun

import (
	"errors"
	"net/netip"

	"gopkg.d7z.net/waysplice"
)

var errUnsupported = errors.New("native TUN requires Linux or Windows")

// ValidateRoutes rejects native TUN on platforms using a host VPN interface.
func (Options) ValidateRoutes([]netip.Prefix) error { return errUnsupported }

func (Options) openNative(*waysplice.Node, uint32, []netip.Prefix) (*nativeLink, error) {
	return nil, errUnsupported
}
