package netlisten

import (
	"cmp"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Uplink identifies the preferred physical interface for one address family.
type Uplink struct {
	Index  int
	Metric uint32
}

// SameBinding requires a new default-route check when the physical metric
// drops to the VPN metric or below.
func (u Uplink) SameBinding(next Uplink) bool {
	return u.Index == next.Index && !(u.Metric > 1 && next.Metric <= 1)
}

// PhysicalUplinks returns IPv4 and IPv6 default interfaces, excluding the overlay.
func PhysicalUplinks(name string) ([2]Uplink, error) {
	name = cmp.Or(name, "waysplice0")
	var best [2]Uplink
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return best, err
	}
	for _, r := range routes {
		prefix := r.DestinationPrefix.Prefix()
		if prefix.Bits() != 0 {
			continue
		}
		i, f := 0, winipcfg.AddressFamily(windows.AF_INET)
		if prefix.Addr().Is6() {
			i, f = 1, windows.AF_INET6
		}
		adapter, e := r.InterfaceLUID.Interface()
		if e != nil || adapter.OperStatus != winipcfg.IfOperStatusUp || strings.EqualFold(adapter.Alias(), name) ||
			adapter.Type == winipcfg.IfTypePropVirtual || adapter.TunnelType != winipcfg.TunnelTypeNone {
			continue
		}
		row, e := r.InterfaceLUID.IPInterface(f)
		if e != nil || !row.Connected {
			continue
		}
		cost := row.Metric + r.Metric
		if best[i].Index == 0 || best[i].Metric > cost {
			best[i] = Uplink{Index: int(r.InterfaceIndex), Metric: cost}
		}
	}
	return best, nil
}
