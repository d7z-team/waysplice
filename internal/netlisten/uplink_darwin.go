//go:build !ios

package netlisten

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Uplink identifies the physical default path for one address family.
type Uplink struct {
	Index int
	Name  string
}

// SameBinding permits changes of address or gateway on the bound interface.
func (u Uplink) SameBinding(next Uplink) bool { return u.Index == next.Index }

// PhysicalUplinks reads the original IPv4 and IPv6 defaults. A lookup of a
// public address would instead find our more specific pair of /1 routes.
func PhysicalUplinks(_ string) ([2]Uplink, error) {
	data, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return [2]Uplink{}, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, data)
	if err != nil {
		return [2]Uplink{}, err
	}
	links, err := net.Interfaces()
	if err != nil {
		return [2]Uplink{}, err
	}
	return defaultUplinks(messages, links), nil
}

func defaultUplinks(messages []route.Message, links []net.Interface) [2]Uplink {
	var best [2]Uplink
	var scoped [2]bool
	for _, msg := range messages {
		r, ok := msg.(*route.RouteMessage)
		if !ok || r.Flags&unix.RTF_UP == 0 || r.Flags&(unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			continue
		}
		dst, mask := routeIP(r.Addrs[unix.RTAX_DST]), routeIP(r.Addrs[unix.RTAX_NETMASK])
		gateway := routeIP(r.Addrs[unix.RTAX_GATEWAY])
		if !dst.IsUnspecified() || dst.BitLen() != gateway.BitLen() || mask.IsValid() && !mask.IsUnspecified() {
			continue
		}
		family := 0
		if dst.Is6() {
			family = 1
		}
		isScoped := r.Flags&unix.RTF_IFSCOPE != 0
		if best[family].Index != 0 && (!scoped[family] || isScoped) {
			continue
		}
		for _, link := range links {
			if link.Index != r.Index || link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 || strings.HasPrefix(link.Name, "utun") {
				continue
			}
			best[family] = Uplink{Index: link.Index, Name: link.Name}
			scoped[family] = isScoped
			break
		}
	}
	return best
}

func routeIP(a route.Addr) netip.Addr {
	switch ip := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(ip.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(ip.IP)
	default:
		return netip.Addr{}
	}
}
