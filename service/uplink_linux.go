//go:build !android

package service

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func watchUplink(ctx context.Context) <-chan struct{} {
	updates := make(chan struct{}, 1)
	addresses := make(chan netlink.AddrUpdate, 8)
	routes := make(chan netlink.RouteUpdate, 8)
	links := make(chan netlink.LinkUpdate, 8)
	if netlink.AddrSubscribe(addresses, ctx.Done()) != nil {
		addresses = nil
	}
	if netlink.RouteSubscribe(routes, ctx.Done()) != nil {
		routes = nil
	}
	if netlink.LinkSubscribe(links, ctx.Done()) != nil {
		links = nil
	}
	// Subscriptions close on cancellation, but a pending send must drain first.
	go func() {
		defer close(updates)
		for addresses != nil || routes != nil || links != nil {
			select {
			case _, ok := <-addresses:
				if !ok {
					addresses = nil
					continue
				}
			case _, ok := <-routes:
				if !ok {
					routes = nil
					continue
				}
			case _, ok := <-links:
				if !ok {
					links = nil
					continue
				}
			}
			select {
			case updates <- struct{}{}:
			default:
			}
		}
	}()
	return updates
}

func (c *config) physicalRoute(ipv6 bool) uplinkRoute {
	// RTM_GETROUTE performs source selection without sending a packet.
	dst := "192.0.2.1"
	if ipv6 {
		dst = "2000::1"
	}
	routes, err := netlink.RouteGetWithOptions(net.ParseIP(dst), &netlink.RouteGetOptions{Oif: c.Transport.Interface, Mark: c.Transport.SocketMark})
	if err != nil || len(routes) == 0 {
		return uplinkRoute{}
	}
	r := routes[0]
	link, err := netlink.LinkByIndex(r.LinkIndex)
	if err != nil || link.Attrs().Flags&net.FlagUp == 0 || link.Attrs().Name == c.Interface.Name {
		return uplinkRoute{}
	}
	route := uplinkRoute{index: r.LinkIndex, mtu: link.Attrs().MTU}
	if r.MTU > 0 {
		route.mtu = min(route.mtu, r.MTU)
	}
	route.gateway, _ = netip.AddrFromSlice(r.Gw)
	route.source, _ = netip.AddrFromSlice(r.Src)
	if !ipv6 || !c.physicalLink(link) {
		return route
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_V6)
	if err != nil {
		return route
	}
	ip, index := preferredIPv6Source(r.Src, addrs)
	// PPP can use a delegated address assigned to another local interface.
	if ip.IsValid() && index != r.LinkIndex {
		owner, err := netlink.LinkByIndex(index)
		if err != nil || !c.physicalLink(owner) {
			return route
		}
	}
	route.advertised = ip
	return route
}

func (c *config) physicalLink(link netlink.Link) bool {
	a := link.Attrs()
	if a.Flags&net.FlagUp == 0 || a.Flags&net.FlagLoopback != 0 || a.Name == c.Interface.Name || strings.HasPrefix(a.Name, "tun") {
		return false
	}
	switch link.Type() {
	case "wireguard", "tuntap", "ip6tnl", "ipip", "sit", "gre", "gretap", "ip6gre", "ip6gretap", "vxlan", "geneve", "xfrm", "vti", "vti6":
		return false
	}
	return true
}

// Keep the kernel's source unless the same interface has a stable address
// in the selected prefix. Temporary addresses rotate independently of the link.
func preferredIPv6Source(source net.IP, addrs []netlink.Addr) (netip.Addr, int) {
	const unavailable = unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED | unix.IFA_F_DEPRECATED
	var selected netlink.Addr
	for _, a := range addrs {
		if a.IPNet != nil && a.IP.Equal(source) && a.Flags&unavailable == 0 {
			selected = a
			break
		}
	}
	if selected.IPNet == nil {
		return netip.Addr{}, 0
	}
	if selected.Flags&unix.IFA_F_TEMPORARY != 0 {
		for _, a := range addrs {
			if a.LinkIndex == selected.LinkIndex && a.IPNet != nil && a.Flags&(unavailable|unix.IFA_F_TEMPORARY) == 0 &&
				selected.Contains(a.IP) {
				selected = a
				break
			}
		}
	}
	ip, _ := netip.AddrFromSlice(selected.IP)
	return ip, selected.LinkIndex
}
