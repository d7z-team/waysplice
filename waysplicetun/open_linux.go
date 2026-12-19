//go:build linux && !android

package waysplicetun

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func (o Options) openNative(n *waysplice.Node, mtu uint32, routes []netip.Prefix) (_ *nativeLink, result error) {
	req, err := unix.NewIfreq(cmp.Or(o.Name, "waysplice0"))
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, errors.Join(fmt.Errorf("create %s: %w", req.Name(), err), ipdevice.WrapCleanupError(unix.Close(fd)))
	}
	f := &linuxDevice{File: os.NewFile(uintptr(fd), req.Name())}
	defer func() {
		if result != nil {
			result = errors.Join(result, ipdevice.WrapCleanupError(f.Close()))
		}
	}()
	if o.PolicyMark != 0 {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			rules, e := netlink.RuleList(family)
			if e != nil {
				return nil, e
			}
			for _, r := range rules {
				if r.Table == int(o.RouteTable) || r.Priority == vpnPriority || r.Mark == o.PolicyMark {
					return nil, errors.New("VPN routing table, mark or priority already in use")
				}
			}
			existing, e := netlink.RouteListFiltered(family, &netlink.Route{Table: int(o.RouteTable)}, netlink.RT_FILTER_TABLE)
			if e != nil {
				return nil, e
			}
			if len(existing) != 0 {
				return nil, errors.New("VPN routing table not empty")
			}
		}
	}
	link, err := netlink.LinkByName(req.Name())
	if err != nil {
		return nil, err
	}
	if err = netlink.LinkSetMTU(link, int(mtu)); err != nil {
		return nil, err
	}
	cluster := n.Cluster()
	addresses := n.Addresses()
	for _, addr := range append([]netip.Addr{addresses.IPv4, addresses.IPv6}, n.LocalAnycastIPs()...) {
		ip := net.IP(addr.AsSlice())
		flags := unix.IFA_F_NOPREFIXROUTE
		if addr.Is6() {
			flags |= unix.IFA_F_NODAD
		}
		bits := addr.BitLen()
		if addr == addresses.IPv4 || addr == addresses.IPv6 {
			bits = cluster.Subnet(addr).Bits()
		}
		a := netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, addr.BitLen())}, Flags: flags}
		if err = netlink.AddrAdd(link, &a); err != nil {
			return nil, fmt.Errorf("assign %s: %w", addr, err)
		}
	}
	if err = netlink.LinkSetUp(link); err != nil {
		return nil, err
	}
	for _, p := range routes {
		dst := net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
		src := addresses.IPv4
		if p.Addr().Is6() {
			src = addresses.IPv6
		}
		r := netlink.Route{LinkIndex: link.Attrs().Index, Table: int(o.RouteTable), Dst: &dst, Src: src.AsSlice(), Scope: netlink.SCOPE_LINK}
		if err = netlink.RouteAdd(&r); err != nil {
			return nil, fmt.Errorf("install %s on %s: %w", p, req.Name(), err)
		}
	}
	if o.PolicyMark != 0 {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			rule := netlink.NewRule()
			rule.Family, rule.Priority, rule.Table = family, vpnPriority, int(o.RouteTable)
			rule.Invert, rule.Mark = true, o.PolicyMark
			if err = netlink.RuleAdd(rule); err != nil {
				return nil, fmt.Errorf("install VPN policy: %w", err)
			}
			f.rules = append(f.rules, rule)
		}
	}
	return &nativeLink{ReadWriteCloser: f, index: link.Attrs().Index}, nil
}

const vpnPriority = 11000

type linuxDevice struct {
	*os.File
	rules []*netlink.Rule
}

func (f *linuxDevice) Close() error {
	var err error
	for _, rule := range f.rules {
		err = errors.Join(err, netlink.RuleDel(rule))
	}
	return errors.Join(err, f.File.Close())
}

// ValidateRoutes checks interface naming and Linux routing table constraints offline.
func (o Options) ValidateRoutes(prefixes []netip.Prefix) error {
	if len(o.Name) > 15 || strings.ContainsAny(o.Name, "/:% \t\n\x00") || o.Name == "." || o.Name == ".." {
		return fmt.Errorf("invalid TUN name %q", o.Name)
	}
	if o.PolicyMark != 0 && (o.RouteTable == 0 || o.RouteTable == 254) {
		return errors.New("VPN policy requires a dedicated routing table")
	}
	if o.RouteTable == 255 || o.RouteTable == 253 {
		return errors.New("reserved routing table")
	}
	for _, prefix := range prefixes {
		if prefix.Bits() == 0 && (o.RouteTable == 0 || o.RouteTable == 254) {
			return errors.New("a default route requires an independent routing table")
		}
	}
	return nil
}
