//go:build !android

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const resolveManager = "org.freedesktop.resolve1.Manager"

func resolved(ctx context.Context) dbus.BusObject {
	bus, err := dbus.SystemBus()
	if err != nil {
		return nil
	}
	const name = "org.freedesktop.resolve1"
	var running bool
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.NameHasOwner", 0, name).Store(&running); err != nil || !running {
		return nil
	}
	return bus.Object(name, "/org/freedesktop/resolve1")
}

func uplinkDNS(parent context.Context) ([]netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	var servers []netip.AddrPort
	add := func(ip netip.Addr) {
		ap := netip.AddrPortFrom(ip, 53)
		if (ip.IsGlobalUnicast() || ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() != "") && !slices.Contains(servers, ap) {
			servers = append(servers, ap)
		}
	}
	if manager := resolved(ctx); manager != nil {
		var value dbus.Variant
		if err := manager.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, resolveManager, "DNS").Store(&value); err != nil {
			return nil, err
		}
		var addresses []struct {
			Index, Family int32
			Address       []byte
		}
		if err := value.Store(&addresses); err != nil {
			return nil, err
		}
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		for _, s := range addresses {
			if s.Index != 0 && !slices.ContainsFunc(routes, func(r netlink.Route) bool {
				return r.LinkIndex == int(s.Index) && mainDefault(r)
			}) {
				continue
			}
			ip, ok := netip.AddrFromSlice(s.Address)
			if ok {
				if ip.Is6() && ip.IsLinkLocalUnicast() && s.Index > 0 {
					ip = ip.WithZone(strconv.Itoa(int(s.Index)))
				}
				add(ip)
			}
		}
		if len(servers) > 0 {
			return servers, nil
		}
	}
	data, err := os.ReadFile("/etc/resolv.conf")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if addr, e := netip.ParseAddr(fields[1]); e == nil {
				add(addr)
			}
		}
	}
	return servers, nil
}

func installDNS(parent context.Context, index int, dns profile.DNS) (func() error, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if manager := resolved(ctx); manager != nil {
		return installResolved(ctx, manager, int32(index), dns)
	}
	link, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, err
	}
	var path string
	for _, candidate := range []string{"/usr/sbin/resolvconf", "/sbin/resolvconf", "/usr/bin/resolvconf"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, i18n.Problem{Code: "error.dnsBackend"}
	}
	return installResolvconf(ctx, path, link.Name, dns)
}

func installResolved(ctx context.Context, manager dbus.BusObject, index int32, dns profile.DNS) (func() error, error) {
	type server struct {
		Family  int32
		Address []byte
	}
	type domain struct {
		Name      string
		RouteOnly bool
	}
	var servers []server
	for _, raw := range dns.Servers {
		ip := netip.MustParseAddr(raw)
		family := int32(unix.AF_INET)
		if ip.Is6() {
			family = unix.AF_INET6
		}
		servers = append(servers, server{family, ip.AsSlice()})
	}
	domains := []domain{{".", true}}
	for _, name := range dns.Search {
		domains = append(domains, domain{name, false})
	}
	undo := func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return manager.CallWithContext(cleanup, resolveManager+".RevertLink", 0, index).Err
	}
	for _, setting := range []struct {
		method string
		value  any
	}{
		{"SetLinkDNS", servers}, {"SetLinkDomains", domains}, {"SetLinkDefaultRoute", true},
	} {
		if err := manager.CallWithContext(ctx, resolveManager+"."+setting.method, 0, index, setting.value).Err; err != nil {
			return undo, fmt.Errorf("%s: %w", setting.method, err)
		}
	}
	return undo, nil
}

func installResolvconf(ctx context.Context, path, name string, dns profile.DNS) (func() error, error) {
	var config strings.Builder
	for _, ip := range dns.Servers {
		fmt.Fprintln(&config, "nameserver", ip)
	}
	if len(dns.Search) > 0 {
		fmt.Fprintln(&config, "search", strings.Join(dns.Search, " "))
	}
	undo := func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return exec.CommandContext(cleanup, path, "-d", name, "-f").Run()
	}
	cmd := exec.CommandContext(ctx, path, "-a", name, "-m", "0", "-x")
	cmd.Stdin = strings.NewReader(config.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return undo, fmt.Errorf("resolvconf: %w %s", err, strings.TrimSpace(string(out)))
	}
	return undo, nil
}
