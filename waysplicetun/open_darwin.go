//go:build !ios

package waysplicetun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// ValidateRoutes checks settings for an automatically allocated utun interface.
func (o Options) ValidateRoutes(_ []netip.Prefix) error {
	if o.RouteTable != 0 || o.PolicyMark != 0 {
		return errors.New("routing tables and policy marks require Linux")
	}
	if o.Name != "" {
		return errors.New("macOS assigns the utun name automatically")
	}
	return nil
}

func openSocket(domain, kind, protocol int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(domain, kind, protocol)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

func (Options) openNative(n *waysplice.Node, mtu uint32, routes []netip.Prefix) (_ *nativeLink, result error) {
	const (
		sysprotoControl = 2
		utunOptIfname   = 2
	)
	fd, err := openSocket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, err
	}
	closeDevice := func() error { return unix.Close(fd) }
	defer func() {
		if result != nil {
			result = errors.Join(result, ipdevice.WrapCleanupError(closeDevice()))
		}
	}()
	var ctl unix.CtlInfo
	copy(ctl.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &ctl); err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ctl.Id}); err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	closeDevice = file.Close
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	link, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	ifconfig := func(args ...string) error {
		out, err := exec.Command("/sbin/ifconfig", append([]string{name}, args...)...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("configure %s: %w: %s", name, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := ifconfig("mtu", strconv.Itoa(int(mtu)), "up"); err != nil {
		return nil, err
	}
	ips := n.Addresses()
	local := append([]netip.Addr{ips.IPv4, ips.IPv6}, n.LocalAnycastIPs()...)
	for _, ip := range local {
		if ip.Is4() {
			err = ifconfig("inet", ip.String()+"/32", ip.String(), "alias")
		} else {
			err = ifconfig("inet6", ip.String()+"/128", "alias")
		}
		if err != nil {
			return nil, err
		}
	}
	if err := installRoutes(link, utunRoutes(routes, local)); err != nil {
		return nil, err
	}
	return &nativeLink{ReadWriteCloser: &utun{File: file, raw: raw}, index: link.Index}, nil
}

// Add interface routes only. Closing the control socket detaches utun and
// removes its routes, including partial setup, without touching other links.
func installRoutes(link *net.Interface, prefixes []netip.Prefix) error {
	fd, err := openSocket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	gateway := &route.LinkAddr{Index: link.Index, Name: link.Name}
	for i, prefix := range prefixes {
		mask := net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())
		var dst, netmask route.Addr
		if prefix.Addr().Is4() {
			dst = &route.Inet4Addr{IP: prefix.Addr().As4()}
			netmask = &route.Inet4Addr{IP: [4]byte(mask)}
		} else {
			dst = &route.Inet6Addr{IP: prefix.Addr().As16()}
			netmask = &route.Inet6Addr{IP: [16]byte(mask)}
		}
		msg := route.RouteMessage{
			Type: unix.RTM_ADD, Flags: unix.RTF_UP | unix.RTF_STATIC, ID: uintptr(os.Getpid()), Seq: i + 1,
			Addrs: []route.Addr{unix.RTAX_DST: dst, unix.RTAX_GATEWAY: gateway, unix.RTAX_NETMASK: netmask},
		}
		if prefix.IsSingleIP() {
			msg.Flags |= unix.RTF_HOST
			msg.Addrs[unix.RTAX_NETMASK] = nil
		}
		b, err := msg.Marshal()
		if err != nil {
			return err
		}
		if _, err := unix.Write(fd, b); err != nil {
			return fmt.Errorf("install %s on %s: %w", prefix, link.Name, err)
		}
	}
	return nil
}

// Keep the physical defaults in place for interface-bound transport sockets.
func utunRoutes(prefixes []netip.Prefix, local []netip.Addr) []netip.Prefix {
	seen := make(map[netip.Prefix]bool)
	for _, addr := range local {
		seen[netip.PrefixFrom(addr, addr.BitLen())] = true
	}
	out := make([]netip.Prefix, 0, len(prefixes)+2)
	add := func(p netip.Prefix) {
		if !seen[p] {
			out = append(out, p)
			seen[p] = true
		}
	}
	for _, prefix := range prefixes {
		if prefix.Bits() != 0 {
			add(prefix)
			continue
		}
		high := netip.AddrFrom4([4]byte{128})
		if prefix.Addr().Is6() {
			high = netip.AddrFrom16([16]byte{128})
		}
		add(netip.PrefixFrom(prefix.Addr(), 1))
		add(netip.PrefixFrom(high, 1))
	}
	return out
}

type utun struct {
	*os.File
	raw syscall.RawConn
}

// utun prefixes each datagram with the address family in network byte order.
const utunHeaderSize = 4

func (d *utun) Read(packet []byte) (int, error) {
	// One extra byte detects truncated datagrams without copying the payload.
	var header [utunHeaderSize + 1]byte
	var n int
	var err error
	if pollErr := d.raw.Read(func(fd uintptr) bool {
		for {
			n, err = unix.Readv(int(fd), [][]byte{header[:utunHeaderSize], packet, header[utunHeaderSize:]})
			if err != unix.EINTR {
				return err != unix.EAGAIN
			}
		}
	}); pollErr != nil {
		return 0, pollErr
	}
	if err != nil {
		return 0, err
	}
	n -= utunHeaderSize
	if n <= 0 || n > len(packet) {
		return 0, io.ErrShortBuffer
	}
	return n, nil
}

func (d *utun) Write(packet []byte) (int, error) {
	if len(packet) == 0 {
		return 0, io.ErrShortBuffer
	}
	var header [utunHeaderSize]byte
	switch packet[0] >> 4 {
	case 4:
		binary.BigEndian.PutUint32(header[:], unix.AF_INET)
	case 6:
		binary.BigEndian.PutUint32(header[:], unix.AF_INET6)
	default:
		return 0, unix.EAFNOSUPPORT
	}
	var n int
	var err error
	if pollErr := d.raw.Write(func(fd uintptr) bool {
		for {
			n, err = unix.Writev(int(fd), [][]byte{header[:], packet})
			if err != unix.EINTR {
				return err != unix.EAGAIN
			}
		}
	}); pollErr != nil {
		return 0, pollErr
	}
	if err != nil {
		return 0, err
	}
	if n != len(packet)+len(header) {
		return 0, io.ErrShortWrite
	}
	return len(packet), nil
}
