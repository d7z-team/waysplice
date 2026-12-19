package waysplicetun

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ValidateRoutes checks the Windows adapter name and excludes Linux policy options.
func (o Options) ValidateRoutes(_ []netip.Prefix) error {
	if o.RouteTable != 0 || o.PolicyMark != 0 {
		return errors.New("routing tables and policy marks require Linux")
	}
	if len(utf16.Encode([]rune(o.Name))) > 128 || strings.TrimSpace(o.Name) != o.Name || strings.ContainsAny(o.Name, "\\/:*?\"<>|\x00\n\r") {
		return fmt.Errorf("invalid adapter name %q", o.Name)
	}
	return nil
}

func (o Options) openNative(n *waysplice.Node, mtu uint32, routes []netip.Prefix) (_ *nativeLink, result error) {
	name := cmp.Or(o.Name, "waysplice0")
	// A repeatable GUID keeps Windows from creating a new network profile on every reconnect.
	hash := sha256.Sum256([]byte("waysplice/" + n.Cluster().Network() + "/" + n.ID().String() + "/" + name))
	guid := windows.GUID{
		Data1: binary.LittleEndian.Uint32(hash[:]),
		Data2: binary.LittleEndian.Uint16(hash[4:]),
		Data3: binary.LittleEndian.Uint16(hash[6:])&0xfff | 0x5000,
	}
	copy(guid.Data4[:], hash[8:])
	guid.Data4[0] = guid.Data4[0]&0x3f | 0x80
	if wintun.Version() == "unknown" {
		return nil, errors.New("install the signed wintun.dll next to the executable")
	}
	adapter, err := wintun.CreateAdapter(name, "Waysplice", &guid)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter %s: %w", name, err)
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, ipdevice.WrapCleanupError(adapter.Close()))
		}
	}()
	luid := winipcfg.LUID(adapter.LUID())
	var index int
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, e := luid.IPInterface(family)
		if e != nil {
			return nil, e
		}
		index = int(row.InterfaceIndex)
		row.NLMTU = mtu
		row.SitePrefixLength = 0
		row.DadTransmits = 0
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		row.UseAutomaticMetric = false
		row.Metric = 1
		if e = row.Set(); e != nil {
			return nil, fmt.Errorf("configure adapter: %w", e)
		}
	}
	ips := n.Addresses()
	for i, ip := range append([]netip.Addr{ips.IPv4, ips.IPv6}, n.LocalAnycastIPs()...) {
		row := winipcfg.MibUnicastIPAddressRow{}
		row.Init()
		row.InterfaceLUID = luid
		row.DadState = winipcfg.DadStatePreferred
		row.PreferredLifetime, row.ValidLifetime = 0xffffffff, 0xffffffff
		row.OnLinkPrefixLength = uint8(ip.BitLen())
		row.SkipAsSource = i >= 2
		if err = row.Address.SetAddr(ip); err != nil {
			return nil, err
		}
		if err = row.Create(); err != nil {
			return nil, fmt.Errorf("assign %s: %w", ip, err)
		}
	}
	for _, prefix := range routes {
		next := netip.IPv4Unspecified()
		if prefix.Addr().Is6() {
			next = netip.IPv6Unspecified()
		}
		if prefix.Bits() == prefix.Addr().BitLen() && (prefix.Addr() == ips.IPv4 || prefix.Addr() == ips.IPv6) {
			continue
		}
		if err = luid.AddRoute(prefix, next, 0); err != nil {
			if _, e := luid.Route(prefix, next); e != nil {
				return nil, fmt.Errorf("install %s: %w", prefix, err)
			}
		}
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	session, err := adapter.StartSession(4 << 20)
	if err != nil {
		return nil, errors.Join(err, ipdevice.WrapCleanupError(windows.CloseHandle(stop)))
	}
	file := &windowsDevice{adapter: adapter, session: session, stop: stop, ready: session.ReadWaitEvent()}
	return &nativeLink{ReadWriteCloser: file, index: index}, nil
}

type windowsDevice struct {
	adapter     *wintun.Adapter
	session     wintun.Session
	stop, ready windows.Handle
	io          sync.RWMutex
	closed      atomic.Bool
}

func (d *windowsDevice) Read(buf []byte) (int, error) {
	d.io.RLock()
	defer d.io.RUnlock()
	for !d.closed.Load() {
		pkt, err := d.session.ReceivePacket()
		if err == nil {
			n := copy(buf, pkt)
			d.session.ReleaseReceivePacket(pkt)
			if n != len(pkt) {
				return 0, io.ErrShortBuffer
			}
			return n, nil
		}
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return 0, err
		}
		if _, err = windows.WaitForMultipleObjects([]windows.Handle{d.stop, d.ready}, false, windows.INFINITE); err != nil {
			return 0, err
		}
	}
	return 0, os.ErrClosed
}

func (d *windowsDevice) Write(buf []byte) (int, error) {
	d.io.RLock()
	defer d.io.RUnlock()
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	pkt, err := d.session.AllocateSendPacket(len(buf))
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		// Ring congestion drops a packet, not the entire VPN.
		return len(buf), nil
	}
	if err != nil {
		return 0, err
	}
	copy(pkt, buf)
	d.session.SendPacket(pkt)
	return len(buf), nil
}

func (d *windowsDevice) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	err := windows.SetEvent(d.stop)
	// Wait until all native packet buffers have been returned before ending the session.
	d.io.Lock()
	defer d.io.Unlock()
	d.session.End()
	return errors.Join(err, windows.CloseHandle(d.stop), d.adapter.Close())
}
