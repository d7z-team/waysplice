// Package waysplicetun attaches a mesh node to a nonpersistent native layer 3 device.
package waysplicetun

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/internal/ipdevice"
)

// ConfigureLink installs host settings on a newly configured interface.
// The returned cleanup runs once before the device is released, including on failure.
type ConfigureLink func(index int, routes []netip.Prefix) (func() error, error)

type nativeLink struct {
	io.ReadWriteCloser
	index   int
	cleanup func() error
}

func (l *nativeLink) Close() error {
	if l.cleanup != nil {
		return errors.Join(l.cleanup(), l.ReadWriteCloser.Close())
	}
	return l.ReadWriteCloser.Close()
}

// Options describes a host interface and its downstream gateways.
type Options struct {
	// Name defaults to waysplice0 on Linux and Windows. Leave it empty on
	// macOS so the kernel can allocate a utun interface.
	Name      string
	Configure ConfigureLink
	MTU       uint32
	// RouteTable is a Linux routing table number. Zero uses the main table.
	RouteTable uint32
	// PolicyMark directs traffic with any other mark to RouteTable on Linux.
	PolicyMark      uint32
	Routes          waysplice.RouteTable
	ObserveTransmit func(waysplice.TransmitResult)
}

// Validate checks device settings without opening a TUN device.
func (o Options) Validate(n *waysplice.Node) error {
	_, _, err := o.validate(n)
	return err
}

func (o Options) validate(n *waysplice.Node) (uint32, []netip.Prefix, error) {
	mtu, err := n.LinkMTU(o.MTU)
	if err != nil {
		return 0, nil, err
	}
	routes := n.InterfacePrefixes(o.Routes)
	return mtu, routes, o.ValidateRoutes(routes)
}

// Open creates the native interface and attaches it to the node. Start the node before Run.
func Open(n *waysplice.Node, o Options) (_ *Device, result error) {
	mtu, routes, err := o.validate(n)
	if err != nil {
		return nil, err
	}
	link, err := o.openNative(n, mtu, routes)
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, ipdevice.WrapCleanupError(link.Close()))
		}
	}()
	if o.Configure != nil {
		link.cleanup, err = o.Configure(link.index, routes)
		if err != nil {
			return nil, err
		}
	}
	var resolve func(netip.Addr, []byte) (waysplice.PeerID, error)
	if o.Routes.Len() > 0 {
		resolve = o.Routes.ResolveNextHop
	}

	d, err := ipdevice.Attach(n, link, waysplice.IPPortOptions{
		CountRelayHops: true, ResolveNextHop: resolve, ObserveTransmit: o.ObserveTransmit,
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Device{device: d}, nil
}

// Device owns its nonpersistent interface, routes and node IP port.
type Device struct {
	device *ipdevice.Device
}

// Run transfers datagrams until cancellation, Close or a device error.
func (d *Device) Run(ctx context.Context) error { return d.device.Run(ctx) }

// Close releases the interface and wakes pending I/O. It returns the same
// cleanup result on every call, even if Run has already stopped.
func (d *Device) Close() error { return d.device.Close() }
