// Package ipdevice bridges packet-oriented host devices to a node.
package ipdevice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"gopkg.d7z.net/waysplice"
)

var ErrCleanup = errors.New("device cleanup failed")

// WrapCleanupError preserves the original error while distinguishing it from a
// concurrent cancellation or recoverable transport failure.
func WrapCleanupError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrCleanup, err)
}

// Device attaches a datagram device to the exclusive IP port of a node.
type Device struct {
	file     io.ReadWriteCloser
	port     *waysplice.IPPort
	once     sync.Once
	closeErr error
}

// Attach takes ownership of file on success. Closing file must interrupt reads and writes.
// onWriteError receives host delivery failures when the host treats them as fatal.
func Attach(node *waysplice.Node, file io.ReadWriteCloser, opts waysplice.IPPortOptions, onWriteError func(error)) (*Device, error) {
	opts.BorrowReceiveBuffer = true
	opts.Deliver = func(_ waysplice.PeerID, b []byte) {
		n, err := file.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		if err != nil && onWriteError != nil {
			onWriteError(err)
		}
	}
	port, err := node.OpenIPPort(opts)
	if err != nil {
		return nil, err
	}
	return &Device{file: file, port: port}, nil
}

// Run reads one IP datagram at a time until cancellation, Close or a device error.
func (d *Device) Run(ctx context.Context) error {
	closeDevice := func() { _ = d.Close() }
	stop := context.AfterFunc(ctx, closeDevice)
	defer stop()
	defer closeDevice()
	buf := make([]byte, waysplice.MaxIPPacketSize+1)
	for {
		n, err := d.file.Read(buf)
		if err == nil {
			err = d.port.WriteIP(waysplice.PeerID{}, buf[:n])
			if !errors.Is(err, waysplice.ErrPortClosed) && !errors.Is(err, waysplice.ErrNodeClosed) && !errors.Is(err, waysplice.ErrNodeNotStarted) {
				continue
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
}

// Close wakes pending I/O and releases the interface and attachment.
func (d *Device) Close() error {
	d.once.Do(func() {
		d.closeErr = WrapCleanupError(d.file.Close())
		d.port.Close()
	})
	return d.closeErr
}
