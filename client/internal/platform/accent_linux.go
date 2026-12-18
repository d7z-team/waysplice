//go:build !android

package platform

import (
	"context"
	"math"
	"time"

	"github.com/godbus/dbus/v5"
)

// WatchAccent follows the optional XDG appearance setting without blocking the UI.
func WatchAccent(ctx context.Context, apply func(uint32)) {
	const (
		portal     = "org.freedesktop.portal.Desktop"
		path       = "/org/freedesktop/portal/desktop"
		settings   = "org.freedesktop.portal.Settings"
		appearance = "org.freedesktop.appearance"
		key        = "accent-color"
	)
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	signals := make(chan *dbus.Signal, 4)
	conn.Signal(signals)
	if conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(portal), dbus.WithMatchObjectPath(path),
		dbus.WithMatchInterface(settings), dbus.WithMatchMember("SettingChanged"),
		dbus.WithMatchArg(0, appearance), dbus.WithMatchArg(1, key)) != nil {
		return
	}
	read, cancel := context.WithTimeout(ctx, 3*time.Second)
	var value dbus.Variant
	err = conn.Object(portal, path).CallWithContext(read, settings+".ReadOne", 0, appearance, key).Store(&value)
	cancel()
	if err == nil {
		apply(portalAccent(value))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case signal, ok := <-signals:
			if !ok {
				return
			}
			if signal.Name == settings+".SettingChanged" && len(signal.Body) == 3 && signal.Body[0] == appearance && signal.Body[1] == key {
				if next, ok := signal.Body[2].(dbus.Variant); ok {
					apply(portalAccent(next))
				}
			}
		}
	}
}

func portalAccent(value dbus.Variant) uint32 {
	var rgb struct{ R, G, B float64 }
	if value.Signature().String() != "(ddd)" || value.Store(&rgb) != nil {
		return 0
	}
	// The portal uses out-of-range components when there is no preference.
	argb := uint32(0xff)
	for _, v := range []float64{rgb.R, rgb.G, rgb.B} {
		if !(v >= 0 && v <= 1) {
			return 0
		}
		argb = argb<<8 | uint32(math.Round(v*255))
	}
	return argb
}
