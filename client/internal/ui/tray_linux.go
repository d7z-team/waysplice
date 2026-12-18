//go:build !android

package ui

import (
	"context"
	"time"

	"github.com/godbus/dbus/v5"
)

// Fyne exposes desktop.App even on desktops without a panel to restore hidden windows.
func trayAvailable() bool {
	bus, err := dbus.SessionBus()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	const watcher = "org.kde.StatusNotifierWatcher"
	obj := bus.Object(watcher, "/StatusNotifierWatcher")
	var registered dbus.Variant
	err = obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart,
		watcher, "IsStatusNotifierHostRegistered").Store(&registered)
	return err == nil && registered.Value() == true
}
