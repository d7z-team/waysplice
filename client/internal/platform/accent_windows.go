package platform

import (
	"context"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// WatchAccent reads the current user's DWM accent, stored as ABGR.
func WatchAccent(ctx context.Context, apply func(uint32)) {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\DWM`, registry.QUERY_VALUE|registry.NOTIFY)
	if err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = key.Close() })
	defer func() {
		if stop() {
			_ = key.Close()
		}
	}()
	for ctx.Err() == nil {
		var accent uint32
		if value, _, err := key.GetIntegerValue("AccentColor"); err == nil {
			c := uint32(value)
			accent = 0xff000000 | (c&0xff)<<16 | c&0xff00 | (c>>16)&0xff
		}
		apply(accent)
		if windows.RegNotifyChangeKeyValue(windows.Handle(key), false, windows.REG_NOTIFY_CHANGE_LAST_SET, 0, false) != nil {
			return
		}
	}
}
