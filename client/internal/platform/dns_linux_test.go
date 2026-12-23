//go:build !android

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.d7z.net/waysplice/client/internal/profile"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

type linkManager struct {
	dbus.BusObject
	fail  string
	calls []string
}

func (m *linkManager) CallWithContext(ctx context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
	name := strings.TrimPrefix(method, resolveManager+".")
	m.calls = append(m.calls, name+" "+dbus.SignatureOf(args...).String())
	if name == m.fail {
		return &dbus.Call{Err: errors.New("link changed")}
	}
	return &dbus.Call{Err: ctx.Err()}
}

func TestChaosDNSRollback(t *testing.T) {
	dns := profile.DNS{Servers: []string{"10.13.0.200", "fd13::3"}, Search: []string{"corp.example"}}
	want := []string{"SetLinkDNS ia(iay)", "SetLinkDomains ia(sb)", "SetLinkDefaultRoute ib"}
	for i, fail := range []string{"SetLinkDNS", "SetLinkDomains", "SetLinkDefaultRoute", ""} {
		manager := &linkManager{fail: fail}
		ctx, cancel := context.WithCancel(t.Context())
		undo, err := installResolved(ctx, manager, 17, dns)
		cancel()
		if fail != "" {
			require.ErrorContains(t, err, fail)
		} else {
			require.NoError(t, err)
		}
		require.NoError(t, undo())
		n := min(i+1, len(want))
		require.Equal(t, want[:n], manager.calls[:n])
		require.Equal(t, []string{"RevertLink i"}, manager.calls[n:])
	}
}

func TestResolvconfLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolvconf")
	require.NoError(t, os.WriteFile(path, []byte(`#!/bin/sh
set -eu
case "$*" in
 "-a waysplice0 -m 0 -x") cat > "$0.state";;
 "-d waysplice0 -f") rm "$0.state";;
 *) exit 1;;
esac
`), 0o700))
	dns := profile.DNS{Servers: []string{"10.13.0.200", "fd13::2"}, Search: []string{"corp.example", "lab.example"}}
	undo, err := installResolvconf(t.Context(), path, "waysplice0", dns)
	require.NoError(t, err)
	data, err := os.ReadFile(path + ".state")
	require.NoError(t, err)
	require.Equal(t, "nameserver 10.13.0.200\nnameserver fd13::2\nsearch corp.example lab.example\n", string(data))
	require.NoError(t, undo())
	require.NoFileExists(t, path+".state")
}
