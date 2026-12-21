//go:build !android

package service

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// Run only in an explicitly isolated network namespace with a real TUN device.
func TestNativeVPNPolicy(t *testing.T) {
	if os.Getenv("WAYSPLICE_TEST_NETNS") != "1" {
		t.Skip("requires a fresh network namespace")
	}
	ip := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		require.NoError(t, err, string(out))
		return string(out)
	}
	ip("link", "add", "uplink", "type", "dummy")
	ip("link", "set", "uplink", "up")
	ip("addr", "add", "192.0.2.2/24", "dev", "uplink")
	ip("route", "add", "default", "via", "192.0.2.1")
	p := testProfile(t, "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\nroutes: {accept: [{prefix: 0.0.0.0/0}, {prefix: '::/0'}]}\n")
	opts := Options{Profile: func() *Profile { return p }}
	ip("rule", "add", "priority", "11000", "lookup", "123")
	_, err := Start(t.Context(), "", opts)
	require.ErrorContains(t, err, "already in use")
	require.Contains(t, ip("rule"), "lookup 123")
	require.NotContains(t, ip("link", "show"), "waysplice0")
	ip("rule", "del", "priority", "11000", "lookup", "123")
	var cleanup atomic.Int32
	fail := true
	var cleanupErr error
	opts.ConfigureLink = func(index int, prefixes []netip.Prefix) (func() error, error) {
		undo := func() error {
			if _, err := net.InterfaceByIndex(index); err == nil {
				cleanup.Add(1)
			}
			return cleanupErr
		}
		if fail {
			return undo, errors.New("partial interface setup")
		}
		return undo, nil
	}
	cleanupErr = errors.New("link rollback failed")
	_, err = Start(t.Context(), "", opts)
	require.ErrorContains(t, err, "partial interface setup")
	require.ErrorIs(t, err, ErrDeviceCleanup)
	require.ErrorIs(t, err, cleanupErr)
	cleanupErr = nil
	require.EqualValues(t, 1, cleanup.Load())
	fail = false
	for i := range 2 {
		if i == 1 {
			cleanupErr = errors.New("link cleanup failed")
		}
		s, err := Start(t.Context(), "", opts)
		require.NoError(t, err)
		status, err := s.Status(t.Context(), netip.Addr{})
		require.NoError(t, err)
		require.Len(t, status.Exits, 2)
		require.Contains(t, ip("route", "get", "198.51.100.1"), "dev waysplice0")
		require.Contains(t, ip("-6", "route", "get", "2001:db8::1"), "dev waysplice0")
		require.Contains(t, ip("route", "get", "198.51.100.1", "mark", "0x5753"), "dev uplink")
		require.ErrorIs(t, s.Close(), cleanupErr)
		if cleanupErr != nil {
			require.ErrorIs(t, s.Wait(), ErrDeviceCleanup)
		}
		require.EqualValues(t, i+2, cleanup.Load())
		require.NotContains(t, ip("rule"), "31842")
		require.NotContains(t, ip("-6", "rule"), "31842")
		require.NotContains(t, ip("link", "show"), "waysplice0")
	}
}
