//go:build !android

package platform

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/profile"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Run the actual helper in an isolated root namespace, after the Polkit boundary.
func TestNativeHelperDisconnect(t *testing.T) {
	if os.Getenv("WAYSPLICE_TEST_NETNS") != "1" {
		t.Skip("requires a fresh network namespace")
	}
	p := testProfile(t)
	l, cleanup, err := listen()
	require.NoError(t, err)
	defer cleanup()
	defer l.Close()
	require.NoError(t, l.(*net.UnixListener).SetDeadline(time.Now().Add(8*time.Second)))
	cmd := exec.CommandContext(t.Context(), os.Getenv("WAYSPLICE_TEST_HELPER"), l.Addr().String(), strconv.Itoa(os.Getpid()))
	cmd.Env = append(os.Environ(), "PKEXEC_UID="+strconv.Itoa(os.Getuid()))
	require.NoError(t, cmd.Start())
	conn, err := l.Accept()
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, matchUnixPeer(conn, cmd.Process.Pid, 0))
	require.NoError(t, conn.SetDeadline(time.Now().Add(8*time.Second)))
	req := Request{Profile: p}
	if os.Getenv("WAYSPLICE_TEST_RESOLVED") == "1" {
		dns := profile.DNS{Servers: []string{"10.13.0.200", "fd13::2"}, Search: []string{"corp.example"}}
		req.DNS = &dns
	}
	require.NoError(t, send(conn, req))
	var result Result
	require.NoError(t, receive(conn, &result))
	require.Empty(t, result.Error)
	require.True(t, result.Snapshot.Node.Ready)
	link, err := net.InterfaceByName("waysplice0")
	require.NoError(t, err)
	checkDNS := func() {
		t.Helper()
		if req.DNS != nil {
			for _, query := range []string{"dns", "domain", "default-route"} {
				out, err := exec.Command("resolvectl", query, "waysplice0").CombinedOutput()
				require.NoError(t, err, string(out))
				t.Log(string(out))
				switch query {
				case "dns":
					require.Contains(t, string(out), "10.13.0.200")
					require.Contains(t, string(out), "fd13::2")
				case "domain":
					require.Contains(t, string(out), "corp.example")
					require.Contains(t, string(out), "~.")
				case "default-route":
					require.Contains(t, string(out), "yes")
				}
			}
		}
	}
	checkDNS()
	instance := result.Snapshot.Node.Instance
	for _, args := range [][]string{
		{"link", "add", "uplink", "type", "dummy"},
		{"link", "set", "uplink", "up"},
		{"route", "add", "default", "dev", "uplink"},
		{"-6", "route", "add", "default", "dev", "uplink"},
	} {
		require.NoError(t, exec.Command("ip", args...).Run())
	}
	for _, op := range []string{"add", "del"} {
		const addr = "2001:db8:1::1"
		require.NoError(t, exec.Command("ip", "-6", "addr", op, addr+"/64", "dev", "uplink", "nodad").Run())
		require.EventuallyWithT(t, func(ct *assert.CollectT) {
			require.NoError(ct, send(conn, Request{}))
			var next Result
			require.NoError(ct, receive(conn, &next))
			require.True(ct, next.Snapshot.Node.Ready, next.Error)
			require.Equal(ct, instance, next.Snapshot.Node.Instance)
			if op == "add" {
				require.Len(ct, next.Snapshot.Advertised, 1)
				require.Equal(ct, addr, next.Snapshot.Advertised[0].Address.Addr().String())
			} else {
				require.Empty(ct, next.Snapshot.Advertised)
			}
		}, 3*time.Second, 50*time.Millisecond)
	}
	next, err := net.InterfaceByName("waysplice0")
	require.NoError(t, err)
	require.Equal(t, link.Index, next.Index)
	checkDNS()
	require.NoError(t, conn.Close())
	require.NoError(t, cmd.Wait())
	out, err := exec.Command("ip", "rule", "show").Output()
	require.NoError(t, err)
	require.NotContains(t, string(out), "31842")
	_, err = net.InterfaceByName("waysplice0")
	require.Error(t, err)
}
