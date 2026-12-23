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
	if req.DNS != nil {
		check := func() {
			t.Helper()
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
		check()
		for _, args := range [][]string{{"link", "add", "uplink", "type", "dummy"}, {"link", "set", "uplink", "up"}, {"route", "add", "default", "dev", "uplink"}} {
			require.NoError(t, exec.Command("ip", args...).Run())
		}
		require.Eventually(t, func() bool {
			next, err := net.InterfaceByName("waysplice0")
			return err == nil && next.Index != link.Index
		}, 5*time.Second, 30*time.Millisecond)
		require.NoError(t, send(conn, Request{}))
		result = Result{}
		require.NoError(t, receive(conn, &result))
		require.True(t, result.Snapshot.Node.Ready, result.Error)
		check()
	}
	require.NoError(t, conn.Close())
	require.NoError(t, cmd.Wait())
	out, err := exec.Command("ip", "rule", "show").Output()
	require.NoError(t, err)
	require.NotContains(t, string(out), "31842")
	_, err = net.InterfaceByName("waysplice0")
	require.Error(t, err)
}
