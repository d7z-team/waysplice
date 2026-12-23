//go:build !ios

package platform

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"

	"github.com/stretchr/testify/require"
)

func TestMacControlPeer(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	exe, err = filepath.EvalSymlinks(exe)
	require.NoError(t, err)
	listener, cleanup, err := listen()
	require.NoError(t, err)
	defer cleanup()
	defer listener.Close()
	client, err := net.Dial("unix", listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := listener.Accept()
	require.NoError(t, err)
	defer server.Close()
	uid, pid := uint32(os.Geteuid()), os.Getpid()
	for _, conn := range []net.Conn{server, client} {
		require.True(t, matchMacPeer(conn, pid, uid, exe))
		require.False(t, matchMacPeer(conn, pid, uid+1, exe))
		require.False(t, matchMacPeer(conn, pid+1, uid, exe))
		require.False(t, matchMacPeer(conn, 0, uid, macHelper))
	}
}

func TestNativeMacVPN(t *testing.T) {
	if os.Getenv("WAYSPLICE_TEST_MACOS") != "1" {
		t.Skip("requires an isolated macOS runner with administrator privileges")
	}
	p := testProfile(t)
	p.Config = []byte("transport: {listen: {automatic: true}}")
	// DNS validation runs after route installation. A failed setup must
	// release those routes before the next connection can use them.
	bad := host{mode: service.ModeVPN}
	defer func() { require.NoError(t, bad.stop()) }()
	invalid := profile.DNS{Servers: []string{"192.0.2.1"}}
	_, err := bad.handleRequest(t.Context(), Request{Profile: p, DNS: &invalid})
	require.ErrorIs(t, err, i18n.Problem{Code: "error.dnsRoute", Value: invalid.Servers[0]})

	ui, helper := net.Pipe()
	defer ui.Close()
	require.NoError(t, ui.SetDeadline(time.Now().Add(10*time.Second)))
	done := make(chan error, 1)
	go func() { done <- ServeVPN(t.Context(), helper) }()
	dns := profile.DNS{Servers: []string{"10.13.0.200"}, Search: []string{"waysplice.example"}}
	require.NoError(t, send(ui, Request{Profile: p, DNS: &dns}))
	var reply Result
	require.NoError(t, receive(ui, &reply))
	require.Nil(t, reply.Error)
	require.True(t, reply.Snapshot.Node.Ready)

	var name string
	for _, dest := range [][2]string{{"-inet", "10.13.0.1"}, {"-inet6", "fd13::1"}} {
		out, err := exec.Command("/sbin/route", "-n", "get", dest[0], dest[1]).CombinedOutput()
		require.NoError(t, err, string(out))
		_, suffix, ok := strings.Cut(string(out), "interface:")
		require.True(t, ok, string(out))
		fields := strings.Fields(suffix)
		require.NotEmpty(t, fields, string(out))
		if name == "" {
			name = fields[0]
			require.True(t, strings.HasPrefix(name, "utun"), name)
		}
		require.Equal(t, name, fields[0])
	}
	checkDNS := func(active bool) {
		t.Helper()
		require.Eventually(t, func() bool {
			out, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
			return err == nil && strings.Contains(string(out), dns.Servers[0]) == active &&
				strings.Contains(string(out), dns.Search[0]) == active
		}, 5*time.Second, 100*time.Millisecond)
	}
	checkDNS(true)
	require.NoError(t, ui.Close())
	require.NoError(t, <-done)
	checkDNS(false)
	require.Eventually(t, func() bool {
		_, err := net.InterfaceByName(name)
		return err != nil
	}, 5*time.Second, 100*time.Millisecond)
}
