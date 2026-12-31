package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/cmd/internal/cli"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"github.com/stretchr/testify/require"
)

func executeCLI(ctx context.Context, args []string, diagnostics io.Writer) error {
	cmd := cli.New("test")
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(diagnostics)
	return cmd.ExecuteContext(ctx)
}

func cliExecutable(t *testing.T) (string, []string) {
	t.Helper()
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		// Isolate the default socket and stay within the macOS path limit.
		t.Setenv("GOTMPDIR", "/tmp")
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), "run"))
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	path := exe
	if runtime.GOOS != "windows" {
		// The Bash walkthrough invokes the same executable by name.
		path = filepath.Join(dir, "waysplice")
		require.NoError(t, os.Symlink(exe, path))
	}
	env := append(os.Environ(), "WAYSPLICE_INTERNAL_TEST_CLI=1", "GORACE=atexit_sleep_ms=0", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return path, env
}

// startCLINode captures process diagnostics without blocking the child on a pipe.
func startCLINode(t *testing.T, exe string, env []string, config string, extra ...string) func() string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "node.log")
	log, err := os.Create(logPath)
	require.NoError(t, err)
	cmd := exec.Command(exe, append([]string{"run", "--config", config}, extra...)...)
	cmd.Env, cmd.Stderr = env, log
	if err := cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	output := func() string {
		data, _ := os.ReadFile(logPath)
		// Ignore a partially written line until the next poll.
		return string(data[:bytes.LastIndexByte(data, '\n')+1])
	}
	t.Cleanup(func() {
		if runtime.GOOS == "windows" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		} else {
			_ = cmd.Process.Signal(os.Interrupt)
			timeout := time.AfterFunc(5*time.Second, func() { _ = cmd.Process.Kill() })
			err := cmd.Wait()
			timeout.Stop()
			if err != nil {
				t.Errorf("CLI shutdown: %v", err)
			}
		}
		if t.Failed() {
			t.Log(output())
		}
	})
	require.NoError(t, log.Close())
	return output
}

func TestMain(m *testing.M) {
	if os.Getenv("WAYSPLICE_INTERNAL_TEST_CLI") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// Both command processes know only the hub. The first UDP request must survive
// discovery, and two TCP proxies must preserve EOF while the target writes a reply.
func TestRunProcesses(t *testing.T) {
	management := runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	a, b, h := demo.NewHost(1), demo.NewHost(2), demo.NewHost(3)
	a.TopologyRead = true
	b.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
	opts, err := demo.NodeOptions(a, b, h)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	hubListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	opts[2].Transport.TCP4 = hubListener
	opts[2].Topology.Automatic = true
	opts[2].Topology.Members = opts[2].Topology.Members[2:]
	hub, err := waysplice.New(ctx, opts[2])
	require.NoError(t, err)
	defer hub.Close()
	require.NoError(t, hub.Start())
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcp.Close()
	go func() {
		var buf [64]byte
		n, from, e := udp.ReadFrom(buf[:])
		if e == nil {
			_, _ = udp.WriteTo(buf[:n], from)
		}
	}()
	go func() {
		c, e := tcp.Accept()
		if e == nil {
			defer c.Close()
			msg, e := io.ReadAll(c)
			if e == nil {
				_, _ = c.Write(msg)
			}
		}
	}()
	exe, env := cliExecutable(t)
	var tcpAddr, udpAddr string
	for i, forward := range []string{
		"  - {direction: host_to_mesh, protocol: udp, listen: '127.0.0.1:0', target: '[fd13::2]:8053'}\n  - {direction: host_to_mesh, protocol: tcp, listen: '127.0.0.1:0', target: '10.13.0.200:8443'}",
		fmt.Sprintf("  - {direction: mesh_to_host, protocol: udp, listen: ':8053', target: '%s'}\n  - {direction: mesh_to_host, protocol: tcp, listen: '10.13.0.200:8443', target: '%s'}", udp.LocalAddr(), tcp.Addr()),
	} {
		dir := t.TempDir()
		require.NoError(t, demo.WriteCredentials(dir, opts[i].Auth))
		path := filepath.Join(dir, "node.yml")
		config := fmt.Sprintf("static_peers:\n  - tcp://%s\ntransport:\n  listen: {tcp: ['127.0.0.1:0']}\nforwards:\n%s\n", hubListener.Addr(), forward)
		config += "path_policy:\n  peers:\n    fd13::3: direct-only\n"
		if i == 1 {
			config += `anycast_ips: [10.13.0.200]
firewall:
  inbound:
    - {proto: udp, port: 8053, peer: any}
    - {proto: tcp, port: 8443, peer: any}
`
		}
		var socketArgs []string
		client := localapi.Client{}
		if management && i == 1 {
			config += "management: false\n"
			client.SocketPath = filepath.Join(dir, "run", "waysplice.sock")
			socketArgs = []string{"--socket", client.SocketPath}
		}
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
		output := startCLINode(t, exe, env, path, socketArgs...)
		if management {
			require.Eventually(t, func() bool {
				s, err := client.Status(ctx)
				return err == nil && s.Node.Ready && s.DirectNeighbors == 1
			}, 6*time.Second, 10*time.Millisecond)
			for _, drain := range []bool{true, false} {
				status, err := client.SetRelayDraining(ctx, drain)
				require.NoError(t, err)
				require.Equal(t, drain, status.Draining)
			}
			report, err := client.Reload(ctx)
			require.NoError(t, err)
			require.Empty(t, report.Failed)
			require.Contains(t, report.Unchanged, "credentials")
			diagnose := func(args ...string) []byte {
				t.Helper()
				query := exec.CommandContext(ctx, exe, append(args, socketArgs...)...)
				query.Env = env
				out, err := query.Output()
				require.NoError(t, err)
				return out
			}
			queryJSON := func(result any, args ...string) {
				t.Helper()
				require.NoError(t, json.Unmarshal(diagnose(append(args, "--json")...), result))
			}
			var view localapi.Snapshot
			queryJSON(&view, "status")
			require.Equal(t, opts[i].Topology.Members[i].ID, view.Node.Peer)
			require.Equal(t, i == 0, view.Node.TopologyRead)
			if i == 0 {
				var snapshot waysplice.TopologySnapshot
				queryJSON(&snapshot, "topology")
				require.Equal(t, a.ID, snapshot.Observer)
				require.Len(t, snapshot.Reports, 2)
				require.False(t, snapshot.Partial)
				text := string(diagnose("topology"))
				require.Contains(t, text, "Observer "+a.ID.String())
				require.Contains(t, text, h.IPv4.String())
				require.Contains(t, text, "primary")
				dot := string(diagnose("topology", "--dot"))
				require.Contains(t, dot, "digraph topology {")
				require.Contains(t, dot, fmt.Sprintf(`"%s" -> "%s"`, a.ID, h.ID))
				require.Contains(t, dot, fmt.Sprintf(`"%s" -> "%s"`, h.ID, a.ID))
			} else {
				_, err := client.QueryTopology(ctx)
				require.ErrorIs(t, err, waysplice.ErrTopologyDenied)
				require.ErrorContains(t, err, "403 Forbidden")
			}

			var dest localapi.Destination
			queryJSON(&dest, "lookup", h.IPv4.String())
			require.Equal(t, &h.ID, dest.Owner)
			require.Equal(t, &localapi.PathPolicy{Configured: "direct-only", Effective: "direct-only"}, dest.PathPolicy)
			require.NotNil(t, dest.Path)
			require.Equal(t, "tcp", dest.Path.Transport)

			var preferred []waysplice.PathStatus
			queryJSON(&preferred, "paths")
			require.Len(t, preferred, 1)
			require.True(t, preferred[0].Active)
			require.Equal(t, h.ID, preferred[0].Peer)
			require.Equal(t, hubListener.Addr().String(), preferred[0].Endpoint.String())

			var routes localapi.Routes
			queryJSON(&routes, "routes")
			require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}, routes.Members)
			if i == 1 {
				require.Equal(t, b.AnycastIPs, routes.Anycast)
				vip, err := client.Lookup(ctx, b.AnycastIPs[0])
				require.NoError(t, err)
				require.Equal(t, []waysplice.PeerID{b.ID}, vip.Candidates)
				require.Len(t, vip.Observations, 1)
				require.Equal(t, "local", vip.Observations[0].RouteState)
			}
			if i == 0 {
				require.Len(t, view.Forwards, 2)
				for _, f := range view.Forwards {
					require.Equal(t, "host_to_mesh", f.Direction)
					require.Equal(t, netip.MustParseAddr("127.0.0.1"), f.Listen.Addr())
					require.NotZero(t, f.Listen.Port())
					switch f.Protocol {
					case "tcp":
						require.Equal(t, "10.13.0.200:8443", f.Target.String())
						tcpAddr = f.Listen.String()
					case "udp":
						require.Equal(t, "[fd13::2]:8053", f.Target.String())
						udpAddr = f.Listen.String()
					}
				}
			} else {
				var mesh []string
				for _, f := range view.Forwards {
					require.Equal(t, "mesh_to_host", f.Direction)
					mesh = append(mesh, fmt.Sprintf("%s %s -> %s", f.Protocol, f.Listen, f.Target))
				}
				require.ElementsMatch(t, []string{
					"udp 10.13.0.2:8053 -> " + udp.LocalAddr().String(),
					"udp [fd13::2]:8053 -> " + udp.LocalAddr().String(), "tcp 10.13.0.200:8443 -> " + tcp.Addr().String(),
				}, mesh)
			}
		} else {
			// On platforms without local management, wait for the hub connection in stderr.
			require.Eventually(t, func() bool {
				log := output()
				return strings.Contains(log, "ready ") && strings.Contains(log, "connected "+h.ID.String()+" at ")
			}, 6*time.Second, 10*time.Millisecond)
			if i == 0 {
				for line := range strings.SplitSeq(output(), "\n") {
					fields := strings.Fields(line)
					if len(fields) >= 3 && fields[0] == "forward" {
						switch fields[1] {
						case "tcp":
							tcpAddr = fields[2]
						case "udp":
							udpAddr = fields[2]
						}
					}
				}
			}
		}
	}
	require.Eventually(t, func() bool {
		_, aliceReady := hub.PreferredPath(a.ID)
		_, bobReady := hub.PreferredPath(b.ID)
		return aliceReady && bobReady
	}, 4*time.Second, 5*time.Millisecond)
	for _, trial := range []struct{ network, address string }{{"udp", udpAddr}, {"tcp", tcpAddr}} {
		c, err := net.DialTimeout(trial.network, trial.address, 3*time.Second)
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.SetDeadline(time.Now().Add(6*time.Second)))
		msg := []byte("a single request")
		_, err = c.Write(msg)
		require.NoError(t, err)
		if half, ok := c.(*net.TCPConn); ok {
			require.NoError(t, half.CloseWrite())
		}
		reply := make([]byte, len(msg))
		_, err = io.ReadFull(c, reply)
		require.NoError(t, err)
		require.Equal(t, msg, reply)
	}
}

func TestRunCheckConfiguration(t *testing.T) {
	dir := t.TempDir()
	host := demo.NewHost(1)
	opts, err := demo.NodeOptions(host)
	require.NoError(t, err)
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	path := filepath.Join(dir, "node.yml")
	minimal, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "minimal.yml"))
	require.NoError(t, err)
	// A dry run validates the configuration even when the requested port is busy.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	config := fmt.Appendf(minimal, "\ntransport: {listen: {tcp: ['%s']}}\n", listener.Addr())
	require.NoError(t, os.WriteFile(path, config, 0o600))
	require.NoError(t, executeCLI(t.Context(), []string{"run", "--check", "--config", path}, io.Discard))
	_, err = os.Stat(filepath.Join(dir, ".waysplice"))
	require.ErrorIs(t, err, os.ErrNotExist, "offline validation must leave deployment files untouched")

	for _, invalid := range []string{"\nunknown_field: true\n", "\n---\nmanagement: true\n"} {
		require.NoError(t, os.WriteFile(path, append(minimal, invalid...), 0o600))
		require.ErrorContains(t, executeCLI(t.Context(), []string{"run", "--check", "--config", path}, io.Discard), path)
	}

	foreign, _, err := demo.NewIssuers()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pki", "root.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.Chain[0].Raw}), 0o600))
	require.NoError(t, os.WriteFile(path, minimal, 0o600))
	require.ErrorContains(t, executeCLI(t.Context(), []string{"run", "--check", "--config", path}, io.Discard), "cluster CA signature")
}

func TestRunEncryptedKey(t *testing.T) {
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "pki"), 0o700))
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	key, err := pki.ParseKeyPEM(files["pki/node.key"], "")
	require.NoError(t, err)
	encrypted, err := pki.EncodeKeyPEM(key, "node secret")
	require.NoError(t, err)
	files["pki/node.key"] = encrypted
	for name, data := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	p := service.Profile{
		Config: []byte("interface: {mode: netstack}"), Root: files["pki/root.pem"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"], Key: encrypted,
	}
	data, err := p.ExportYAML()
	require.NoError(t, err)
	secret := filepath.Join(dir, "pass")
	require.NoError(t, os.WriteFile(secret, []byte("node secret\n"), 0o600))
	for name, content := range map[string][]byte{"node.yml": p.Config, "portable.yml": data} {
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, content, 0o600))
		run := func(stdin string, flags ...string) error {
			c := cli.New("test")
			c.SetIn(strings.NewReader(stdin))
			c.SetErr(io.Discard)
			c.SetOut(io.Discard)
			c.SetArgs(append([]string{"run", "--check", "-c", file}, flags...))
			return c.ExecuteContext(t.Context())
		}
		require.ErrorContains(t, run(""), "--password-stdin")
		require.Error(t, run("invalid", "--password-stdin"))
		require.NoError(t, run("node secret\n", "--password-stdin"))
		require.NoError(t, run("", "--password-file", secret))
	}
}

func TestExportConfig(t *testing.T) {
	ctx := t.Context()
	opts, err := demo.NodeOptions(demo.NewHost(2))
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, demo.WriteCredentials(dir, opts[0].Auth))
	files, err := demo.CredentialFiles(opts[0].Auth)
	require.NoError(t, err)
	config := filepath.Join(dir, "mixed.yml")
	key := filepath.Join(dir, "pki", "node.key")
	require.NoError(t, os.Remove(key))
	root := strings.ReplaceAll(strings.TrimSpace(string(files["pki/root.pem"])), "\n", "\n    ")
	source := "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}\npki:\n  root_ca: |-\n    " + root + "\n  cert: pki/node.pem\n"
	require.NoError(t, os.WriteFile(config, []byte(source), 0o600))
	write := func(name string, flags ...string) []byte {
		t.Helper()
		dst := filepath.Join(t.TempDir(), name)
		args := append([]string{"config", "export", "-c", config, "--out", dst}, flags...)
		require.NoError(t, executeCLI(ctx, args, io.Discard))
		require.ErrorIs(t, executeCLI(ctx, args, io.Discard), os.ErrExist)
		data, err := os.ReadFile(dst)
		require.NoError(t, err)
		if len(flags) > 0 {
			require.NoError(t, executeCLI(ctx, []string{"run", "--check", "-c", dst, "--password", "test"}, io.Discard))
		}
		return data
	}
	signed := write("signed.yml")
	public, err := service.ReadProfile(bytes.NewReader(signed))
	require.NoError(t, err)
	require.Empty(t, public.Key)
	require.Equal(t, files["pki/root.pem"], public.Root)
	require.Equal(t, files["pki/node.pem"], public.Node)
	require.Equal(t, files["pki/grant.pem"], public.Grant)
	private, err := pki.ParseKeyPEM(files["pki/node.key"], "")
	require.NoError(t, err)
	encrypted, err := pki.EncodeKeyPEM(private, "test")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(key, encrypted, 0o600))
	full := write("portable.yaml", "--include-key")
	portable, err := service.ReadProfile(bytes.NewReader(full))
	require.NoError(t, err)
	require.Equal(t, encrypted, portable.Key)
	require.Equal(t, public.Config, portable.Config)
	require.NoError(t, os.WriteFile(config, full, 0o600))
	require.Equal(t, signed, write("public.yml"))
}
