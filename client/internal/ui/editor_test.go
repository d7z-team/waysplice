package ui

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/firewall"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func editingClient(t *testing.T) *client {
	t.Helper()
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice")}
	r := profile.Record{ID: strings.Repeat("A", 26), Name: "Office", Profile: service.Profile{Mode: service.ModeVPN}}
	r.Info.Member.IPv4 = netip.MustParseAddr("10.13.0.2")
	r.Info.Member.IPv6 = netip.MustParseAddr("fd13::2")
	r.Info.Mode = service.ModeVPN
	r.Info.NodeExpires = time.Now().Add(time.Hour)
	r.Info.GrantExpires = r.Info.NodeExpires
	r.Info.Routes = []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24"), netip.MustParsePrefix("fd13::/64")}
	r.Base = r.Info
	c.window.Resize(fyne.NewSize(410, 700))
	c.records = []profile.Record{r}
	c.showHome()
	t.Cleanup(func() {
		if c.nav != nil && c.nav.cancelExpiry != nil {
			c.nav.cancelExpiry()
		}
	})
	return c
}

func TestDNSBatchAndInvalidModeSwitch(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	c.connectionSettings(rec)
	e := c.page
	inputs := controls[*formEntry](e.content)
	inputs[0].SetText("10.13.0.8，fd13:0::5 10.13.0.8\n192.0.2.1")
	inputs[0].OnSubmitted(inputs[0].Text)
	require.Contains(t, labelText(e.content), "fd13::5")
	mode := controls[*widget.RadioGroup](e.content)[0]
	mode.SetSelected(c.T("network.forward"))
	test.Tap(e.submit)
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
	mode.SetSelected("VPN")
	test.Tap(e.submit)
	require.Contains(t, e.message.Text, "192.0.2.1")
	require.Empty(t, c.records[0].DNS.Servers)
	test.Tap(button(t, e.content, c.T("dns.system")))
	require.False(t, e.dirty())
}

func tapIcon(t *testing.T, body fyne.CanvasObject, icon fyne.Resource, index int) {
	t.Helper()
	for _, b := range controls[*widget.Button](body) {
		if b.Icon != nil && b.Icon.Name() == icon.Name() {
			if index == 0 {
				test.Tap(b)
				return
			}
			index--
		}
	}
	t.Fatalf("missing action %s", icon.Name())
}

func TestDNSOrderAndPendingInput(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.DNS = profile.DNS{
		Servers: []string{"10.13.0.3", "fd13::4", "10.13.0.5"},
		Search:  []string{"one.example", "two.example"},
	}
	draft := rec
	body, validate := c.dnsFields(&draft, func() []netip.Prefix { return rec.Info.Routes }, func() {})
	c.edit("DNS", body)
	tapIcon(t, body, theme.MoveDownIcon(), 0)
	require.Equal(t, []string{"fd13::4", "10.13.0.3", "10.13.0.5"}, draft.DNS.Servers)
	require.Equal(t, profile.Reconnect, rec.ChangeTo(draft))
	tapIcon(t, body, theme.MoveUpIcon(), 0)
	require.False(t, rec.Edited(draft))
	tapIcon(t, body, theme.MoveDownIcon(), 2)
	require.Equal(t, []string{"two.example", "one.example"}, draft.DNS.Search)
	require.Equal(t, profile.Reconnect, rec.ChangeTo(draft))

	input := controls[*formEntry](body)[0]
	input.SetText("10.13.0.6，fd13:0::4")
	tapIcon(t, body, theme.MoveUpIcon(), 1)
	tapIcon(t, body, theme.DeleteIcon(), 0)
	require.Equal(t, "10.13.0.6，fd13:0::4", input.Text)
	tapIcon(t, body, theme.ContentAddIcon(), 0)
	require.NoError(t, validate())
	require.Equal(t, []string{"10.13.0.5", "fd13::4", "10.13.0.6"}, draft.DNS.Servers)
	require.Equal(t, []string{"10.13.0.3", "fd13::4", "10.13.0.5"}, rec.DNS.Servers)
	require.Equal(t, []string{"one.example", "two.example"}, rec.DNS.Search)
}

func TestInboundRuleAndUndo(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	var got firewall.Config
	rec.Base.Firewall.Inbound = []firewall.Rule{{Proto: "tcp", Port: "443", LocalCIDR: "any"}}
	c.editRule(rec, firewallSections(rec.Firewall())[0], 0, func(f firewall.Config) { got = f })
	e := c.page
	test.Tap(e.submit)
	require.Empty(t, got.Inbound)
	controls[*widget.Select](e.content)[1].SetSelectedIndex(1)
	fields := controls[*formEntry](e.content)
	fields[1].SetText("442")
	fields[3].SetText("Ops，007 Ops")
	test.Tap(e.submit)
	require.Empty(t, got.Inbound)
	fields[1].SetText("450")
	fields[4].SetText("fd13::5")
	test.Tap(e.submit)
	require.Equal(t, []firewall.Rule{{Proto: "tcp", Port: "443-450", CIDR: "fd13::5/128", LocalCIDR: "any", Groups: []string{"Ops", "007"}}}, got.Inbound)
	rec.Base.Firewall = got
	rec.Base.Firewall.Outbound = []firewall.Rule{{Proto: "icmp", Peer: "any"}}
	c.firewall(rec)
	e = c.page
	test.Tap(button(t, e.content, c.T("action.delete")))
	require.True(t, e.dirty())
	test.Tap(e.submit)
	dialog := c.window.Canvas().Overlays().Top().(*modal)
	require.Equal(t, c.T("firewall.denyIn"), dialog.scroll.Content.(*widget.Label).Text)
	test.Tap(dialog.cancel)
	test.Tap(e.undo)
	require.False(t, e.dirty())
	require.Len(t, rec.Firewall().Inbound, 1)
	require.Len(t, rec.Firewall().Outbound, 1)
}

func TestFirewallTemplateEdits(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Base.Firewall = firewall.Config{
		Outbound: []firewall.Rule{{Proto: "icmp", Peer: "any"}},
		Forward:  []firewall.Rule{{Direction: firewall.ForwardIn, Proto: "udp", Port: "53", Groups: []string{"Ops"}}},
	}
	var saved profile.Record
	parent := c.edit("Template", widget.NewLabel(""))
	parent.saveTemplate = func(next profile.Record) error { saved = next; return nil }
	c.firewall(rec)
	test.Tap(button(t, c.page.content, c.T("action.delete")))
	test.Tap(button(t, c.page.content, c.T("action.edit")))
	controls[*widget.Select](c.page.content)[0].SetSelected(c.T("firewall.toMesh"))
	test.Tap(c.page.submit)
	test.Tap(c.page.submit)
	test.Tap(c.window.Canvas().Overlays().Top().(*modal).submit)
	require.Equal(t, []firewall.Rule{}, saved.Firewall().Outbound)
	require.Equal(t, []firewall.Rule{{Direction: firewall.ForwardOut, Proto: "udp", Port: "53", Groups: []string{"Ops"}}}, saved.Firewall().Forward)
	require.Equal(t, firewall.ForwardIn, rec.Firewall().Forward[0].Direction)

	c.firewall(saved)
	test.Tap(controls[*widget.Check](c.page.content)[0])
	require.True(t, c.page.dirty())
	test.Tap(controls[*widget.Check](c.page.content)[0])
	require.False(t, c.page.dirty())
	test.Tap(button(t, c.page.content, c.T("firewall.defaults")))
	test.Tap(c.page.submit)
	test.Tap(c.window.Canvas().Overlays().Top().(*modal).submit)
	require.Equal(t, firewall.Config{}, saved.Firewall())
}

func TestFirewallResetOutbound(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Base.Firewall = firewall.Config{
		Outbound: []firewall.Rule{{Proto: "icmp", Peer: "any"}, {Proto: "icmp", Groups: []string{"Ops"}}},
		Forward:  []firewall.Rule{{Direction: firewall.ForwardIn, Proto: "icmp", Peer: "any"}},
	}
	var saved profile.Record
	parent := c.edit("Template", widget.NewLabel(""))
	parent.saveTemplate = func(next profile.Record) error { saved = next; return nil }
	c.firewall(rec)
	c.editRule(rec, firewallSections(rec.Firewall())[1], 1, func(f firewall.Config) { t.Fatal("accepted invalid peer") })
	peer := controls[*formEntry](c.page.content)[0]
	peer.SetText("invalid")
	test.Tap(c.page.submit)
	require.Contains(t, c.page.message.Text, "firewall.outbound[1]")
	peer.SetText("")
	test.Tap(c.page.cancel)

	test.Tap(controls[*widget.Check](c.page.content)[0])
	test.Tap(button(t, c.page.content, c.T("firewall.defaults")))
	test.Tap(controls[*widget.Check](c.page.content)[0])
	test.Tap(c.page.submit)
	test.Tap(c.window.Canvas().Overlays().Top().(*modal).submit)
	require.Equal(t, firewall.Config{Outbound: []firewall.Rule{}}, saved.Firewall())
}

func TestForwardDualStackAndConflict(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "mesh_to_host", Listen: "10.13.0.2:5000", Target: "127.0.0.1:8080", Protocol: "tcp"}}
	var got service.ForwardRule
	c.editForward(rec, -1, func(r service.ForwardRule) { got = r })
	e := c.page
	controls[*widget.Select](e.content)[0].SetSelectedIndex(1)
	controls[*widget.Select](e.content)[1].SetSelected(c.T("forward.dual"))
	automatic := controls[*widget.Check](e.content)[0]
	require.False(t, automatic.Checked)
	require.True(t, automatic.Disabled())
	inputs := controls[*formEntry](e.content)
	inputs[0].SetText("5000")
	inputs[1].SetText("[::1]:8000")
	test.Tap(e.submit)
	require.Empty(t, got.Listen)
	inputs[0].SetText("5001")
	test.Tap(e.submit)
	require.Equal(t, ":5001", got.Listen)
	require.Equal(t, "[::1]:8000", got.Target)
}

func TestForwardProxyProtocolSelection(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Profile.Forwards = []service.ForwardRule{{
		Direction: service.ForwardMeshToHost, Listen: "10.13.0.2:443", Target: "127.0.0.1:8443", Protocol: "tcp", ProxyProtocol: "v1",
	}}
	var got service.ForwardRule
	c.editForward(rec, 0, func(r service.ForwardRule) { got = r })
	page := c.page
	selects := controls[*widget.Select](page.content)
	direction, proxy := selects[0], selects[2]
	proto := controls[*widget.RadioGroup](page.content)[0]
	require.Equal(t, "v1", proxy.Selected)
	require.Contains(t, labelText(page.content), c.T("forward.proxyHint"))
	proxy.SetSelected("v2")
	require.True(t, page.dirty())
	proto.SetSelected("UDP")
	require.Equal(t, "v2", proxy.Selected)
	require.Equal(t, []string{c.T("label.off"), "v2"}, proxy.Options)
	proto.SetSelected("TCP")
	proxy.SetSelected("v1")
	proto.SetSelected("UDP")
	require.Equal(t, c.T("label.off"), proxy.Selected)
	proxy.SetSelected("v2")
	direction.SetSelectedIndex(0)
	direction.SetSelectedIndex(1)
	require.Equal(t, c.T("label.off"), proxy.Selected)
	proxy.SetSelected("v2")
	test.Tap(page.submit)
	require.Equal(t, "udp", got.Protocol)
	require.Equal(t, "v2", string(got.ProxyProtocol))
	require.Contains(t, labelText(c.forwardLabel(got)), "PROXY v2")
}

func TestRoutingEditsAndNavigation(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	c.records = append(c.records, profile.Record{ID: "other", Name: "Other"})
	c.editEntrypoints(rec)
	test.Tap(button(t, c.page.content, c.T("action.add")))
	fields := controls[*formEntry](c.page.content)
	fields[0].SetText("udp://[2001:db8::4]:12345")
	require.Equal(t, "12345", fields[1].Text)
	test.Tap(c.page.submit)
	require.True(t, c.page.dirty())
	c.switchTo("other")
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
	require.Equal(t, rec.ID, c.viewingID)
	require.True(t, c.page.dirty())
	test.Tap(c.page.cancel)
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.discard")))
	require.Empty(t, c.records[0].Entrypoints())
	route := waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	rec.Info.Routes = append(rec.Info.Routes, route.Prefix)
	rec.Info.Imports = waysplice.ImportedRoutes{route}
	rec.Base = rec.Info
	rec.DNS = profile.DNS{Servers: []string{"192.0.2.4"}}
	c.routes(rec, "Routes")
	test.Tap(button(t, c.page.content, c.T("action.delete")))
	require.Contains(t, c.page.message.Text, "192.0.2.4")
	test.Tap(c.page.undo)
	require.False(t, c.page.dirty())
}

func TestEditPathPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "{}"), nil)
		require.NoError(t, err)
		c := editingStoredNetwork(t, &rec)
		c.pathPolicy(rec)
		controls[*widget.Select](c.page.content)[0].SetSelected(c.T("label.direct-only"))
		require.True(t, c.page.dirty())
		test.Tap(button(t, c.page.content, c.T("action.restore", c.T("lookup.pathPolicy"))))
		require.False(t, c.page.dirty())

		want := waysplice.PathPolicy{Peers: map[netip.Addr]waysplice.PathMode{
			netip.MustParseAddr("10.13.0.3"): waysplice.PreferStatic,
			netip.MustParseAddr("fd13::4"):   waysplice.StaticOnly,
		}}
		for ip, mode := range want.Peers {
			test.Tap(button(t, c.page.content, c.T("action.add")))
			controls[*formEntry](c.page.content)[0].SetText(ip.String())
			selectors := controls[*widget.Select](c.page.content)
			selectors[len(selectors)-1].SetSelected(c.translateLabel(mode.String()))
			submitPage(t, c)
		}
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, want, saved[0].Paths())
	})
}

func TestDefaultRouteStatusWhileEditing(t *testing.T) {
	c := editingClient(t)
	rec := &c.records[0]
	prefix := netip.MustParsePrefix("0.0.0.0/0")
	rec.Info.Routes = append(rec.Info.Routes, prefix)
	rec.Info.Imports = waysplice.ImportedRoutes{{Prefix: prefix}}
	rec.Base = rec.Info
	c.activeID, c.cancel = rec.ID, func() {}
	c.showHome()
	u := platform.Update{State: platform.Waiting}
	u.Result.Snapshot.Node.Started = true
	u.Result.Snapshot.Exits = []waysplice.ExitStatus{{Prefix: prefix}}
	c.showState(u)
	require.Contains(t, labelText(c.window.Content()), c.T("hint.vpn"))
	n := len(c.subscribers)
	tapRow(t, c.window.Content(), c.T("network.routes"))
	e := c.page
	require.Contains(t, labelText(e.content), c.T("route.waiting"))
	test.Tap(button(t, e.content, c.T("action.delete")))
	require.Contains(t, labelText(e.content), c.T("scope.split"))
	u.Result.Snapshot.Exits = []waysplice.ExitStatus{{Prefix: prefix, Advertised: 1, Established: 1}}
	c.showState(u)
	require.Contains(t, labelText(e.content), c.T("route.established"))
	u.Result.Snapshot.Exits = []waysplice.ExitStatus{{Prefix: prefix, Advertised: 1}}
	c.showState(u)
	require.Contains(t, labelText(e.content), c.T("label.discovered"))
	c.showState(platform.Update{State: platform.Recovering})
	require.NotContains(t, labelText(e.content), c.T("route.current"))
	c.showState(u)
	require.Contains(t, labelText(e.content), c.T("label.discovered"))
	require.True(t, e.dirty())
	test.Tap(e.undo)
	require.Contains(t, labelText(e.content), c.T("scope.default", "IPv4"))
	require.False(t, e.dirty())
	test.Tap(e.cancel)
	require.Len(t, c.subscribers, n)
}

func editorDeployment(t *testing.T, auth waysplice.AuthOptions, config string) service.Profile {
	t.Helper()
	files, err := demo.CredentialFiles(auth)
	require.NoError(t, err)
	return service.Profile{
		Config: []byte(config), Root: files["pki/root.pem"], Key: files["pki/node.key"],
		Node: files["pki/node.pem"], Grant: files["pki/grant.pem"],
	}
}

func TestPolicyWriteFailure(t *testing.T) {
	for _, category := range []profile.Category{profile.Firewall, profile.Paths} {
		t.Run(string(category), func(t *testing.T) {
			c := editingClient(t)
			opts, err := demo.NodeOptions(demo.NewHost(2))
			require.NoError(t, err)
			c.records[0].Profile = editorDeployment(t, opts[0].Auth, "{}")
			c.records[0].Profile.Mode = service.ModeVPN
			c.records[0].Base.Firewall = firewall.Config{Inbound: []firewall.Rule{{Proto: "icmp", Peer: "any"}}}
			old := c.records[0]
			c.commands = make(chan platform.Command, 1)
			c.activeID = old.ID
			stopped := false
			c.cancel = func() { stopped = true }
			c.store = profile.Store{Dir: filepath.Join(t.TempDir(), "unwritable")}
			require.NoError(t, os.WriteFile(c.store.Dir, []byte("file"), 0o600))
			next := old
			if category == profile.Firewall {
				next.Profile.Firewall = &firewall.Config{}
				c.firewall(old)
				test.Tap(button(t, c.page.content, c.T("action.delete")))
			} else {
				next.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
				c.pathPolicy(old)
				controls[*widget.Select](c.page.content)[0].SetSelectedIndex(1)
			}
			receive := func(want profile.Record) platform.Command {
				t.Helper()
				select {
				case cmd := <-c.commands:
					if category == profile.Firewall {
						require.Equal(t, want.Firewall(), *cmd.Firewall)
					} else {
						require.Equal(t, want.Paths(), *cmd.Paths)
					}
					return cmd
				case <-time.After(3 * time.Second):
					t.Fatal("missing policy request")
					return platform.Command{}
				}
			}
			require.True(t, c.page.beginSave())
			c.applyAndSave(next)
			receive(next).Reply(platform.Result{}, nil)
			rollback := receive(old)
			if category == profile.Firewall {
				rollback.Reply(platform.Result{}, nil)
				require.False(t, stopped)
				require.False(t, c.page.submit.Disabled())
			} else {
				rollback.Reply(platform.Result{}, errors.New("uplink down"))
				require.True(t, stopped)
				require.Contains(t, c.page.message.Text, c.T("error.restore"))
				require.True(t, c.page.submit.Disabled())
				c.cancel, c.activeID = nil, ""
				c.showState(platform.Update{State: platform.Idle})
				require.False(t, c.page.submit.Disabled())
			}
			require.Contains(t, c.page.message.Text, "unwritable")
			require.False(t, c.busy)
			require.Equal(t, old, c.records[0])
		})
	}
}

func TestStoppedDiagnosticsRetainLastCounters(t *testing.T) {
	c := editingClient(t)
	r := c.records[0]
	c.activeID, c.history.networkID, c.cancel = r.ID, r.ID, func() {}
	u := platform.Update{State: platform.Online}
	defer c.syncTicker(false)
	u.Result.Snapshot.Node.Started, u.Result.Snapshot.Node.Ready = true, true
	u.Result.Snapshot.DirectPaths, u.Result.Snapshot.RelayPaths = 12, 3
	u.Result.Paths = []waysplice.PathStatus{
		{Transport: "udp", Active: true, AuthorizedUntil: time.Now().Add(time.Hour)},
		{Transport: "relay", AuthorizedUntil: time.Now().Add(time.Hour)},
		{Transport: "relay", Active: true, AuthorizedUntil: time.Now().Add(-time.Minute)},
	}
	u.Result.Snapshot.Relay.RejectedCapacity, u.Result.Snapshot.Relay.RejectedPeerLimit = 5, 2
	u.Result.Snapshot.Traffic.ReceivedBytes = 12345
	u.Result.Snapshot.Traffic.FirewallForward = 9
	u.Result.Snapshot.Traffic.PeerQueueDrops, u.Result.Snapshot.Traffic.DiscoveryQueueDrops = 7, 2
	u.Result.Snapshot.Node.LastError = "dial tcp 192.0.2.3:8443: timeout"
	u.Result.Snapshot.Node.ListenerErrors = map[string]string{"udp4": "bind 192.0.2.3:4242: address in use"}
	c.showState(u)
	require.Contains(t, labelText(c.window.Content()), c.T("paths.summary", 1, 0))
	u.Result.Snapshot.DirectPaths = 1
	c.showState(u)
	c.showState(platform.Update{State: platform.Recovering})
	c.cancel, c.activeID = nil, ""
	c.showState(platform.Update{State: platform.Idle})
	require.Contains(t, labelText(c.window.Content()), c.T("paths.none"))
	test.Tap(button(t, c.window.Content(), c.T("network.diagnostics")))
	require.Contains(t, labelText(c.page.content), c.T("paths.summary", 1, 3))
	copyLog := button(t, c.page.content, c.T("diagnostics.copy"))
	runWithFeedback(t, func() { test.Tap(copyLog) })
	log := c.app.Clipboard().Content()
	require.Contains(t, log, "received_bytes=12345")
	require.Contains(t, log, "firewall_forward=9")
	require.Contains(t, log, "peer_queue_drops=7 discovery_queue_drops=2")
	require.Contains(t, log, "direct_paths=1 relay_paths=3")
	require.Contains(t, log, "rejected_capacity=5 rejected_peer_limit=2")
	require.Contains(t, log, "snapshot=")
	require.Contains(t, log, "last_dial_failed=true")
	require.Contains(t, log, "listener_errors=1")
	require.NotContains(t, log, "192.0.2.3")

	c.history = sessionHistory{networkID: "other", failure: errors.New("startup failed")}
	c.showState(platform.Update{State: platform.Failed})
	c.app.Clipboard().SetContent("")
	runWithFeedback(t, func() { test.Tap(copyLog) })
	require.Equal(t, log, c.app.Clipboard().Content())
}

func TestDeploymentConflictKeepsBothSourcesUntilConfirmed(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Profile.Config = []byte("firewall: {outbound: []}")
	rec.Base.Firewall = firewall.Config{Outbound: []firewall.Rule{}}
	rec.Profile.Firewall = &firewall.Config{Inbound: []firewall.Rule{{Proto: "icmp", Peer: "any"}}}
	rec.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	c.records[0] = rec

	next := rec
	next.Profile.Config = []byte("{}")
	next.Base.Firewall = firewall.Config{}
	c.confirmImport(next, &rec, true)
	e := c.page
	test.Tap(e.submit)
	require.Equal(t, c.T("import.choose"), e.message.Text)
	choices := controls[*widget.Select](e.content)
	require.NotEmpty(t, choices)
	choices[0].SetSelected(c.T("settings.inherited"))
	test.Tap(e.submit)
	warning := c.window.Canvas().Overlays().Top().(*modal)
	require.Equal(t, c.T("firewall.denyIn"), warning.scroll.Content.(*widget.Label).Text)
	test.Tap(warning.cancel)
	test.Tap(e.cancel)
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.discard")))
	require.Equal(t, rec, c.records[0])
}

func TestConsecutiveSaveFeedback(t *testing.T) {
	for _, tt := range []struct {
		elapsed time.Duration
		visible bool
	}{{time.Second, true}, {2 * time.Second, false}} {
		synctest.Test(t, func(t *testing.T) {
			testApp(t)
			label, notify := newFeedback()
			notify("first")
			time.Sleep(time.Second)
			notify("second")
			time.Sleep(tt.elapsed)
			synctest.Wait()
			require.Equal(t, "second", label.Text)
			require.Equal(t, tt.visible, label.Visible())
		})
	}
}

func TestDetailsRefreshAfterNestedSave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.records[0].Info.GrantExpires = time.Now().Add(-time.Hour)
		c.showHome()
		require.Contains(t, labelText(c.nav.sidebar), c.T("label.expired"))
		original := c.records[0]
		c.history = sessionHistory{networkID: original.ID, failure: errors.New("certificate expired")}
		c.diagnostics(original)
		test.Tap(button(t, c.page.content, c.T("network.identity")))
		page := c.page
		saved := original
		saved.Info.GrantExpires = saved.Info.NodeExpires
		saved.Profile.Mode, saved.Info.Mode = service.ModeForward, service.ModeForward
		saved.Profile.Overrides.DenyPeers = []waysplice.PeerID{{1}}
		c.confirmImport(saved, &original, true)
		require.True(t, c.page.beginSave())
		c.recordSaved(saved)
		require.Same(t, page, c.page)
		require.Contains(t, labelText(c.nav.sidebar), c.T("network.forward"))
		require.NotContains(t, labelText(c.nav.sidebar), c.T("label.expired"))
		test.Tap(button(t, page.content, c.T("deny.title")))
		require.Contains(t, labelText(c.page.content), saved.Profile.Overrides.DenyPeers[0].String())
		c.popPages(page.parent)
		c.history.failure = errors.New("uplink unavailable")
		c.notify()
		require.False(t, button(t, c.page.content, c.T("action.retry")).Disabled())
		c.popPages(nil)
		require.Equal(t, saved, c.records[0])
	})
}

func TestReimportRestoresLocalChanges(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Profile.Config = []byte("{}")
	rec.Profile.PathPolicy = &waysplice.PathPolicy{Default: waysplice.DirectOnly}
	c.confirmImport(rec, &rec, true)
	e := c.page
	require.True(t, e.submit.Disabled())
	for _, accordion := range controls[*widget.Accordion](e.content) {
		if accordion.Items[0].Title == c.T("settings.local") {
			accordion.Open(0)
		}
	}
	choices := controls[*widget.Select](e.content)
	require.Len(t, choices, 1)
	choices[0].SetSelected(c.T("settings.inherited"))
	require.True(t, e.dirty())
	require.False(t, e.submit.Disabled())
	choices[0].SetSelected(c.T("settings.local"))
	require.False(t, e.dirty())
}

func editingStoredNetwork(t *testing.T, rec *profile.Record) *client {
	t.Helper()
	c := editingClient(t)
	c.store.Dir = t.TempDir()
	require.NoError(t, c.store.Save(rec))
	c.records = []profile.Record{*rec}
	c.selectNetwork(rec.ID)
	return c
}

func TestEditNodeYAMLKeepsLocalChoices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "{}"), nil)
		require.NoError(t, err)
		rec.DNS.Servers = []string{"10.13.0.3"}
		rec.Profile.Overrides.Relay = new(true)
		c := editingStoredNetwork(t, &rec)
		c.nodeConfig(rec)
		test.Tap(button(t, c.page.content, c.T("action.copy")))
		effective := c.app.Clipboard().Content()
		require.Contains(t, effective, "relay: true")
		require.NotContains(t, effective, "pki:")
		require.NotContains(t, effective, "PRIVATE KEY")
		test.Tap(button(t, c.page.content, c.T("ca.yml")))
		edit := c.page
		input := controls[*formEntry](edit.content)[0]
		require.Equal(t, "{}", input.Text)
		input.SetText("pki: {key: key.pem}")
		test.Tap(edit.submit)
		require.Contains(t, edit.message.Text, "pki")
		peer := demo.NewHost(3)
		c.activeID = rec.ID
		c.update.Result.Paths = []waysplice.PathStatus{{
			Peer: peer.ID, AuthorizedUntil: time.Now().Add(time.Hour),
			Addresses: pki.Addresses{IPv4: peer.IPv4, IPv6: peer.IPv6},
		}}
		const config = `path_policy:
  default: prefer-direct
  peers: {10.13.0.3: direct-only, 'fd13::3': relay-only}
forwarding: {tcp_idle_timeout: 20m}
`
		input.SetText(config)
		submitPage(t, c)
		submitPage(t, c)
		dialog := c.window.Canvas().Overlays().Top().(*modal)
		require.Contains(t, labelText(dialog.scroll.Content), c.T("paths.conflict", "10.13.0.3", "fd13::3"))
		require.Equal(t, rec.Profile.Config, c.records[0].Profile.Config)
		test.Tap(dialog.submit)
		synctest.Wait()
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		next := saved[0]
		require.Equal(t, config, string(next.Profile.Config))
		require.Equal(t, waysplice.PreferDirect, next.Paths().Default)
		require.Equal(t, 20*time.Minute, next.Settings().Forwarding.TCPIdleTimeout)
		require.Equal(t, rec.Profile.Key, next.Profile.Key)
		require.Equal(t, rec.DNS, next.DNS)
		require.True(t, next.Settings().Relay)
	})
}

func TestLocalDenyListEdits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer := demo.NewHost(3)
		opts, err := demo.NodeOptions(demo.NewHost(2), peer)
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "{}"), nil)
		require.NoError(t, err)
		c := editingStoredNetwork(t, &rec)
		c.denyPeers(rec, peer.ID)
		submitPage(t, c)
		c.denyCertificates(c.records[0])
		cert := string(editorDeployment(t, opts[1].Auth, "{}").Node)
		c.app.Clipboard().SetContent(cert)
		test.Tap(button(t, c.page.content, c.T("action.add")))
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("import.paste")))
		synctest.Wait()
		test.Tap(button(t, c.page.content, c.T("action.delete")))
		require.False(t, c.page.dirty())
		test.Tap(c.page.undo)
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, []waysplice.PeerID{peer.ID}, saved[0].Settings().DenyPeers)
		require.Equal(t, []string{cert}, saved[0].Settings().DenyCertificates)
	})
}

func TestForwardTimeoutEdits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "{}"), nil)
		require.NoError(t, err)
		c := editingStoredNetwork(t, &rec)
		c.connectionSettings(rec)
		idle := controls[*widget.Accordion](c.page.content)[0]
		idle.Open(0)
		times := controls[*formEntry](idle.Items[0].Detail)
		times[0].SetText("9999999999")
		test.Tap(c.page.submit)
		require.Contains(t, c.page.message.Text, c.T("forward.tcpIdle"))
		times[0].SetText("30")
		controls[*widget.Select](idle.Items[0].Detail)[1].SetSelected("s")
		times[1].SetText("45")
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, service.Forwarding{TCPIdleTimeout: 30 * time.Minute, UDPIdleTimeout: 45 * time.Second}, saved[0].Settings().Forwarding)
	})
}

func TestUpstreamEditor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host, hub := demo.NewHost(2), demo.NewHost(3)
		options, err := demo.NodeOptions(host)
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, options[0].Auth, "path_policy: {peers: {10.13.0.3: relay-only}}"), nil)
		require.NoError(t, err)
		c := editingStoredNetwork(t, &rec)
		c.activeID = rec.ID
		c.update.Result.Paths = []waysplice.PathStatus{{
			Peer: hub.ID, Addresses: pki.Addresses{IPv4: hub.IPv4, IPv6: hub.IPv6}, AuthorizedUntil: time.Now().Add(time.Hour),
		}}
		c.paths(rec.ID)
		open := func() *formEntry {
			tapRow(t, c.page.content, c.T("identity.peers"))
			return controls[*formEntry](c.page.content)[0]
		}
		field := open()
		field.SetText(host.ID.String())
		test.Tap(c.page.submit)
		require.Equal(t, c.T("identity.invalidPeer"), c.page.message.Text)
		controls[*widget.Select](c.page.content)[0].SetSelectedIndex(0)
		require.Equal(t, hub.ID.String(), field.Text)
		test.Tap(c.page.submit)
		require.Equal(t, c.T("paths.upstreamRequired"), c.page.message.Text)
		test.Tap(button(t, c.page.content, c.T("action.add")))
		fields := controls[*formEntry](c.page.content)
		fields[0].SetText("tcp://192.0.2.2:443")
		protocol := controls[*widget.RadioGroup](c.page.content)[0]
		protocol.SetSelected("WSS")
		require.Equal(t, "wss://192.0.2.2:443", fields[0].Text)
		protocol.SetSelected("TCP")
		require.Equal(t, "192.0.2.2", fields[0].Text)
		require.Equal(t, "443", fields[1].Text)
		submitPage(t, c)
		test.Tap(button(t, c.page.content, c.T("action.add")))
		controls[*formEntry](c.page.content)[0].SetText("wss://example.test/mesh")
		submitPage(t, c)
		submitPage(t, c)
		dialog, ok := c.window.Canvas().Overlays().Top().(*modal)
		require.True(t, ok)
		require.Contains(t, labelText(dialog.scroll.Content), c.T("paths.conflict", "10.13.0.3", "fd13::3"))
		test.Tap(dialog.submit)
		synctest.Wait()
		stored, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Equal(t, hub.ID, stored[0].Settings().UpstreamPeer)
		require.Equal(t, []string{"tcp://192.0.2.2:443", "wss://example.test/mesh"}, stored[0].Entrypoints())
		field = open()
		require.Equal(t, hub.ID.String(), field.Text)
		field.SetText("")
		submitPage(t, c)
		require.Zero(t, c.records[0].Settings().UpstreamPeer)
	})
}

func TestNodeEditorsPersistEffectiveDeployment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := demo.NewHost(2)
		host.CertificateRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		host.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
		options, err := demo.NodeOptions(host)
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, options[0].Auth, `static_peers: ['udp://192.0.2.5:4242']
probe: {interval: 2s}`), nil)
		require.NoError(t, err)
		c := editingStoredNetwork(t, &rec)
		tap := func(key string) { test.Tap(button(t, c.page.content, c.T(key))) }
		c.paths(rec.ID)
		tapRow(t, c.page.content, c.T("paths.keepalive"))
		tap("action.add")
		peer := controls[*formEntry](c.page.content)[0]
		peer.SetText(host.IPv6.String())
		test.Tap(c.page.submit)
		require.Equal(t, c.T("lookup.local"), c.page.message.Text)
		peer.SetText("10.13.0.3")
		submitPage(t, c)
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("paths.listen"))
		mode := controls[*widget.RadioGroup](c.page.content)[0]
		mode.SetSelected(c.T("paths.automatic"))
		require.True(t, c.page.dirty())
		mode.SetSelected(c.T("listen.default", service.DefaultUDPPort))
		require.False(t, c.page.dirty())
		mode.SetSelected(c.T("listen.outbound"))
		test.Tap(c.page.submit)
		require.Equal(t, c.T("paths.udp"), c.page.message.Text)
		mode.SetSelected(c.T("listen.explicit"))
		for _, text := range []string{"udp://0.0.0.0:0", "tcp://[2001:db8::1]:4242", "ws://127.0.0.1:8080/mesh"} {
			tap("action.add")
			controls[*formEntry](c.page.content)[0].SetText(text)
			submitPage(t, c)
		}
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("publish.title"))
		tap("action.add")
		controls[*formEntry](c.page.content)[0].SetText("udp://192.0.2.9:4242")
		submitPage(t, c)
		controls[*widget.Check](c.page.content)[0].SetChecked(true)
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("relay.title"))
		controls[*widget.Check](c.page.content)[0].SetChecked(true)
		submitPage(t, c)
		c.popPages(nil)
		c.routes(c.records[0], "Routes")
		tapRow(t, c.page.content, c.T("announce.title"))
		controls[*formEntry](c.page.content)[0].SetText("192.0.3.0/25")
		test.Tap(c.page.submit)
		require.Contains(t, c.page.message.Text, "192.0.3.0/25")
		controls[*formEntry](c.page.content)[0].SetText("192.0.2.0/25")
		controls[*widget.CheckGroup](c.page.content)[0].SetSelected([]string{"10.13.0.200"})
		submitPage(t, c)
		tapRow(t, c.page.content, c.T("delivery.title"))
		controls[*widget.Check](c.page.content)[1].SetChecked(true)
		subscriptions := controls[*formEntry](c.page.content)[0]
		subscriptions.SetText("ff00::1")
		test.Tap(c.page.submit)
		require.Equal(t, c.T("delivery.invalid"), c.page.message.Text)
		subscriptions.SetText("239.1.1.1, ff05::1 239.1.1.1")
		submitPage(t, c)
		submitPage(t, c)
		c.advanced(c.records[0])
		controls[*formEntry](c.page.content)[0].SetText("1200")
		test.Tap(c.page.submit)
		require.Equal(t, c.T("advanced.mtuRange"), c.page.message.Text)
		controls[*formEntry](c.page.content)[0].SetText("1400")
		accordion := controls[*widget.Accordion](c.page.content)[0]
		accordion.Open(0)
		timing := controls[*formEntry](accordion.Items[0].Detail)
		timing[0].SetText("1500")
		controls[*widget.Select](accordion.Items[0].Detail)[0].SetSelected("ms")
		timing[1].SetText("")
		accordion.Open(1)
		controls[*formEntry](accordion.Items[1].Detail)[3].SetText("3")
		controls[*widget.Select](accordion.Items[1].Detail)[0].SetSelected("KiB/s")
		accordion.Open(2)
		controls[*widget.CheckGroup](accordion.Items[2].Detail)[0].SetSelected([]string{"X25519"})
		tls := accordion.Items[2].Detail
		for _, id := range []string{"waysplice-mesh/1", "lab 1,2"} {
			fields := controls[*formEntry](tls)
			require.Len(t, fields, 1)
			fields[0].SetText(id)
			tapIcon(t, tls, theme.ContentAddIcon(), 0)
		}
		tapIcon(t, tls, theme.MoveUpIcon(), 0)
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		s := saved[0].Settings()
		require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("0.0.0.0:0")}, s.Listen.UDP)
		require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:4242")}, s.Listen.TCP)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("10.13.0.3")}, s.KeepalivePeers)
		require.True(t, s.Publication.Hide)
		require.Len(t, s.Publication.UDP, 1)
		require.True(t, s.Relay)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, s.Announcements.Prefixes)
		require.Equal(t, host.AnycastIPs, s.Announcements.AnycastIPs)
		require.Len(t, s.Delivery.Groups, 2)
		require.Equal(t, uint32(1400), s.MTU)
		require.Equal(t, 1500*time.Millisecond, s.Timing.DialTimeout)
		require.Zero(t, s.Timing.Interval)
		require.Equal(t, 3072, s.Limits.BytesPerSecond)
		require.Equal(t, []string{"X25519"}, s.TLS.CurvePreferences)
		require.Equal(t, []string{"ws://127.0.0.1:8080/mesh"}, s.Listen.WS)
		require.Equal(t, service.ALPNList{"lab 1,2", "waysplice-mesh/1"}, s.TLS.ALPN)
	})
}

func TestUpdateResolvesListenerAndGrantConflicts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		root, ca, err := demo.NewIssuers()
		require.NoError(t, err)
		host := demo.NewHost(2)
		issue := func(config string) service.Profile {
			t.Helper()
			nodes, err := demo.NodeOptionsWithIssuers(root, ca, host)
			require.NoError(t, err)
			return editorDeployment(t, nodes[0].Auth, config)
		}
		host.AnycastIPs = []netip.Addr{netip.MustParseAddr("10.13.0.200")}
		previous, err := profile.ImportProfile(t.Context(), issue("static_peers: [tcp://192.0.2.3:443]"), nil)
		require.NoError(t, err)
		upstream := demo.NewHost(3)
		previous.Profile.Overrides.UpstreamPeer = &upstream.ID
		previous.Profile.Overrides.Listen = &service.ListenerConfig{}
		previous.Profile.Overrides.Announcements = &service.RouteAnnouncements{AnycastIPs: host.AnycastIPs}
		previous.Profile.Forwards = []service.ForwardRule{{Direction: service.ForwardMeshToHost, Protocol: "tcp", Listen: "10.13.0.200:80", Target: "127.0.0.1:8080"}}
		require.NoError(t, previous.Inspect(t.Context()))
		c := editingStoredNetwork(t, &previous)
		host.AnycastIPs = nil
		deployment := issue("transport: {listen: {automatic: true}}\nstatic_peers: ['udp://192.0.2.3:4242']")
		deployment.Key = nil
		next, err := previous.UpdateProfile(t.Context(), deployment)
		require.NoError(t, err)
		c.confirmImport(next, &previous, true)
		choices := controls[*widget.Select](c.page.content)
		require.Len(t, choices, 3)
		for _, choice := range choices {
			require.Equal(t, -1, choice.SelectedIndex())
			choice.SetSelectedIndex(0)
		}
		test.Tap(c.page.submit)
		require.Contains(t, c.page.message.Text, c.T("paths.udp"))
		require.Contains(t, c.page.message.Text, "10.13.0.200")
		for _, choice := range choices {
			choice.SetSelectedIndex(1)
		}
		require.Contains(t, labelText(c.page.content), c.T("paths.automatic"))
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, previous.Profile.Key, saved[0].Profile.Key)
		require.Equal(t, deployment.Grant, saved[0].Profile.Grant)
		require.True(t, saved[0].Settings().Listen.Automatic)
		require.Equal(t, upstream.ID, saved[0].Settings().UpstreamPeer)
		require.Empty(t, saved[0].Profile.Forwards)
		require.Empty(t, saved[0].Info.AnycastIPs)
	})
}
