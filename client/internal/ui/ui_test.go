package ui

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func testApp(t *testing.T) fyne.App {
	t.Helper()
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Settings().SetTheme(palette{theme.DefaultTheme()})
	app.SetIcon(theme.ComputerIcon())
	return app
}

func controls[T fyne.CanvasObject](root fyne.CanvasObject) []T {
	var found []T
	var walk func(fyne.CanvasObject)
	walk = func(o fyne.CanvasObject) {
		if o == nil || !o.Visible() {
			return
		}
		if w, ok := o.(T); ok {
			found = append(found, w)
			return
		}
		switch x := o.(type) {
		case fyne.Widget:
			for _, child := range test.WidgetRenderer(x).Objects() {
				walk(child)
			}
		case *fyne.Container:
			for _, child := range x.Objects {
				walk(child)
			}
		}
	}
	walk(root)
	return found
}

func button(t *testing.T, root fyne.CanvasObject, name string) *widget.Button {
	t.Helper()
	for _, b := range controls[*widget.Button](root) {
		if b.Text == name {
			return b
		}
	}
	t.Fatalf("missing action %q", name)
	return nil
}

func copyValues(app fyne.App, root fyne.CanvasObject) []string {
	var values []string
	for _, b := range controls[*widget.Button](root) {
		if b.Icon != nil && b.Icon.Name() == theme.ContentCopyIcon().Name() {
			app.Clipboard().SetContent("")
			test.Tap(b)
			values = append(values, app.Clipboard().Content())
		}
	}
	return values
}

func TestClientActions(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice")}
	r := profile.Record{ID: "demo-id", Name: "demo"}
	r.Info.Member.IPv4 = netip.MustParseAddr("10.13.0.2")
	r.Info.Member.IPv6 = netip.MustParseAddr("fd13::2")
	r.Info.NodeExpires = time.Now().Add(30 * 24 * time.Hour)
	r.Info.GrantExpires = r.Info.NodeExpires

	content := container.NewVBox()
	c.dashboard(content, r)
	c.window.SetContent(content)

	require.ElementsMatch(t, []string{"10.13.0.2", "fd13::2"}, copyValues(app, content))
	lookup := button(t, content, c.T("network.lookup"))
	toggle := button(t, content, c.T("action.connect"))
	require.True(t, lookup.Disabled())

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.cancel = cancel
	c.activeID = r.ID
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	require.False(t, lookup.Disabled())
	test.Tap(toggle)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.True(t, toggle.Disabled())

	r.Profile.Mode = service.ModeForward
	view := container.NewVBox()
	c.dashboard(view, r)
	c.window.SetContent(view)
	update.Result.Snapshot.Forwards = []localapi.ForwardStatus{{
		Direction: "host_to_mesh",
		Protocol:  "tcp",
		Listen:    netip.MustParseAddrPort("127.0.0.1:44110"),
		Target:    netip.MustParseAddrPort("[fd13::3]:80"),
	}}
	c.showState(update)
	require.Contains(t, copyValues(app, view), "127.0.0.1:44110")
}

func TestSwitchNetworkPreservesActiveConnection(t *testing.T) {
	app := testApp(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	c := client{
		Language:  "zh-Hans",
		app:       app,
		window:    app.NewWindow("Waysplice"),
		viewingID: "id-1",
		activeID:  "id-1",
		cancel:    cancel,
		records: []profile.Record{
			{ID: "id-1", Name: "one"},
			{ID: "id-2", Name: "two"},
		},
	}
	c.records[0].Info.NodeExpires = time.Now().Add(time.Hour)
	c.records[1].Info.NodeExpires = c.records[0].Info.NodeExpires
	c.eventsID = c.activeID

	c.showHome()
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	require.False(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
	for _, row := range controls[*rowButton](c.window.Content()) {
		if row.title == "two" {
			test.Tap(row)
			break
		}
	}

	require.Equal(t, "id-2", c.viewingID)
	require.Equal(t, "id-1", c.activeID)
	require.NoError(t, ctx.Err())
	require.NotEmpty(t, c.events)
	require.True(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
	require.True(t, button(t, c.window.Content(), c.T("network.lookup")).Disabled())
	test.Tap(button(t, c.window.Content(), c.T("action.switchNetwork")))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
	require.NoError(t, ctx.Err())
	c.cancel, c.activeID = nil, ""
	c.showState(platform.Update{State: platform.Idle})
	require.False(t, button(t, c.window.Content(), c.T("action.connect")).Disabled())
	c.switchTo("id-1")
	require.False(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
}

func TestCloseWithUnavailableTray(t *testing.T) {
	app := testApp(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	app.Preferences().SetString(prefCloseAction, "tray")
	c := client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), cancel: cancel}
	c.handleClose()
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
	require.NoError(t, ctx.Err())
	c.handleClose()
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("close.quit")))
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NotNil(t, c.afterStop)
}

func TestGatewayLookup(t *testing.T) {
	c := client{Language: "zh-Hans"}
	d := &localapi.Destination{IP: netip.MustParseAddr("192.0.2.1"), Kind: "downstream"}
	require.Contains(t, c.destinationText(d), c.T("lookup.unmatched"))
	d.Route = &waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("0.0.0.0/0")}
	require.Contains(t, c.destinationText(d), c.T("lookup.waiting"))
	d.Gateway = &waysplice.PeerID{1}
	d.PathPolicy = &localapi.PathPolicy{Configured: "direct-only", Effective: "blocked"}
	require.Contains(t, c.destinationText(d), c.T("lookup.policy", c.T("label.blocked")))

	d.PathPolicy = &localapi.PathPolicy{Configured: "auto", Effective: "relay-only"}
	d.Path = &waysplice.PathStatus{Transport: "relay", Circuit: []waysplice.PeerID{{2}, {3}, {1}}}
	d.Path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	out := c.destinationText(d)
	require.Contains(t, out, d.Path.Addresses.IPv4.String())
	require.Contains(t, out, c.T("count.hops", 1))
}

func TestImportConfirmation(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice")}
	rec := profile.Record{Name: "研发内网"}
	rec.Info.Root = strings.Repeat("12ab", 16)
	c.confirmImport(rec, false)
	overlay := c.window.Canvas().Overlays().Top()
	confirm := button(t, overlay, c.T("import.confirm"))
	require.Contains(t, copyValues(app, overlay), rec.Info.Root)
	name := controls[*widget.Entry](overlay)[0]
	for _, value := range []string{"  ", strings.Repeat("名", 129)} {
		name.SetText(value)
		require.True(t, confirm.Disabled())
	}
	name.SetText("研发")
	require.False(t, confirm.Disabled())
	test.Tap(button(t, overlay, c.T("action.cancel")))
	require.Empty(t, c.records)
}

func TestEditForwardPreservesTargetOnDirectionSwitch(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice")}
	var rec profile.Record
	rec.Info.Member.IPv4 = netip.MustParseAddr("10.13.0.2")
	rec.Profile.Forwards = []service.ForwardRule{{
		Direction: "host_to_mesh",
		Protocol:  "tcp",
		Listen:    "127.0.0.1:0",
		Target:    "10.13.0.5:8080",
	}}
	var applied service.ForwardRule
	c.editForward(rec, 0, func(rule service.ForwardRule) { applied = rule })

	overlay := c.window.Canvas().Overlays().Top()
	sel := controls[*widget.Select](overlay)
	entries := controls[*widget.Entry](overlay)
	require.NotEmpty(t, sel)
	require.GreaterOrEqual(t, len(entries), 2)
	sel[0].SetSelectedIndex(1)
	require.Equal(t, rec.Profile.Forwards[0].Target, entries[1].Text)
	entries[1].SetText("invalid")
	test.Tap(button(t, overlay, c.T("action.ok")))
	require.Empty(t, applied.Target)
	entries[1].SetText("127.0.0.1:8000")
	test.Tap(button(t, overlay, c.T("action.ok")))
	require.Equal(t, service.ForwardRule{Direction: "mesh_to_host", Protocol: "tcp", Listen: "10.13.0.2:0", Target: "127.0.0.1:8000"}, applied)
}

func TestCancelSettingsPreservesNetwork(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "dev", cancel: func() {}}

	rec := profile.Record{ID: "dev", DNS: profile.ParseDNS("10.13.0.3", "dev.example")}
	rec.Profile.Mode = service.ModeVPN
	rec.Info.Routes = []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24")}
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.2:443"}}
	c.settings(rec)
	overlay := c.window.Canvas().Overlays().Top()
	mode := controls[*widget.RadioGroup](overlay)[0]
	dns := controls[*widget.Entry](overlay)
	dns[0].SetText("10.13.0.4")
	mode.SetSelected(c.T("network.forward"))
	test.Tap(button(t, overlay, c.T("action.delete")))
	mode.SetSelected("VPN")
	require.Equal(t, "10.13.0.4", dns[0].Text)
	test.Tap(button(t, overlay, c.T("action.cancel")))
	require.Equal(t, "10.13.0.2:443", rec.Profile.Forwards[0].Target)
	require.Equal(t, []string{"10.13.0.3"}, rec.DNS.Servers)
	require.Empty(t, c.subscribers)
}

func TestLookupFollowsCurrentQuery(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "dev", cancel: func() {}, commands: make(chan platform.Command, 2)}
	c.lookup("dev")
	overlay := c.window.Canvas().Overlays().Top()
	input := controls[*widget.Entry](overlay)[0]
	query := button(t, overlay, c.T("lookup.query"))
	input.SetText("10.13.0.5")
	test.Tap(query)
	input.SetText("10.13.0.6")
	test.Tap(query)
	require.Len(t, c.commands, 2)
	first, second := <-c.commands, <-c.commands
	for _, cmd := range []platform.Command{second, first} {
		var result platform.Result
		result.Snapshot.Destination = &localapi.Destination{IP: cmd.IP, Kind: "primary"}
		cmd.Reply(result, nil)
	}
	for _, label := range controls[*widget.Label](overlay) {
		if label.Selectable {
			require.Contains(t, label.Text, "10.13.0.6")
			c.showState(platform.Update{State: platform.Stopping})
			require.Equal(t, c.T("error.ended"), label.Text)
			return
		}
	}
	t.Fatal("no lookup result")
}

func TestPathDetailsSurviveUpdates(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "one"}
	path := waysplice.PathStatus{Transport: "udp", Peer: waysplice.PeerID{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:4242"), RTT: time.Millisecond}
	path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	path.Addresses.IPv6 = netip.MustParseAddr("fd13::1")
	update := platform.Update{State: platform.Waiting}
	update.Result.Paths = []waysplice.PathStatus{path}
	c.showState(update)
	c.paths("one")
	overlay := c.window.Canvas().Overlays().Top()
	controls[*widget.Accordion](overlay)[0].Open(0)
	update.Result.Paths[0].Groups = []string{"Engineering"}
	c.showState(update)
	require.True(t, controls[*widget.Accordion](overlay)[0].Items[0].Open)
	var details []string
	for _, label := range controls[*widget.Label](overlay) {
		details = append(details, label.Text)
	}
	require.Contains(t, strings.Join(details, "\n"), "Engineering")
	test.Tap(button(t, overlay, c.T("action.close")))
	require.Empty(t, c.subscribers)
}
