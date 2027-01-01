package ui

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"
	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/service"
	"gopkg.d7z.net/waysplice/service/localapi"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/driver/mobile"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func testApp(t *testing.T) fyne.App {
	t.Helper()
	app := test.NewApp()
	t.Cleanup(app.Quit)
	app.Settings().SetTheme(&palette{Theme: theme.DefaultTheme()})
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

func connectionAction(t *testing.T, root fyne.CanvasObject, name string) *connectionCard {
	t.Helper()
	cards := controls[*connectionCard](root)
	require.Len(t, cards, 1)
	require.Equal(t, name, cards[0].action.Text)
	return cards[0]
}

func tapRow(t *testing.T, root fyne.CanvasObject, name string) {
	t.Helper()
	for _, row := range controls[*rowButton](root) {
		if row.title == name {
			test.Tap(row)
			return
		}
	}
	t.Fatalf("missing row %q", name)
}

func tapMenuItem(t *testing.T, menu *widget.PopUpMenu, label string) {
	t.Helper()
	for _, item := range menu.Items {
		for _, text := range controls[*canvas.Text](item) {
			if text.Text == label {
				test.Tap(item.(fyne.Tappable))
				return
			}
		}
	}
	t.Fatalf("missing menu action %q", label)
}

// Fyne's test driver runs Do on the calling goroutine. Finish delayed
// feedback before another test can replace the app and render a new theme.
func runWithFeedback(t *testing.T, action func()) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		action()
		time.Sleep(2 * time.Second)
		synctest.Wait()
	})
}

func copyValues(t *testing.T, app fyne.App, root fyne.CanvasObject) []string {
	t.Helper()
	var values []string
	for _, b := range controls[*widget.Button](root) {
		if b.Icon != nil && b.Icon.Name() == theme.ContentCopyIcon().Name() {
			app.Clipboard().SetContent("")
			runWithFeedback(t, func() { test.Tap(b) })
			values = append(values, app.Clipboard().Content())
		}
	}
	return values
}

func TestDashboardConnectionActions(t *testing.T) {
	c := editingClient(t)
	content := c.window.Content()
	lookup := button(t, content, c.T("network.lookup"))
	toggle := connectionAction(t, content, c.T("action.connect"))
	require.True(t, lookup.Disabled())

	touch := &mobile.TouchEvent{PointEvent: fyne.PointEvent{Position: fyne.NewPos(20, 20)}}
	toggle.TouchDown(touch)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.cancel = cancel
	c.activeID = c.viewingID
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	require.False(t, lookup.Disabled())
	require.Contains(t, labelText(content), c.T("identity.passive"))
	require.Contains(t, labelText(content), c.T("paths.summary", 0, 0))
	toggle.TouchUp(touch)
	test.Tap(toggle)
	require.NoError(t, ctx.Err())
	toggle.TouchDown(touch)
	toggle.TouchMoved(&mobile.TouchEvent{PointEvent: fyne.PointEvent{Position: fyne.NewPos(20, 55)}})
	toggle.TouchUp(touch)
	test.Tap(toggle)
	require.NoError(t, ctx.Err())
	toggle.TouchDown(touch)
	toggle.TouchUp(touch)
	test.Tap(toggle)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.True(t, toggle.Disabled())
	require.True(t, lookup.Disabled())
	require.Contains(t, labelText(content), c.T("paths.none"))
}

func TestDashboardForwardListeners(t *testing.T) {
	c := editingClient(t)
	r := &c.records[0]
	r.Profile.Mode = service.ModeForward
	r.Info.Entrypoints = []string{"tcp://192.0.2.1:443"}
	c.activeID, c.cancel = r.ID, func() {}
	c.showHome()
	view := c.window.Content()
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	update.Result.Snapshot.Forwards = []localapi.ForwardStatus{{
		Direction: service.ForwardHostToMesh,
		Protocol:  "tcp",
		Listen:    netip.MustParseAddrPort("127.0.0.1:44110"),
		Target:    netip.MustParseAddrPort("[fd13::3]:80"),
	}}
	c.showState(update)
	require.Contains(t, copyValues(t, c.app, view), "127.0.0.1:44110")
	require.Contains(t, labelText(view), c.T("forward.waiting"))
	update.Result.Snapshot.Forwards = []localapi.ForwardStatus{{
		Direction: service.ForwardMeshToHost, Protocol: "tcp", ProxyProtocol: "v1",
		Listen: netip.MustParseAddrPort("10.13.0.2:443"), Target: netip.MustParseAddrPort("127.0.0.1:8443"),
	}}
	c.showState(update)
	require.Contains(t, labelText(view), "PROXY v1")
	require.Contains(t, copyValues(t, c.app, view), "10.13.0.2:443")
	update.Result.Snapshot.Forwards = nil
	c.showState(update)
	require.Contains(t, labelText(view), c.T("paths.check"))
	require.ElementsMatch(t, []string{"10.13.0.2", "fd13::2"}, copyValues(t, c.app, view))
}

func TestConnectionCardActivation(t *testing.T) {
	c := editingClient(t)
	card := connectionAction(t, c.window.Content(), c.T("action.connect"))
	calls := 0
	card.activate = func() { calls++ }
	mouse := &desktop.MouseEvent{Button: desktop.MouseButtonPrimary}
	card.MouseDown(mouse)
	card.MouseOut()
	card.MouseUp(mouse)
	test.Tap(card)
	require.Zero(t, calls)

	c.setBusy(true)
	card.TypedKey(&fyne.KeyEvent{Name: fyne.KeySpace})
	require.Zero(t, calls)
	c.setBusy(false)
	synctest.Test(t, func(t *testing.T) {
		card.TypedKey(&fyne.KeyEvent{Name: fyne.KeyReturn})
		require.Equal(t, 1, calls)
		card.MouseDown(mouse)
		card.MouseUp(mouse)
		test.Tap(card)
		require.Equal(t, 1, calls)
		time.Sleep(time.Second)
		card.MouseDown(mouse)
		card.MouseUp(mouse)
		test.Tap(card)
		require.Equal(t, 2, calls)
	})
}

func TestConnectionGuidance(t *testing.T) {
	c := editingClient(t)
	rec := &c.records[0]
	rec.Profile.Overrides.Listen = &service.ListenerConfig{}
	c.activeID, c.history.networkID, c.cancel = rec.ID, rec.ID, func() {}
	c.showHome()
	u := platform.Update{State: platform.Waiting}
	u.Result.Snapshot.Node.Started = true
	c.showState(u)
	require.Contains(t, labelText(c.window.Content()), c.T("hint.addEntry"))
	rec.DNS = profile.DNS{Servers: []string{"10.13.0.8"}}
	c.showHome()
	require.Contains(t, labelText(c.window.Content()), c.T("hint.vpn"))
	tapRow(t, c.window.Content(), c.T("network.paths"))
	require.Contains(t, labelText(c.page.content), c.T("paths.vpn"))
	require.Contains(t, labelText(c.page.content), c.T("paths.noEntry"))
	c.popPages(nil)

	u.State = platform.Recovering
	c.showState(u)
	require.Contains(t, labelText(c.window.Content()), c.T("hint.vpn"))
	u.Result.Snapshot.Node.Started = false
	c.showState(u)
	require.Contains(t, labelText(c.window.Content()), c.T("hint.recovering"))

	c.activeID, c.cancel = "", nil
	c.history = sessionHistory{networkID: rec.ID, failure: errors.Join(i18n.Problem{Code: "error.restart"}, errors.New("device busy"))}
	c.showState(platform.Update{State: platform.Failed})
	require.Contains(t, labelText(c.window.Content()), c.T("error.restart"))
	require.Contains(t, labelText(c.nav.sidebar), c.stateText(platform.Failed))
	test.Tap(button(t, c.window.Content(), c.T("network.diagnostics")))
	require.Contains(t, labelText(c.page.content), rec.Name+" · "+c.stateText(platform.Failed))
	controls[*widget.Accordion](c.page.content)[0].Open(0)
	require.Contains(t, labelText(c.page.content), "device busy")
	c.popPages(nil)
	c.history.failure = errors.New("unexpected EOF")
	c.notify()
	require.Contains(t, labelText(c.window.Content()), c.T("diagnostics.open"))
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
	c.history.networkID = c.activeID

	c.window.Resize(fyne.NewSize(924, 684))
	c.showHome()
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	require.False(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
	tapRow(t, c.window.Content(), "two")

	require.Equal(t, "id-2", c.viewingID)
	require.Equal(t, "id-1", c.activeID)
	require.Contains(t, labelText(c.nav.sidebar), c.stateText(platform.Waiting))
	require.NoError(t, ctx.Err())
	require.NotEmpty(t, c.history.events)
	require.True(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
	require.True(t, button(t, c.window.Content(), c.T("network.lookup")).Disabled())
	test.Tap(connectionAction(t, c.window.Content(), c.T("action.switchNetwork")))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.cancel")))
	require.NoError(t, ctx.Err())
	c.window.Resize(fyne.NewSize(440, 640))
	tapRow(t, c.window.Content(), c.T("network.list"))
	tapRow(t, c.window.Canvas().Overlays().Top(), "one")
	require.Nil(t, c.window.Canvas().Overlays().Top())
	require.Equal(t, "id-1", app.Preferences().String(prefLastNetwork+c.store.Dir))
	require.Equal(t, c.activeID, c.viewingID)
	require.NoError(t, ctx.Err())
	c.switchTo("id-2")
	c.cancel, c.activeID = nil, ""
	c.showState(platform.Update{State: platform.Idle})
	require.False(t, connectionAction(t, c.window.Content(), c.T("action.connect")).Disabled())
	c.switchTo("id-1")
	require.False(t, button(t, c.window.Content(), c.T("network.diagnostics")).Disabled())
}

func TestNetworkCredentialExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		tray := &testTray{}
		c.tray = tray
		other := profile.Record{ID: "other", Name: "Other"}
		other.Info.Cluster = "other"
		other.Info.NodeExpires = time.Now().Add(4 * time.Second)
		c.records = append(c.records, other)
		c.showHome()
		original := c.records[0]
		c.identityDetails(original)
		saved := original
		saved.Info.GrantExpires = time.Now().Add(2 * time.Second)
		saved.Profile.Grant = []byte("replacement")
		c.confirmImport(saved, &original, false)
		require.True(t, c.page.beginSave())
		c.recordSaved(saved)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		require.Equal(t, 1, strings.Count(labelText(c.nav.sidebar), c.T("label.expired")))
		c.popPages(nil)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		require.Equal(t, 2, strings.Count(labelText(c.nav.sidebar), c.T("label.expired")))
		connectionAction(t, c.window.Content(), c.T("action.replace"))
		for _, item := range tray.menu.Items {
			if item.Label == c.T("action.connect") {
				require.True(t, item.Disabled)
				return
			}
		}
		t.Fatal("missing tray connection action")
	})
}

func TestNetworkDrawerNavigation(t *testing.T) {
	app := testApp(t)
	c := client{
		Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"),
		records: []profile.Record{{ID: "one", Name: "Office", CSR: []byte("pending")}},
	}
	narrow := fyne.NewSize(420, 680)
	wide := fyne.NewSize(924, 684)
	c.window.Resize(narrow)
	c.showHome()
	cv := c.window.Canvas()
	open := func() fyne.CanvasObject {
		t.Helper()
		tapRow(t, c.window.Content(), c.T("network.list"))
		require.Len(t, cv.Overlays().List(), 1)
		return cv.Overlays().Top()
	}
	addMenu := func(root fyne.CanvasObject) *widget.PopUpMenu {
		t.Helper()
		tapRow(t, root, c.T("action.add"))
		menus := controls[*widget.PopUpMenu](cv.Overlays().Top())
		require.Len(t, menus, 1)
		return menus[0]
	}
	open()
	cv.FocusNext()
	require.NotNil(t, cv.Focused())
	cv.Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyEscape})
	require.Nil(t, cv.Overlays().Top())
	require.Same(t, c.nav.menu, cv.Focused())

	open()
	c.window.Resize(wide)
	require.Nil(t, cv.Overlays().Top())
	tapMenuItem(t, addMenu(c.window.Content()), c.T("request.new"))
	form := cv.Overlays().Top()
	name := controls[*formEntry](form)[0]
	name.SetText("Branch")
	c.window.Resize(narrow)
	require.Same(t, form, cv.Overlays().Top())
	require.Equal(t, "Branch", name.Text)
	test.Tap(button(t, form, c.T("action.cancel")))

	c.mobile = true
	open()
	require.NotNil(t, cv.OnTypedKey())
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.Nil(t, cv.Overlays().Top())
	require.Nil(t, cv.OnTypedKey())
	test.TapAt(open().(fyne.Tappable), fyne.NewPos(400, 180))
	require.Nil(t, cv.Overlays().Top())
	drawer := open()
	addMenu(drawer)
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.Same(t, drawer, cv.Overlays().Top())
	menu := addMenu(drawer)
	c.window.Resize(wide)
	menu.Dismiss()
	require.Nil(t, cv.Overlays().Top())
	require.Nil(t, cv.OnTypedKey())
	c.window.Resize(narrow)
	tapMenuItem(t, addMenu(open()), c.T("request.new"))
	require.Len(t, cv.Overlays().List(), 1)
	require.NotEmpty(t, controls[*formEntry](cv.Overlays().Top()))
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.cancel")))
	tapMenuItem(t, addMenu(open()), c.T("network.import"))
	require.NotNil(t, cv.Overlays().Top())
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.cancel")))
	require.Nil(t, cv.Overlays().Top())
}

type quitRecorder struct {
	fyne.App
	calls int
}

func (app *quitRecorder) Quit() { app.calls++ }

func TestCloseWithUnavailableTray(t *testing.T) {
	app := &quitRecorder{App: testApp(t)}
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
	c.quit()
	require.Zero(t, app.calls)
	c.finishSession(ctx, ctx.Err(), false)
	require.Equal(t, 1, app.calls)
}

func TestNetworkMenuActions(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	c.mobile = true
	c.showHome()
	cv := c.window.Canvas()
	open := func() *widget.PopUpMenu {
		t.Helper()
		tapRow(t, c.window.Content(), c.T("network.manage"))
		menus := controls[*widget.PopUpMenu](cv.Overlays().Top())
		require.Len(t, menus, 1)
		return menus[0]
	}
	open()
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.Nil(t, cv.Overlays().Top())
	require.Nil(t, cv.OnTypedKey())

	tapMenuItem(t, open(), c.T("network.rename"))
	require.Len(t, cv.Overlays().List(), 1)
	form := cv.Overlays().Top()
	name := controls[*formEntry](form)[0]
	name.SetText("Branch")
	test.TapAt(form.(fyne.Tappable), fyne.NewPos(0, 0))
	require.Same(t, form, cv.Overlays().Top())
	require.Equal(t, "Branch", name.Text)
	cv.Focus(name)
	cv.Focused().TypedKey(&fyne.KeyEvent{Name: fyne.KeyEscape})
	require.Nil(t, cv.Overlays().Top())
	require.Equal(t, rec.Name, c.records[0].Name)

	tapMenuItem(t, open(), c.T("network.delete"))
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.cancel")))
	require.Equal(t, rec.ID, c.records[0].ID)
	c.activeID, c.cancel = rec.ID, func() { t.Fatal("export cancelled the active session") }
	tapMenuItem(t, open(), c.T("export.title"))
	export := cv.Overlays().Top().(*modal)
	test.Tap(export.cancel)
	require.Equal(t, rec, c.records[0])
	menu := open()
	tapMenuItem(t, menu, c.T("network.disconnectFirst"))
	require.Same(t, menu, controls[*widget.PopUpMenu](cv.Overlays().Top())[0])
	menu.Dismiss()
	require.Nil(t, cv.Overlays().Top())
}

func labelText(root fyne.CanvasObject) string {
	var values []string
	for _, label := range controls[*widget.Label](root) {
		values = append(values, label.Text)
	}
	return strings.Join(values, "\n")
}

func TestGatewayLookup(t *testing.T) {
	c := editingClient(t)
	d := &localapi.Destination{IP: netip.MustParseAddr("192.0.2.1"), Kind: "downstream"}
	result := func() string { return labelText(c.destinationView(d)) }
	require.Contains(t, result(), c.T("lookup.unmatched"))
	d.Route = &waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("0.0.0.0/0")}
	require.Contains(t, result(), c.T("lookup.waiting"))
	d.Gateway = &waysplice.PeerID{1}
	d.PathPolicy = &localapi.PathPolicy{Configured: "direct-only", Effective: "blocked"}
	require.Contains(t, result(), c.T("lookup.blocked"))
	require.Contains(t, result(), c.T("label.direct-only")+" → "+c.T("label.blocked"))
	d.Observations = []waysplice.IPObservation{{Peer: *d.Gateway, Source: "introduction", Decision: "discovered"}}
	d.Observations[0].Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	require.Contains(t, result(), "10.13.0.1")
	d.PathPolicy = &localapi.PathPolicy{Configured: "auto", Effective: "relay-only"}
	d.Observations[0].RouteState, d.Observations[0].RouteCost = "preferred", 7*time.Millisecond
	require.Contains(t, result(), c.T("lookup.preferred"))
	require.Contains(t, result(), c.T("lookup.cost", "7ms"))
	d.Paths = []waysplice.DestinationPath{{
		PathStatus: waysplice.PathStatus{Active: true, Transport: "relay", Circuit: []waysplice.PeerID{{2}, {3}, {1}}, FirstHop: &waysplice.RelayHop{}},
		Eligible:   true, Selected: true,
	}}
	d.Path = &d.Paths[0].PathStatus
	d.Path.FirstHop.Addresses.IPv4 = netip.MustParseAddr("10.13.0.3")
	d.Path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	require.Contains(t, result(), d.Path.Addresses.IPv4.String())
	require.Contains(t, result(), c.T("count.hops", 1))
	require.Contains(t, result(), c.T("route.via", "10.13.0.3"))
	d.IP = netip.MustParseAddr("2001:db8::1")
	d.Route.Prefix = netip.MustParsePrefix("::/0")
	d.Path.Addresses.IPv6 = netip.MustParseAddr("fd13::1")
	d.Path.FirstHop.Addresses.IPv6 = netip.MustParseAddr("fd13::3")
	d.Observations[0].Addresses = d.Path.Addresses
	require.Contains(t, result(), "fd13::1  ·  "+c.T("lookup.cost", "7ms"))
	require.Contains(t, result(), c.T("route.via", "fd13::3"))
	addrs := d.Observations[0].Addresses
	d.Paths = []waysplice.DestinationPath{
		{PathStatus: waysplice.PathStatus{Active: true, Transport: "udp", Addresses: addrs, Endpoint: netip.MustParseAddrPort("192.0.2.2:4242")}},
		{PathStatus: waysplice.PathStatus{Transport: "tcp", Addresses: addrs, Endpoint: netip.MustParseAddrPort("[2001:db8::2]:4242"), Preference: "peer", ReceiveBytesPerSecond: 4096}, Eligible: true, Selected: true},
	}
	d.Path = &d.Paths[0].PathStatus
	text := result()
	require.Contains(t, text, c.T("paths.endpoint", d.Path.Endpoint.String()))
	require.Contains(t, text, "UDP IPv4")
	require.Contains(t, text, "TCP IPv6")
	require.Contains(t, text, c.T("paths.incoming"))
	require.Contains(t, text, c.translateLabel("peer preference"))
	require.Contains(t, text, formatBytes(4096))
	require.Contains(t, text, c.T("lookup.ineligible"))
	require.Equal(t, 1, strings.Count(text, c.T("lookup.target")))
	d.Paths[1].Candidate, d.Paths[1].Selected = true, false
	require.Contains(t, result(), c.T("lookup.candidate"))
	require.NotContains(t, result(), c.T("lookup.target"))
	d = &localapi.Destination{IP: netip.MustParseAddr("10.13.0.200"), Kind: "anycast"}
	require.Contains(t, result(), c.T("lookup.noInstances"))
	d = &localapi.Destination{IP: c.records[0].Info.Member.IPv4, Kind: "primary", Local: true}
	require.Contains(t, result(), c.T("lookup.local"))
}

func TestImportConfirmation(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice")}
	rec := profile.Record{Name: "研发内网"}
	rec.Info.Root = strings.Repeat("12ab", 16)
	c.confirmImport(rec, nil, false)
	overlay := c.page.content
	confirm := button(t, overlay, c.T("import.confirm"))
	require.Contains(t, copyValues(t, app, overlay), rec.Info.Root)
	name := controls[*formEntry](overlay)[0]
	for _, value := range []string{"  ", strings.Repeat("名", 129)} {
		name.SetText(value)
		require.True(t, confirm.Disabled())
	}
	name.SetText("研发")
	require.False(t, confirm.Disabled())
	test.Tap(button(t, overlay, c.T("action.cancel")))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.discard")))
	require.Empty(t, c.records)
}

func TestEditForwardPreservesTargetOnDirectionSwitch(t *testing.T) {
	c := editingClient(t)
	rec := c.records[0]
	rec.Profile.Forwards = []service.ForwardRule{{
		Direction: "host_to_mesh",
		Protocol:  "tcp",
		Listen:    "127.0.0.1:0",
		Target:    "10.13.0.5:8080",
	}}
	var applied service.ForwardRule
	c.editForward(rec, 0, func(rule service.ForwardRule) { applied = rule })

	overlay := c.page.content
	sel := controls[*widget.Select](overlay)
	entries := controls[*formEntry](overlay)
	sel[0].SetSelectedIndex(1)
	require.Equal(t, "10.13.0.5", entries[1].Text)
	require.Equal(t, "8080", entries[2].Text)
	entries[1].SetText("invalid")
	test.Tap(c.page.submit)
	require.Empty(t, applied.Target)
	entries[1].SetText("127.0.0.1:8000")
	test.Tap(c.page.submit)
	require.Equal(t, service.ForwardRule{Direction: "mesh_to_host", Protocol: "tcp", Listen: "10.13.0.2:0", Target: "127.0.0.1:8000"}, applied)
}

func TestCancelSettingsPreservesNetwork(t *testing.T) {
	c := editingClient(t)
	rec := &c.records[0]
	c.activeID, c.cancel = rec.ID, func() { t.Fatal("cancelled the active network") }
	rec.DNS = profile.DNS{Servers: []string{"10.13.0.3"}, Search: []string{"dev.example"}}
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.2:443"}}
	c.connectionSettings(*rec)
	overlay := c.page.content
	mode := controls[*widget.RadioGroup](overlay)[0]
	dns := controls[*formEntry](overlay)
	dns[0].SetText("10.13.0.4")
	mode.SetSelected(c.T("network.forward"))
	test.Tap(button(t, overlay, c.T("action.edit")))
	cv := c.window.Canvas()
	child := c.page.content
	require.NotSame(t, overlay, child)
	controls[*formEntry](child)[1].SetText("10.13.0.6:443")
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	test.Tap(button(t, cv.Overlays().Top(), c.T("action.discard")))
	require.Same(t, overlay, c.page.content)
	test.Tap(button(t, overlay, c.T("action.edit")))
	child = c.page.content
	require.Equal(t, "10.13.0.2", controls[*formEntry](child)[1].Text)
	test.Tap(button(t, child, c.T("action.cancel")))
	test.Tap(button(t, overlay, c.T("action.delete")))
	test.Tap(button(t, overlay, c.T("action.restore", c.T("settings.mode"))))
	require.Equal(t, "VPN", mode.Selected)
	mode.SetSelected(c.T("network.forward"))
	test.Tap(button(t, overlay, c.T("action.undo")))
	require.Contains(t, labelText(overlay), "10.13.0.2:443")
	test.Tap(button(t, overlay, c.T("action.delete")))
	mode.SetSelected("VPN")
	require.Equal(t, "10.13.0.4", dns[0].Text)
	test.Tap(button(t, overlay, c.T("action.cancel")))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.discard")))
	require.Equal(t, "10.13.0.2:443", rec.Profile.Forwards[0].Target)
	require.Equal(t, []string{"10.13.0.3"}, rec.DNS.Servers)
	require.Nil(t, cv.OnTypedKey())
}

func TestLookupFollowsCurrentQuery(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "dev", cancel: func() {}, commands: make(chan platform.Command, 2)}
	c.update.Result.Snapshot.Node.Started = true
	c.lookup("dev", netip.Addr{})
	overlay := c.page.content
	input := controls[*formEntry](overlay)[0]
	query := button(t, overlay, c.T("lookup.query"))
	input.SetText("10.13.0.5")
	test.Tap(query)
	input.SetText("10.13.0.6")
	test.Tap(query)
	require.Len(t, c.commands, 2)
	first, second := <-c.commands, <-c.commands
	for _, cmd := range []platform.Command{second, first} {
		var result platform.Result
		result.Destination = &localapi.Destination{IP: cmd.IP, Kind: "primary"}
		cmd.Reply(result, nil)
	}
	require.Contains(t, labelText(overlay), "10.13.0.6")
	c.showState(platform.Update{State: platform.Stopping})
	require.True(t, query.Disabled())
	require.Contains(t, labelText(overlay), c.T("lookup.previous"))
	require.Contains(t, labelText(overlay), "10.13.0.6")
	u := platform.Update{State: platform.Waiting}
	u.Result.Snapshot.Node.Started = true
	c.commands = make(chan platform.Command, 1)
	c.showState(u)
	require.False(t, query.Disabled())
	input.SetText("fd13::7")
	input.OnSubmitted(input.Text)
	cmd := <-c.commands
	require.Equal(t, netip.MustParseAddr("fd13::7"), cmd.IP)
	c.popPages(nil)
	cmd.Reply(platform.Result{}, context.Canceled)
	require.Empty(t, c.subscribers)
}

func TestTopologyParallelObservations(t *testing.T) {
	a, b, h, j := waysplice.PeerID{1}, waysplice.PeerID{2}, waysplice.PeerID{3}, waysplice.PeerID{4}
	snap := waysplice.TopologySnapshot{Reports: []waysplice.TopologyReport{
		{Peer: a, Paths: []waysplice.TopologyPath{
			{Peer: b, Evidence: "both"},
			{Peer: b, Circuit: []waysplice.PeerID{a, h, b}, Evidence: "both"},
		}},
		{Peer: b, Paths: []waysplice.TopologyPath{
			{Peer: a, Circuit: []waysplice.PeerID{b, j, a}, Evidence: "conflict"},
		}},
	}}
	for range 2 {
		m := indexTopology(&snap)
		require.Equal(t, map[topologyLink]bool{{a, b, false}: false, {a, b, true}: true}, m.partial)
		slices.Reverse(snap.Reports)
	}
}

func TestTopologySelectionAndGrantChange(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "one", cancel: func() {}, commands: make(chan platform.Command, 2)}
	update := platform.Update{State: platform.Waiting}
	node := &update.Result.Snapshot.Node
	node.Started, node.Ready, node.TopologyRead = true, true, true
	node.Instance, node.GrantSerial = waysplice.InstanceID{1}, "1"
	c.showState(update)
	c.paths("one")
	test.Tap(button(t, c.page.content, c.T("topology.title")))
	page := c.page.content
	refresh := button(t, page, c.T("topology.refresh"))
	require.True(t, refresh.Disabled())
	require.Len(t, c.commands, 1)
	request := <-c.commands
	require.Equal(t, platform.QueryTopology, request.Topology)
	a, h, b, d := waysplice.PeerID{1}, waysplice.PeerID{2}, waysplice.PeerID{3}, waysplice.PeerID{4}
	snap := &waysplice.TopologySnapshot{Observer: a, Missing: []waysplice.PeerID{d}, Partial: true}
	for i, peer := range []waysplice.PeerID{a, h, b} {
		r := waysplice.TopologyReport{Peer: peer, Instance: waysplice.InstanceID{byte(i + 1)}, SampledAt: time.Now()}
		r.Addresses.IPv4 = netip.AddrFrom4([4]byte{10, 13, 0, byte(i + 1)})
		r.Addresses.IPv6 = netip.AddrFrom16([16]byte{0xfd, 0x13, 15: byte(i + 1)})
		snap.Reports = append(snap.Reports, r)
	}
	snap.Reports[0].Paths = []waysplice.TopologyPath{
		{Peer: b, Circuit: []waysplice.PeerID{a, h, b}, Active: true, Outgoing: true, Transport: "tcp", Measured: true, RTT: 28 * time.Millisecond, Evidence: "both"},
		{Peer: b, Transport: "udp", UnderlayIPv6: true, Evidence: "both"},
		{Peer: d, Transport: "tcp", Evidence: "single"},
	}
	snap.Reports[0].Paths[2].Addresses.IPv4 = netip.MustParseAddr("10.13.0.4")
	snap.Reports[2].Paths = []waysplice.TopologyPath{
		{Peer: a, Active: true, Transport: "udp", UnderlayIPv6: true, Measured: true, RTT: 19 * time.Millisecond, Evidence: "both"},
		{Peer: a, Circuit: []waysplice.PeerID{b, h, a}, Transport: "tcp", Evidence: "both"},
	}
	snap.Reports[1].Paths = []waysplice.TopologyPath{{Peer: b, Transport: "tcp", Evidence: "both"}}
	snap.Reports[2].Paths = append(snap.Reports[2].Paths, waysplice.TopologyPath{Peer: h, Transport: "tcp", Evidence: "both"})
	request.Reply(platform.Result{Topology: snap}, nil)
	require.False(t, refresh.Disabled())
	require.Contains(t, labelText(page), "10.13.0.1 → 10.13.0.2 → 10.13.0.3")
	require.Contains(t, labelText(page), "19ms")
	require.Contains(t, labelText(page), "28ms")
	graph := controls[*topologyGraph](page)[0]
	for _, edge := range graph.edges {
		if edge.a == h && edge.b == b {
			graph.Tapped(&fyne.PointEvent{Position: fyne.NewPos((edge.line.Position1.X+edge.line.Position2.X)/2, (edge.line.Position1.Y+edge.line.Position2.Y)/2)})
		}
	}
	require.Equal(t, "10.13.0.2", controls[*widget.Select](page)[0].Selected)
	test.Tap(button(t, page, "10.13.0.1"))
	test.Tap(button(t, page, "10.13.0.4"))
	require.Contains(t, labelText(page), c.T("topology.single"))
	require.Contains(t, labelText(page), c.T("topology.missing"))
	selects := controls[*widget.Select](page)
	require.Len(t, selects, 2)
	selects[0].SetSelected("10.13.0.2")
	require.Contains(t, labelText(page), c.T("topology.unlinked"))
	test.Tap(refresh)
	require.Len(t, c.commands, 1)
	snap.Reports[1].Addresses.IPv4 = netip.MustParseAddr("10.13.0.10")
	snap.Reports[1].Conflict = true
	(<-c.commands).Reply(platform.Result{Topology: snap}, nil)
	selects = controls[*widget.Select](page)
	require.Equal(t, "10.13.0.10", selects[0].Selected)
	require.Equal(t, "10.13.0.1", selects[1].Selected)
	require.Contains(t, labelText(page), c.T("topology.conflict"))
	require.Contains(t, labelText(page), c.T("label.unknown"))
	test.Tap(refresh)
	require.Len(t, c.commands, 1)
	late := <-c.commands
	node.TopologyRead = false
	c.showState(update)
	require.True(t, refresh.Disabled())
	require.Empty(t, controls[*topologyGraph](page))
	require.Contains(t, labelText(page), c.T("error.ended"))
	node.TopologyRead = true
	node.GrantSerial = "2"
	c.showState(update)
	test.Tap(refresh)
	require.Len(t, c.commands, 1)
	late.Reply(platform.Result{Topology: snap}, nil)
	require.True(t, refresh.Disabled())
	require.Empty(t, controls[*topologyGraph](page))
	(<-c.commands).Reply(platform.Result{Topology: snap}, nil)
	require.False(t, refresh.Disabled())
	require.Len(t, controls[*topologyGraph](page), 1)
}

func TestPathDetailsSurviveUpdates(t *testing.T) {
	app := testApp(t)
	c := &client{Language: "zh-Hans", app: app, window: app.NewWindow("Waysplice"), activeID: "one"}
	path := waysplice.PathStatus{Transport: "relay", Peer: waysplice.PeerID{1}, Circuit: []waysplice.PeerID{{3}, {2}, {1}}, RTT: time.Millisecond}
	path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	path.Addresses.IPv6 = netip.MustParseAddr("fd13::1")
	update := platform.Update{State: platform.Waiting}
	update.Result.Paths = []waysplice.PathStatus{path}
	c.cancel = func() {}
	c.commands = make(chan platform.Command, 1)
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	c.paths("one")
	overlay := c.page.content
	details := controls[*widget.Accordion](overlay)[0]
	details.Open(0)
	path.Groups = []string{"Engineering"}
	relay := waysplice.PathStatus{Transport: "udp", Peer: waysplice.PeerID{2}, Endpoint: netip.MustParseAddrPort("192.0.2.1:4242")}
	relay.Addresses.IPv4 = netip.MustParseAddr("10.13.0.2")
	path.FirstHop = &waysplice.RelayHop{Addresses: relay.Addresses, Transport: "tcp", Endpoint: netip.MustParseAddrPort("[2001:db8::2]:4242")}
	update.Result.Snapshot.Advertised = []waysplice.Endpoint{{Network: "udp", Address: netip.MustParseAddrPort("[2001:db8::3]:32123")}}
	update.Result.Paths = []waysplice.PathStatus{path, relay}
	c.showState(update)
	require.Contains(t, labelText(overlay), "udp://[2001:db8::3]:32123")
	require.Contains(t, labelText(overlay), "TCP IPv6")
	require.Contains(t, labelText(overlay), "UDP IPv4")
	require.True(t, details.Items[0].Open)
	require.Contains(t, labelText(overlay), "Engineering")
	require.Contains(t, labelText(overlay), c.T("route.via", relay.Addresses.IPv4.String()))
	update.Result.Paths[0].FirstHop = &waysplice.RelayHop{Addresses: relay.Addresses, Transport: "udp", Endpoint: relay.Endpoint}
	c.showState(update)
	require.Contains(t, labelText(overlay), c.T("paths.firstHop", "UDP IPv4  "+relay.Endpoint.String()))
	update.Result.Paths[0].LastSwitch = time.Now()
	update.Result.Paths[0].SwitchReason = "load rollback"
	c.showState(update)
	require.Contains(t, labelText(overlay), "带载表现变差，已回退")
	update.Result.Paths[0].RTT = 23 * time.Millisecond
	c.showState(update)
	require.Contains(t, labelText(overlay), "23ms")
	update.Result.Paths[0].Sending = true
	c.showState(update)
	require.Contains(t, labelText(overlay), "分担")
	update.Result.Paths[0].DeliveryBytesPerSecond = 2048
	c.showState(update)
	require.Contains(t, labelText(overlay), "2.0 KiB/s")
	update.Result.Paths[0].Sending = false
	update.Result.Paths[0].Degraded = true
	c.showState(update)
	require.Contains(t, labelText(overlay), c.T("paths.degraded"))
	require.True(t, details.Items[0].Open)
	test.Tap(button(t, overlay, "IPv6"))
	require.Len(t, c.commands, 1)
	require.Equal(t, path.Addresses.IPv6, (<-c.commands).IP)
	cv := c.window.Canvas()
	cv.OnTypedKey()(&fyne.KeyEvent{Name: mobile.KeyBack})
	require.Same(t, overlay, c.page.content)
	require.True(t, details.Items[0].Open)
	details.Open(1)
	update.Result.Paths[0].NodeSerial = "1234abcd"
	c.showState(update)
	require.True(t, details.Items[1].Open)
	require.Contains(t, labelText(overlay), relay.Peer.String())
	for _, label := range controls[*widget.Label](overlay) {
		if label.Text == "1234abcd" {
			for _, child := range test.WidgetRenderer(label).Objects() {
				if selectable, ok := child.(fyne.DoubleTappable); ok {
					test.DoubleTap(selectable)
				}
			}
		}
	}
	update.Result.Paths[0].Groups = []string{"Ops"}
	c.showState(update)
	var selected string
	for _, label := range controls[*widget.Label](overlay) {
		selected += label.SelectedText()
	}
	require.Equal(t, "1234abcd", selected)
	cv.OnTypedKey()(&fyne.KeyEvent{Name: fyne.KeyEscape})
	require.Empty(t, c.subscribers)
}

type shortExport struct {
	fyne.URIWriteCloser
	closed bool
}

func (s *shortExport) Write(data []byte) (int, error) { return len(data) - 1, nil }
func (s *shortExport) Close() error                   { s.closed = true; return nil }

func TestExportWrite(t *testing.T) {
	out := new(shortExport)
	partial := []byte("yaml")
	require.ErrorIs(t, writeExport(out, partial, false), io.ErrShortWrite)
	require.Equal(t, make([]byte, len(partial)), partial)
	require.True(t, out.closed)
	path := filepath.Join(t.TempDir(), "office.yml")
	writer, err := storage.Writer(storage.NewFileURI(path))
	require.NoError(t, err)
	secret := []byte("deployment")
	require.NoError(t, writeExport(writer, secret, true))
	require.Equal(t, make([]byte, len(secret)), secret)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "deployment", string(data))
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
}
