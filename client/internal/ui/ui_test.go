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

func TestClientActions(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	app.Settings().SetTheme(palette{theme.DefaultTheme()})
	c := &client{app: app, window: app.NewWindow("Waysplice")}
	r := profile.Record{ID: "demo-id", Name: "demo"}
	r.Info.Member.IPv4 = netip.MustParseAddr("10.13.0.2")
	r.Info.Member.IPv6 = netip.MustParseAddr("fd13::2")
	r.Info.NodeExpires = time.Now().Add(30 * 24 * time.Hour)
	r.Info.GrantExpires = r.Info.NodeExpires

	content := container.NewVBox()
	c.dashboard(content, r)
	c.window.SetContent(content)

	var lookup, toggle *widget.Button
	var copies []string
	for _, b := range controls[*widget.Button](content) {
		switch b.Text {
		case "查询目标 IP":
			lookup = b
		case "连接":
			toggle = b
		case "":
			if b.Icon != nil && b.Icon.Name() == theme.ContentCopyIcon().Name() {
				test.Tap(b)
				copies = append(copies, app.Clipboard().Content())
			}
		}
	}
	require.ElementsMatch(t, []string{"10.13.0.2", "fd13::2"}, copies)
	require.NotNil(t, lookup)
	require.NotNil(t, toggle)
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
	for _, b := range controls[*widget.Button](view) {
		if b.Icon != nil && b.Icon.Name() == theme.ContentCopyIcon().Name() {
			test.Tap(b)
			if app.Clipboard().Content() == "127.0.0.1:44110" {
				return
			}
		}
	}
	t.Fatal("cannot copy allocated port")
}

func TestSwitchNetworkPreservesActiveConnection(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	app.Settings().SetTheme(palette{theme.DefaultTheme()})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	c := client{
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
	c.window.Resize(fyne.NewSize(924, 684))
	c.showHome()
	update := platform.Update{State: platform.Waiting}
	update.Result.Snapshot.Node.Started = true
	c.showState(update)
	require.False(t, button(t, c.window.Content(), "诊断").Disabled())
	for _, row := range controls[*rowButton](c.window.Content()) {
		if row.title == "two" {
			position := app.Driver().AbsolutePositionForObject(row)
			test.TapCanvas(c.window.Canvas(), position.Add(fyne.NewPos(row.Size().Width/2, row.Size().Height/2)))
			break
		}
	}

	require.Equal(t, "id-2", c.viewingID)
	require.Equal(t, "id-1", c.activeID)
	require.NoError(t, ctx.Err())
	require.NotEmpty(t, c.events)
	require.True(t, button(t, c.window.Content(), "诊断").Disabled())
	require.True(t, button(t, c.window.Content(), "查询目标 IP").Disabled())
	test.Tap(button(t, c.window.Content(), "切换连接"))
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), "取消"))
	require.NoError(t, ctx.Err())
	c.cancel, c.activeID = nil, ""
	c.showState(platform.Update{State: platform.Idle})
	require.False(t, button(t, c.window.Content(), "连接").Disabled())
	c.switchTo("id-1")
	require.False(t, button(t, c.window.Content(), "诊断").Disabled())
}

func TestCloseWithUnavailableTray(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	app.Preferences().SetString(prefCloseAction, "tray")
	c := client{app: app, window: app.NewWindow("Waysplice"), cancel: cancel}
	c.handleClose()
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), "取消"))
	require.NoError(t, ctx.Err())
	c.handleClose()
	test.Tap(button(t, c.window.Canvas().Overlays().Top(), "断开并退出"))
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NotNil(t, c.afterStop)
}

func TestGatewayLookup(t *testing.T) {
	d := &localapi.Destination{IP: netip.MustParseAddr("192.0.2.1"), Kind: "downstream"}
	require.Contains(t, destinationText(d), "未匹配导入路由")
	d.Route = &waysplice.ImportedRoute{Prefix: netip.MustParsePrefix("0.0.0.0/0")}
	require.Contains(t, destinationText(d), "等待网关通告")
	d.Gateway = &waysplice.PeerID{1}
	d.Path = &waysplice.PathStatus{Transport: "relay", Circuit: []waysplice.PeerID{{2}, {3}, {1}}, RTT: 400 * time.Microsecond}
	d.Path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	out := destinationText(d)
	require.Contains(t, out, "10.13.0.1  ·  1 跳中继  ·  <1ms")
}

func TestFormatting(t *testing.T) {
	require.Equal(t, "<1ms", formatRTT(200*time.Microsecond))
	require.Equal(t, "12ms", formatRTT(12*time.Millisecond))
	require.Equal(t, "512 B", formatBytes(512))
	require.Equal(t, "2.0 KiB", formatBytes(2048))
	require.Equal(t, "01:05", formatDuration(65*time.Second))
	require.Equal(t, "1:01:01", formatDuration(3661*time.Second))
}

func TestImportConfirmation(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	c := &client{app: app, window: app.NewWindow("Waysplice")}
	rec := profile.Record{Name: "研发内网"}
	rec.Info.Root = strings.Repeat("12ab", 16)
	c.confirmImport(rec, false)
	overlay := c.window.Canvas().Overlays().Top()
	confirm := button(t, overlay, "确认导入")
	for _, b := range controls[*widget.Button](overlay) {
		if b.Icon != nil && b.Icon.Name() == theme.ContentCopyIcon().Name() {
			test.Tap(b)
		}
	}
	require.Equal(t, rec.Info.Root, app.Clipboard().Content())
	name := controls[*widget.Entry](overlay)[0]
	for _, value := range []string{"  ", strings.Repeat("名", 129)} {
		name.SetText(value)
		require.True(t, confirm.Disabled())
	}
	name.SetText("研发")
	require.False(t, confirm.Disabled())
	test.Tap(button(t, overlay, "取消"))
	require.Empty(t, c.records)
}

func TestEditForwardPreservesTargetOnDirectionSwitch(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	app.Settings().SetTheme(palette{theme.DefaultTheme()})
	c := &client{app: app, window: app.NewWindow("Waysplice")}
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
	require.Len(t, sel, 1)
	require.Len(t, entries, 2)
	sel[0].SetSelected(toHost)
	require.Equal(t, "10.13.0.2:0", entries[0].Text)
	require.Equal(t, "10.13.0.5:8080", entries[1].Text)
	entries[1].SetText("invalid")
	test.Tap(button(t, overlay, "确定"))
	require.Empty(t, applied.Target)
	entries[1].SetText("127.0.0.1:8000")
	test.Tap(button(t, overlay, "确定"))
	require.Equal(t, service.ForwardRule{Direction: "mesh_to_host", Protocol: "tcp", Listen: "10.13.0.2:0", Target: "127.0.0.1:8000"}, applied)
}

func TestSettingsDraftAndReconnect(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	c := &client{app: app, window: app.NewWindow("Waysplice"), activeID: "dev", cancel: func() {}}
	c.window.Resize(fyne.NewSize(390, 844))
	rec := profile.Record{ID: "dev", DNS: profile.ParseDNS("10.13.0.3", "dev.example")}
	rec.Profile.Mode = service.ModeVPN
	rec.Info.Routes = []netip.Prefix{netip.MustParsePrefix("10.13.0.0/24")}
	rec.Profile.Forwards = []service.ForwardRule{{Direction: "host_to_mesh", Protocol: "tcp", Listen: "127.0.0.1:0", Target: "10.13.0.2:443"}}
	c.settings(rec)
	overlay := c.window.Canvas().Overlays().Top()
	mode := controls[*widget.RadioGroup](overlay)[0]
	save := button(t, overlay, "保存")
	dns := controls[*widget.Entry](overlay)
	require.Len(t, dns, 2)
	dns[1].SetText("Dev.Example.")
	require.Equal(t, "保存", save.Text)
	dns[0].SetText("10.13.0.4")
	require.Equal(t, "保存并重连", save.Text)
	mode.SetSelected("端口转发")
	test.Tap(button(t, overlay, "删除"))
	mode.SetSelected("VPN")
	require.Equal(t, "10.13.0.4", dns[0].Text)
	c.cancel, c.activeID = nil, ""
	c.showState(platform.Update{State: platform.Idle})
	require.Equal(t, "保存", save.Text)
	test.Tap(button(t, overlay, "取消"))
	require.Equal(t, "10.13.0.2:443", rec.Profile.Forwards[0].Target)
	require.Equal(t, []string{"10.13.0.3"}, rec.DNS.Servers)
	require.Empty(t, c.subscribers)
}

func TestLookupFollowsCurrentQuery(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	c := &client{app: app, window: app.NewWindow("Waysplice"), activeID: "dev", cancel: func() {}, commands: make(chan platform.Command, 2)}
	c.lookup("dev")
	overlay := c.window.Canvas().Overlays().Top()
	input := controls[*widget.Entry](overlay)[0]
	query := button(t, overlay, "查询")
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
			require.Equal(t, "连接已结束", label.Text)
			return
		}
	}
	t.Fatal("no lookup result")
}

func TestPathDetailsSurviveUpdates(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	c := &client{app: app, window: app.NewWindow("Waysplice"), activeID: "one"}
	path := waysplice.PathStatus{Transport: "udp", Peer: waysplice.PeerID{1}, Endpoint: netip.MustParseAddrPort("192.0.2.1:4242"), RTT: time.Millisecond}
	path.Addresses.IPv4 = netip.MustParseAddr("10.13.0.1")
	path.Addresses.IPv6 = netip.MustParseAddr("fd13::1")
	update := platform.Update{State: platform.Waiting}
	update.Result.Paths = []waysplice.PathStatus{path}
	c.showState(update)
	c.paths("one")
	overlay := c.window.Canvas().Overlays().Top()
	accordion := controls[*widget.Accordion](overlay)
	require.Len(t, accordion, 1)
	accordion[0].Open(0)
	update.Result.Paths[0].RTT = time.Second
	c.showState(update)
	after := controls[*widget.Accordion](overlay)
	require.Len(t, after, 1)
	require.True(t, after[0].Items[0].Open)
	test.Tap(button(t, overlay, "关闭"))
	c.paths("two")
	for _, label := range controls[*widget.Label](c.window.Canvas().Overlays().Top()) {
		if strings.Contains(label.Text, "连接此网络") {
			return
		}
	}
	t.Fatal("expected guidance for the inactive network")
}
