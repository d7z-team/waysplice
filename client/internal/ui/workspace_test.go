package ui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"gopkg.d7z.net/waysplice/client/internal/platform"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/examples/demo"
	"gopkg.d7z.net/waysplice/pki"
	"gopkg.d7z.net/waysplice/service"

	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/stretchr/testify/require"
)

func TestSwitchEncryptedNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		files, err := demo.CredentialFiles(opts[0].Auth)
		require.NoError(t, err)
		key, err := pki.ParseKeyPEM(files["pki/node.key"], "")
		require.NoError(t, err)
		encrypted, err := pki.EncodeKeyPEM(key, "alice secret")
		require.NoError(t, err)
		member, err := profile.ImportProfile(t.Context(), service.Profile{
			Config: []byte("interface: {mode: netstack}"), Root: files["pki/root.pem"], Node: files["pki/node.pem"], Grant: files["pki/grant.pem"], Key: encrypted,
		}, nil)
		require.NoError(t, err)
		member.ID = "Alice"
		c.records = append(c.records, member)
		c.showHome()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.cancel = cancel
		c.commands = make(chan platform.Command)
		c.activeID = c.records[0].ID
		c.connectRecord(member)
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.switch")))
		unlock := c.window.Canvas().Overlays().Top()
		field := controls[*formEntry](unlock)[0]
		field.SetText("wrong")
		test.Tap(button(t, unlock, c.T("action.connect")))
		synctest.Wait()
		require.NoError(t, ctx.Err())
		require.Empty(t, field.Text)
		field.SetText("alice secret")
		test.Tap(button(t, unlock, c.T("action.connect")))
		synctest.Wait()
		require.ErrorIs(t, ctx.Err(), context.Canceled)
		c.finishSession(ctx, errors.Join(ctx.Err(), service.ErrDeviceCleanup), false)
		require.Equal(t, platform.Failed, c.update.State)
		require.ErrorIs(t, c.history.failure, service.ErrDeviceCleanup)
		require.Empty(t, c.activeID)
		require.Nil(t, c.sessionKey)
		require.Equal(t, encrypted, c.records[1].Profile.Key)
	})
}

func TestReloadWorkingDirectory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		r, err := profile.NewRequest("Personal", "ed25519", "")
		require.NoError(t, err)
		require.NoError(t, c.store.Save(&r))
		c.records = []profile.Record{r}
		c.showHome()
		require.NoError(t, os.WriteFile(filepath.Join(c.store.Dir, "networks", r.ID, "client.yml"), []byte("name: Work\n"), 0o600))
		c.applicationSettings()
		c.cancel = func() {}
		c.notify()
		test.Tap(button(t, c.page.content, c.T("workspace.reload")))
		synctest.Wait()
		require.Equal(t, "Personal", c.records[0].Name)
		c.cancel = nil
		c.notify()
		test.Tap(button(t, c.page.content, c.T("workspace.reload")))
		synctest.Wait()
		require.Nil(t, c.page)
		require.Equal(t, "Work", c.records[0].Name)
		require.Equal(t, r.ID, c.viewingID)

		replacement, err := profile.NewRequest("Replacement", "ed25519", "")
		require.NoError(t, err)
		require.NoError(t, c.store.Save(&replacement))
		require.NoError(t, os.Remove(filepath.Join(c.store.Dir, "networks", r.ID, "pki", "node.key")))
		c.applicationSettings()
		test.Tap(button(t, c.page.content, c.T("workspace.reload")))
		synctest.Wait()
		require.Len(t, c.records, 1)
		require.Equal(t, replacement.ID, c.viewingID)
		require.NotNil(t, c.window.Canvas().Overlays().Top())
	})
}

func TestDeleteNetworkUpdatesSelectionAfterCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		first, err := profile.NewRequest("One", "ed25519", "")
		require.NoError(t, err)
		second, err := profile.NewRequest("Two", "ed25519", "")
		require.NoError(t, err)
		require.NoError(t, c.store.Save(&first))
		require.NoError(t, c.store.Save(&second))
		c.records = []profile.Record{first, second}
		c.selectNetwork(first.ID)
		c.history = sessionHistory{networkID: first.ID}
		c.deleteNetwork(first)
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.delete")))
		synctest.Wait()
		require.False(t, c.busy)
		require.Equal(t, second.ID, c.viewingID)
		require.Empty(t, c.history.networkID)
		records, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Equal(t, []profile.Record{second}, records)
		require.Equal(t, records, c.records)
	})
}

func TestCopyAndPasteConfiguration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		deployment := editorDeployment(t, opts[0].Auth, "interface: {mode: vpn}\ntransport: {listen: {automatic: true}}")
		rec, err := profile.ImportProfile(t.Context(), deployment, nil)
		require.NoError(t, err)
		rec.Profile.Overrides.Relay = new(true)
		c.records = nil
		c.showHome()
		cv := c.window.Canvas()
		c.app.Clipboard().SetContent("old")
		c.exportProfile(rec, true)
		test.Tap(button(t, cv.Overlays().Top(), c.T("action.cancel")))
		require.Equal(t, "old", c.app.Clipboard().Content())
		c.exportProfile(rec, true)
		test.Tap(button(t, cv.Overlays().Top(), c.T("export.copy")))
		synctest.Wait()
		data, err := rec.Deployment().ExportYAML()
		require.NoError(t, err)
		require.Equal(t, string(data), c.app.Clipboard().Content())
		c.importConfig(nil, false)
		test.Tap(button(t, cv.Overlays().Top(), c.T("import.paste")))
		synctest.Wait()
		require.Empty(t, c.records)
		submitPage(t, c)
		saved, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Len(t, saved, 1)
		require.Equal(t, rec.Profile.Key, saved[0].Profile.Key)
		require.True(t, saved[0].Settings().Relay)
		c.identityDetails(saved[0])
		test.Tap(button(t, c.page.content, c.T("action.copy")))
		synctest.Wait()
		public, err := service.ReadProfile(strings.NewReader(c.app.Clipboard().Content()))
		require.NoError(t, err)
		require.Empty(t, public.Config)
		require.Empty(t, public.Key)
		require.Equal(t, rec.Profile.Grant, public.Grant)
		require.Equal(t, rec.Profile.Node, public.Node)
		require.Equal(t, rec.Profile.Root, public.Root)
	})
}

func TestManageNetworkGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		c.records = nil
		for _, name := range []string{"Alice", "Bob"} {
			r, err := profile.NewRequest(name, "ed25519", "")
			require.NoError(t, err)
			r.Group = "Team"
			require.NoError(t, c.store.Save(&r))
			c.records = append(c.records, r)
		}
		c.selectNetwork(c.records[0].ID)
		tapRow(t, c.nav.sidebar, "Team")
		require.True(t, c.collapsed["Team"])
		search := controls[*formEntry](c.nav.sidebar)[0]
		search.SetText("bob")
		tapRow(t, c.nav.sidebar, "Bob")
		require.Equal(t, c.records[1].ID, c.viewingID)
		manage := func(action string) {
			tapRow(t, c.nav.sidebar, c.T("group.manage"))
			tapMenuItem(t, controls[*widget.PopUpMenu](c.window.Canvas().Overlays().Top())[0], c.T(action))
		}
		manage("group.rename")
		controls[*formEntry](c.page.content)[0].SetText("Office")
		submitPage(t, c)
		for _, rec := range c.records {
			require.Equal(t, "Office", rec.Group)
		}
		manage("group.dissolve")
		test.Tap(c.window.Canvas().Overlays().Top().(*modal).submit)
		synctest.Wait()
		stored, err := c.store.Load(t.Context())
		require.NoError(t, err)
		require.Equal(t, c.records, stored)
		for _, rec := range stored {
			require.Empty(t, rec.Group)
		}
	})
}

func TestChaosSigningModeDuringSessionCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := editingClient(t)
		c.store.Dir = t.TempDir()
		opts, err := demo.NodeOptions(demo.NewHost(2))
		require.NoError(t, err)
		rec, err := profile.ImportProfile(t.Context(), editorDeployment(t, opts[0].Auth, "interface: {mode: vpn}"), nil)
		require.NoError(t, err)
		require.NoError(t, c.store.Save(&rec))
		c.records = []profile.Record{rec}
		c.selectNetwork(rec.ID)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.cancel, c.activeID = cancel, rec.ID
		c.commands = make(chan platform.Command)
		c.groupForm(c.records, false)
		controls[*formEntry](c.page.content)[0].SetText("Team")
		submitPage(t, c)
		require.NoError(t, ctx.Err())
		require.Equal(t, rec.ID, c.activeID)
		c.applicationSettings()
		tapRow(t, c.page.content, c.T("mode.signing"))
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("mode.enable")))
		require.ErrorIs(t, ctx.Err(), context.Canceled)
		c.changeSigningMode(true)
		pref := prefSigningOnly + c.store.Dir
		require.False(t, c.app.Preferences().Bool(pref))
		c.finishSession(ctx, service.ErrDeviceCleanup, false)
		require.False(t, c.signingOnly)
		require.False(t, c.app.Preferences().Bool(pref))
		require.ErrorIs(t, c.history.failure, service.ErrDeviceCleanup)
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.close")))
		ctx, cancel = context.WithCancel(t.Context())
		defer cancel()
		c.cancel, c.activeID = cancel, rec.ID
		c.commands = make(chan platform.Command)
		c.changeSigningMode(true)
		c.finishSession(ctx, ctx.Err(), false)
		synctest.Wait()
		require.True(t, c.app.Preferences().Bool(pref))
		require.NotNil(t, c.page.refreshSigning)
		require.Empty(t, c.records)
		c.connectRecord(rec)
		require.Nil(t, c.cancel)
		tapRow(t, c.nav.sidebar, c.T("ca.manage"))
		require.True(t, c.signingView.manage)
		tapRow(t, c.nav.sidebar, c.T("preferences.title"))
		c.chooseLanguage("de")
		require.NotNil(t, c.page.refreshPreferences)
		require.Equal(t, c.T("ca.manage"), c.page.parent.title.Text)
		tapRow(t, c.page.content, c.T("mode.signing"))
		synctest.Wait()
		require.False(t, c.signingOnly)
		require.False(t, c.app.Preferences().Bool(pref))
		require.Nil(t, c.cancel)
		require.Len(t, c.records, 1)
		require.Equal(t, "Team", c.records[0].Group)
		require.Equal(t, rec.ID, c.viewingID)
	})
}
