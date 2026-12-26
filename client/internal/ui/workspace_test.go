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
