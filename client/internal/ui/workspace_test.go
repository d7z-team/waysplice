package ui

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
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
		stopped := false
		c.cancel = func() { stopped = true }
		c.commands = make(chan platform.Command)
		c.activeID = c.records[0].ID
		c.connectRecord(member)
		test.Tap(button(t, c.window.Canvas().Overlays().Top(), c.T("action.switch")))
		unlock := c.window.Canvas().Overlays().Top()
		field := controls[*formEntry](unlock)[0]
		field.SetText("wrong")
		test.Tap(button(t, unlock, c.T("action.connect")))
		synctest.Wait()
		require.False(t, stopped)
		require.Empty(t, field.Text)
		field.SetText("alice secret")
		test.Tap(button(t, unlock, c.T("action.connect")))
		synctest.Wait()
		require.True(t, stopped)
		require.NotNil(t, c.afterStop)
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

func TestImportWorkspacePreservesLocalEdits(t *testing.T) {
	src, dst := profile.Store{Dir: t.TempDir()}, profile.Store{Dir: t.TempDir()}
	r, err := profile.NewRequest("Office", "ed25519", "")
	require.NoError(t, err)
	require.NoError(t, src.Save(&r))
	data, err := exportWorkspace(t.Context(), src.Dir)
	require.NoError(t, err)
	imported, err := importWorkspace(t.Context(), dst.Dir, data)
	require.NoError(t, err)
	require.Len(t, imported, 1)
	imported[0].Name = "Local"
	require.NoError(t, dst.Save(&imported[0]))
	_, err = importWorkspace(t.Context(), dst.Dir, data)
	require.ErrorIs(t, err, i18n.Problem{Code: "workspace.conflict"})
	loaded, err := dst.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, imported, loaded)
}
