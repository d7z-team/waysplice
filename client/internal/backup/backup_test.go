package backup

import (
	"io/fs"
	"testing"

	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"

	"github.com/stretchr/testify/require"
)

func TestImportWorkspacePreservesLocalEdits(t *testing.T) {
	src, dst := profile.Store{Dir: t.TempDir()}, profile.Store{Dir: t.TempDir()}
	r, err := profile.NewRequest("Office", "ed25519", "")
	require.NoError(t, err)
	r.Group = "Tests"
	require.NoError(t, src.Save(&r))
	data, err := Export(t.Context(), src.Dir)
	require.NoError(t, err)
	imported, err := Import(t.Context(), dst.Dir, data)
	require.NoError(t, err)
	require.Len(t, imported, 1)
	require.Equal(t, r.Group, imported[0].Group)
	imported[0].Name = "Local"
	require.NoError(t, dst.Save(&imported[0]))
	_, err = Import(t.Context(), dst.Dir, data)
	require.ErrorIs(t, err, fs.ErrExist)
	loaded, err := dst.Load(t.Context())
	require.NoError(t, err)
	require.Equal(t, imported, loaded)
}

func TestRestoreValidatesAllNetworksBeforeWriting(t *testing.T) {
	ctx := t.Context()
	src, dst := profile.Store{Dir: t.TempDir()}, profile.Store{Dir: t.TempDir()}
	r, err := profile.NewRequest("One", "ed25519", "")
	require.NoError(t, err)
	require.NoError(t, src.Save(&r))
	files, err := workspace.Snapshot(src.Dir)
	require.NoError(t, err)
	files["networks/Two/client.yml"] = []byte("name: Two")
	data, err := limits.Backup.WriteZIP(files)
	require.NoError(t, err)
	_, err = Import(ctx, dst.Dir, data)
	require.ErrorContains(t, err, "networks/Two")
	require.ErrorContains(t, err, "pki/node.key")
	loaded, err := dst.Load(ctx)
	require.NoError(t, err)
	require.Empty(t, loaded)
}
