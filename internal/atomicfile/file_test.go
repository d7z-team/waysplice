package atomicfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrivateReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential.pem")
	require.NoError(t, Write(path, []byte("old")))
	staged, err := Stage(path, []byte("next"))
	require.NoError(t, err)
	replaced, err := Replace(staged, path)
	require.NoError(t, err)
	require.True(t, replaced)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "next", string(data))
	_, err = os.Stat(staged)
	require.ErrorIs(t, err, os.ErrNotExist)
	staged, err = Stage(path, []byte("uncommitted"))
	require.NoError(t, err)
	defer func() { _ = os.Remove(staged) }()
	replaced, err = Replace(staged, filepath.Join(path, "invalid"))
	require.Error(t, err)
	require.False(t, replaced)
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "next", string(data))
}
