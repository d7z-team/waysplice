package workspace

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"gopkg.d7z.net/waysplice/internal/atomicfile"

	"github.com/stretchr/testify/require"
)

func TestRecoverInterruptedPublish(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, Init(root))
	ignore := filepath.Join(root, ".gitignore")
	data, err := os.ReadFile(ignore)
	require.NoError(t, err)
	require.Contains(t, string(data), "/networks/*/pki/node.key")
	require.NoError(t, os.WriteFile(ignore, []byte("local\n"), 0o600))
	txn := filepath.Join(root, pending)
	for _, id := range []string{"new", "existing", "incomplete"} {
		old := filepath.Join(txn, "old", "networks", id)
		if id == "new" {
			require.NoError(t, atomicfile.Write(old, []byte("new")))
		} else {
			require.NoError(t, atomicfile.Write(filepath.Join(old, "client.yml"), []byte("previous")))
		}
		file := filepath.Join(root, "networks", id, "client.yml")
		if id == "incomplete" {
			file = filepath.Join(txn, "next", "networks", id, "client.yml")
		}
		require.NoError(t, atomicfile.Write(file, []byte("change")))
		digest := Files{"client.yml": []byte("change")}.Digest()
		require.NoError(t, atomicfile.Write(filepath.Join(txn, "expected", "networks", id), digest[:]))
	}
	require.NoError(t, Init(root))
	files, err := Read(filepath.Join(root, "networks"))
	require.NoError(t, err)
	require.Equal(t, Files{"existing/client.yml": []byte("previous"), "incomplete/client.yml": []byte("previous")}, files)
	data, err = os.ReadFile(ignore)
	require.NoError(t, err)
	require.Equal(t, "local\n", string(data))
}

func TestRenameEmptyTemplate(t *testing.T) {
	root := t.TempDir()
	before := Files{"authorities/Lab/ca.yml": []byte("default_template: old"), "authorities/Lab/templates/old.yml": {}}
	after := Files{"authorities/Lab/ca.yml": []byte("default_template: new"), "authorities/Lab/templates/new.yml": {}}
	require.NoError(t, Restore(root, before))
	require.NoError(t, WithLock(root, func() error { return Commit(root, before, after) }))
	files, err := Snapshot(root)
	require.NoError(t, err)
	require.Equal(t, after, files)
}

func TestArchivePaths(t *testing.T) {
	for _, names := range [][]string{
		{"../node.key"},
		{"/home/node.key"},
		{`pki\node.key`},
		{"ca/a", "ca/a"},
		{"CON.txt"},
		{"networks/Foo/client.yml", "networks/foo/node.yml"},
		{"networks/Lab", "networks/Lab/node.yml"},
		{"networks/Lab/node.yml", "networks/Lab"},
	} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for _, name := range names {
			out, err := z.Create(name)
			require.NoError(t, err)
			_, err = out.Write([]byte("data"))
			require.NoError(t, err)
		}
		require.NoError(t, z.Close())
		_, err := Unzip(buf.Bytes())
		require.Error(t, err, names)
	}
}
