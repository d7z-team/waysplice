//go:build !windows

package atomicfile

import (
	"os"
	"path/filepath"
)

// Replace commits a staged file and reports whether the destination was replaced.
// A synchronization failure after replacement requires recovery from the destination.
func Replace(staged, path string) (bool, error) {
	if err := os.Rename(staged, path); err != nil {
		return false, err
	}
	return true, SyncDir(filepath.Dir(path))
}
