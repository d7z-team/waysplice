//go:build !windows

package atomicfile

import (
	"errors"
	"os"
)

// SyncDir makes preceding directory entry changes durable.
func SyncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
