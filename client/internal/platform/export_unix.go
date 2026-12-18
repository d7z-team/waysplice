//go:build !windows

package platform

import "os"

func RestrictExport(path string) error {
	return os.Chmod(path, 0o600)
}
