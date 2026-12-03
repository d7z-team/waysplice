package atomicfile

import (
	"os"

	"golang.org/x/sys/windows"
)

// Replace commits a staged file using a write-through move on the same volume.
func Replace(staged, path string) (bool, error) {
	from, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return false, err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	if err = windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_, sourceErr := os.Stat(staged)
		return os.IsNotExist(sourceErr), &os.LinkError{Op: "rename", Old: staged, New: path, Err: err}
	}
	return true, nil
}
