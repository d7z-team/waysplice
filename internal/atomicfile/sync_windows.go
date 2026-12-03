package atomicfile

// SyncDir is a no-op on Windows; Replace persists renames with MOVEFILE_WRITE_THROUGH.
func SyncDir(_ string) error { return nil }
