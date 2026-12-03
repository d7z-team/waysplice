package issuer

import (
	"context"
	"os"
	"time"
)

func lockFile(ctx context.Context, f *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	locked, err := tryLockFile(f)
	if err != nil || locked {
		return err
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			locked, err = tryLockFile(f)
			if err != nil || locked {
				return err
			}
		}
	}
}
