// Package backup validates whole workspaces before export or restore.
package backup

import (
	"archive/zip"
	"context"
	"fmt"
	"maps"
	"slices"

	"gopkg.d7z.net/waysplice/client/internal/issuer"
	"gopkg.d7z.net/waysplice/client/internal/profile"
	"gopkg.d7z.net/waysplice/client/internal/workspace"
	"gopkg.d7z.net/waysplice/internal/limits"
)

func inspect(ctx context.Context, files workspace.Files) ([]profile.Record, error) {
	networks, cas := files.Sub("networks"), files.Sub("authorities")
	if len(files) == 0 || len(networks)+len(cas) != len(files) {
		return nil, zip.ErrFormat
	}
	dirs, err := networks.Directories()
	if err != nil {
		return nil, fmt.Errorf("networks: %w", err)
	}
	records := make([]profile.Record, 0, len(dirs))
	for _, name := range slices.Sorted(maps.Keys(dirs)) {
		r, err := profile.ReadNetwork(ctx, name, dirs[name])
		if err != nil {
			return nil, fmt.Errorf("networks/%s: %w", name, err)
		}
		records = append(records, r)
	}
	if _, err := issuer.ReadBackupFiles(cas); err != nil {
		return nil, fmt.Errorf("authorities: %w", err)
	}
	return records, nil
}

func Export(ctx context.Context, dir string) ([]byte, error) {
	files, err := workspace.Snapshot(dir)
	if err != nil {
		return nil, err
	}
	if _, err = inspect(ctx, files); err != nil {
		return nil, err
	}
	return limits.Backup.WriteZIP(files)
}

func Import(ctx context.Context, dir string, data []byte) ([]profile.Record, error) {
	files, err := workspace.Unzip(data)
	if err != nil {
		return nil, err
	}
	records, err := inspect(ctx, files)
	if err != nil {
		return nil, err
	}
	if err := workspace.Restore(dir, files); err != nil {
		return nil, err
	}
	return records, nil
}
