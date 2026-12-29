package workspace

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.d7z.net/waysplice/internal/atomicfile"
	"gopkg.d7z.net/waysplice/internal/limits"
)

const (
	pending       = ".waysplice-pending"
	defaultIgnore = "/networks/*/pki/node.key\n/.waysplice.lock\n.waysplice-*\n"
)

func WithLock(root string, fn func() error) error {
	if root == "" {
		return errors.New("empty workspace path")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	lockPath := filepath.Join(root, ".waysplice.lock")
	if info, err := os.Lstat(lockPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("invalid lock file: %s", lockPath)
	}
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err = lockFile(lock); err != nil {
		return err
	}
	for _, name := range []string{"networks", "authorities", pending} {
		info, err := os.Lstat(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("invalid workspace directory: %s", name)
		}
		if name == pending {
			if err = rollback(root); err != nil {
				return err
			}
		}
	}
	return fn()
}

func Init(root string) error {
	return WithLock(root, func() error {
		ignore := filepath.Join(root, ".gitignore")
		_, err := os.Lstat(ignore)
		if errors.Is(err, fs.ErrNotExist) {
			return atomicfile.Write(ignore, []byte(defaultIgnore))
		}
		return err
	})
}

func Snapshot(root string) (Files, error) {
	files := Files{}
	err := WithLock(root, func() error {
		for _, group := range []string{"networks", "authorities"} {
			sub, err := Read(filepath.Join(root, group))
			if err != nil {
				return err
			}
			files.Add(group, sub)
		}
		return nil
	})
	return files, err
}

// Restore publishes an already validated archive into an empty workspace.
func Restore(root string, files Files) error {
	return WithLock(root, func() error {
		for _, group := range []string{"networks", "authorities"} {
			entries, err := os.ReadDir(filepath.Join(root, group))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if len(entries) > 0 {
				return fs.ErrExist
			}
		}
		return Commit(root, nil, files)
	})
}

func (files Files) deployments() (map[string]Files, error) {
	dirs := make(map[string]Files)
	for name, data := range files {
		group, path, _ := strings.Cut(name, "/")
		id, rel, ok := strings.Cut(path, "/")
		if !ok || (group != "networks" && group != "authorities") || !ValidComponent(id) || len(data) == 0 && !templateFile(rel) {
			return nil, fs.ErrInvalid
		}
		for part := range strings.SplitSeq(rel, "/") {
			if !ValidComponent(part) {
				return nil, fs.ErrInvalid
			}
		}
		dir := group + "/" + id
		if dirs[dir] == nil {
			dirs[dir] = Files{}
		}
		dirs[dir][rel] = data
	}
	return dirs, nil
}

// Replace only changed directories. Until the pending directory is retired,
// its old entries and creation markers describe how to undo a partial commit.
func Commit(root string, before, after Files) error {
	total := 0
	for _, data := range after {
		total += len(data)
	}
	if err := limits.Backup.Check(total); err != nil {
		return err
	}
	old, err := before.deployments()
	if err != nil {
		return err
	}
	next, err := after.deployments()
	if err != nil {
		return err
	}
	for dir, files := range old {
		if maps.EqualFunc(files, next[dir], bytes.Equal) {
			delete(next, dir)
		} else if next[dir] == nil {
			next[dir] = nil // Publish a deletion.
		}
	}
	if len(next) == 0 {
		return nil
	}
	dirs := slices.Sorted(maps.Keys(next))
	// Most edits only update client.yml. Keep the key and certificates in place.
	if dir := dirs[0]; len(dirs) == 1 && len(old[dir]) == len(next[dir]) {
		var edited string
		for name, data := range next[dir] {
			previous, exists := old[dir][name]
			if exists && bytes.Equal(data, previous) {
				continue
			}
			if edited != "" || !exists {
				edited = ""
				break
			}
			edited = name
		}
		if edited != "" {
			return atomicfile.Write(filepath.Join(root, dir, edited), next[dir][edited])
		}
	}

	stage, err := os.MkdirTemp(root, ".waysplice-stage-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	for _, dir := range dirs {
		if err = stageDirectory(root, stage, dir, old[dir], next[dir]); err != nil {
			return err
		}
	}
	txn := filepath.Join(root, pending)
	if err = os.Rename(stage, txn); err != nil {
		return err
	}
	for _, dir := range dirs {
		target := filepath.Join(root, dir)
		if old[dir] != nil {
			if err = os.Rename(target, filepath.Join(txn, "old", dir)); err != nil {
				return errors.Join(err, rollback(root))
			}
		}
		if next[dir] != nil {
			if err = os.Rename(filepath.Join(txn, "next", dir), target); err != nil {
				return errors.Join(err, rollback(root))
			}
		}
	}
	if err = os.Rename(txn, stage); err != nil {
		return errors.Join(err, rollback(root))
	}
	return nil
}

func stageDirectory(root, stage, dir string, old, next Files) error {
	previous := filepath.Join(stage, "old", dir)
	if old == nil {
		target := filepath.Join(root, dir)
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("directory already exists: %s", dir)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := atomicfile.Write(previous, []byte("new")); err != nil {
			return err
		}
	} else if err := os.MkdirAll(filepath.Dir(previous), 0o700); err != nil {
		return err
	}
	digest := next.Digest()
	if err := atomicfile.Write(filepath.Join(stage, "expected", dir), digest[:]); err != nil {
		return err
	}
	for name, data := range next {
		dst := filepath.Join(stage, "next", dir, name)
		if previous, ok := old[name]; ok && bytes.Equal(data, previous) {
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			if os.Link(filepath.Join(root, dir, name), dst) == nil {
				continue
			}
		}
		if err := atomicfile.Write(dst, data); err != nil {
			return err
		}
	}
	return nil
}

func rollback(root string) error {
	txn := filepath.Join(root, pending)
	if err := filepath.WalkDir(txn, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fs.ErrInvalid
		}
		return nil
	}); err != nil {
		return err
	}
	for _, group := range []string{"networks", "authorities"} {
		parent := filepath.Join(txn, "old", group)
		entries, err := os.ReadDir(parent)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			id := entry.Name()
			if !ValidComponent(id) {
				return fs.ErrInvalid
			}
			target := filepath.Join(root, group, id)
			if _, err = os.Lstat(target); err == nil {
				expected, err := os.ReadFile(filepath.Join(txn, "expected", group, id))
				if err != nil {
					return err
				}
				files, err := Read(target)
				if err != nil {
					return err
				}
				digest := files.Digest()
				if !bytes.Equal(expected, digest[:]) {
					return fmt.Errorf("workspace changed during recovery: %s", target)
				}
				if err = os.Rename(target, filepath.Join(txn, "next", group, id)); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if entry.IsDir() {
				if err = os.Rename(filepath.Join(parent, id), target); err != nil {
					return err
				}
			}
		}
	}
	return os.RemoveAll(txn)
}
