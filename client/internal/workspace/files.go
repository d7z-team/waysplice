// Package workspace manages the portable files shared by the client platforms.
package workspace

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.d7z.net/waysplice/internal/limits"

	"go.yaml.in/yaml/v3"
)

type Files map[string][]byte

func Decode(data []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("expected a single YAML document")
	}
	return nil
}

// PortableName produces a file or directory name valid on all client platforms.
func PortableName(text string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(text) {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*`, r) {
			r = '-'
		}
		if b.Len()+utf8.RuneLen(r) > 96 {
			break
		}
		b.WriteRune(r)
	}
	name := strings.Trim(b.String(), " .")
	if name == "" {
		return "untitled"
	}
	if reserved(name) {
		name = "_" + name
	}
	return name
}

func reserved(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimSpace(base))
	return base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" ||
		(strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && len([]rune(base)) == 4 && strings.ContainsAny(base[3:], "0123456789¹²³")
}

func ValidDisplayName(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 128 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func ValidComponent(name string) bool {
	return name != "" && len(name) <= 128 && utf8.ValidString(name) && !reserved(name) &&
		!strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".") && strings.TrimSpace(name) == name &&
		!strings.ContainsAny(name, `<>:"/\|?*`) && strings.IndexFunc(name, unicode.IsControl) < 0
}

func Unique(name string, used map[string]bool) string {
	base := PortableName(name)
	candidate := base
	for i := 2; used[strings.ToLower(candidate)]; i++ {
		candidate = fmt.Sprintf("%s-%d", base, i)
	}
	used[strings.ToLower(candidate)] = true
	return candidate
}

// Directories splits a collection of sibling directories in one pass.
func (files Files) Directories() (map[string]Files, error) {
	dirs := make(map[string]Files)
	names := make(map[string]bool)
	for name, data := range files {
		dir, rel, ok := strings.Cut(name, "/")
		if !ok || rel == "" {
			return nil, zip.ErrFormat
		}
		if dirs[dir] == nil {
			key := strings.ToLower(dir)
			if !ValidComponent(dir) || names[key] {
				return nil, zip.ErrFormat
			}
			names[key] = true
			dirs[dir] = Files{}
		}
		dirs[dir][rel] = data
	}
	return dirs, nil
}

func (files Files) Sub(dir string) Files {
	out := Files{}
	for name, data := range files {
		if rel, ok := strings.CutPrefix(name, dir+"/"); ok {
			out[rel] = data
		}
	}
	return out
}

func (files Files) Add(dir string, sub Files) {
	for name, data := range sub {
		files[dir+"/"+name] = data
	}
}

func templateFile(name string) bool {
	return path.Base(path.Dir(name)) == "templates" && path.Ext(name) == ".yml"
}

func Read(dir string) (Files, error) {
	files := Files{}
	total := 0
	err := filepath.WalkDir(dir, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			if file == dir && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if file == dir && !d.IsDir() {
			return fmt.Errorf("expected directory: %s", file)
		}
		if d.Type().IsRegular() && strings.HasPrefix(d.Name(), ".waysplice-") {
			return nil
		}
		if file != dir && !ValidComponent(d.Name()) {
			return fmt.Errorf("invalid file name: %s", file)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("expected regular file: %s", file)
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		limit := limits.Backup
		limit.Max -= total
		data, err := limit.ReadFile(file)
		if err != nil {
			return err
		}
		if len(data) == 0 && !templateFile(filepath.ToSlash(rel)) {
			return fmt.Errorf("empty file: %s", file)
		}
		total += len(data)
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	return files, err
}

func Unzip(data []byte) (Files, error) {
	if err := limits.Backup.Check(len(data)); err != nil {
		return nil, err
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	files := Files{}
	seen := map[string]string{}
	total := 0
	for _, f := range reader.File {
		entry := strings.TrimSuffix(f.Name, "/")
		isDir := f.FileInfo().IsDir()
		// The deepest files are authorities/<ca>/records/<id>/<file>.
		if !fs.ValidPath(entry) || entry == "." || strings.Count(entry, "/") > 4 || files[entry] != nil {
			return nil, zip.ErrFormat
		}
		for name := entry; name != "."; name = path.Dir(name) {
			if !ValidComponent(path.Base(name)) {
				return nil, zip.ErrFormat
			}
			key := strings.ToLower(name)
			marked := name
			if name != entry || isDir {
				marked += "/"
			}
			if prev, ok := seen[key]; ok && prev != marked {
				return nil, zip.ErrFormat
			}
			seen[key] = marked
		}
		if isDir {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, zip.ErrFormat
		}
		content, err := limits.Backup.ReadEntry(f, total)
		if err != nil {
			return nil, err
		}
		total += len(content)
		files[f.Name] = content
	}
	if len(files) == 0 {
		return nil, zip.ErrFormat
	}
	return files, nil
}

// Digest detects concurrent edits without a persistent index.
func (files Files) Digest() [32]byte {
	if len(files) == 0 {
		return [32]byte{}
	}
	h := sha256.New()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := files[name]
		_, _ = fmt.Fprintf(h, "%d:%s%d:", len(name), name, len(data))
		h.Write(data)
	}
	return [32]byte(h.Sum(nil))
}
