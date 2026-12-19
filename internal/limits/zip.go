package limits

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
)

// ReadEntry checks the cumulative size before decompression and reads through
// EOF so archive/zip verifies the declared size and CRC.
func (f File) ReadEntry(entry *zip.File, used int) ([]byte, error) {
	if entry.UncompressedSize64 > uint64(math.MaxInt-used) {
		return nil, zip.ErrFormat
	}
	if err := f.Check(used + int(entry.UncompressedSize64)); err != nil {
		return nil, err
	}
	r, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	data, err := io.ReadAll(io.LimitReader(r, int64(f.Max-used)+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) != int(entry.UncompressedSize64) {
		return nil, zip.ErrFormat
	}
	return data, nil
}

func (f File) WriteZIP(files map[string][]byte) ([]byte, error) {
	// End record, then local header, data descriptor and central entry per file.
	total, headers := 0, 22
	for name, data := range files {
		if len(data) == 0 {
			return nil, fmt.Errorf("missing %s", name)
		}
		total += len(data)
		headers += 92 + 2*len(name)
		if err := f.Check(total); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	buf.Grow(min(total+headers, f.Max))
	archive := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if strings.HasSuffix(name, ".der") {
			h.Method = zip.Store
		}
		h.SetMode(0o600)
		w, err := archive.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	if err := f.Check(buf.Len()); err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	return buf.Bytes(), nil
}
