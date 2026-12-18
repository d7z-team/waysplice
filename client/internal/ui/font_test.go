package ui

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2/theme"
	"github.com/go-text/typesetting/font"
	"github.com/go-text/typesetting/fontscan"
	"github.com/stretchr/testify/require"
)

func TestFontCollectionSelection(t *testing.T) {
	// Build a small collection from Fyne's own fonts, with bold first.
	be := binary.BigEndian
	data := make([]byte, 20)
	copy(data, "ttcf")
	be.PutUint32(data[4:], 0x10000)
	be.PutUint32(data[8:], 2)
	for i, source := range [][]byte{theme.DefaultTextBoldFont().Content(), theme.DefaultTextFont().Content()} {
		start := len(data)
		be.PutUint32(data[12+i*4:], uint32(start))
		data = append(data, source...)
		for j := range int(be.Uint16(source[4:])) {
			offset := data[start+12+j*16+8:]
			be.PutUint32(offset, be.Uint32(offset)+uint32(start))
		}
	}
	path := filepath.Join(t.TempDir(), "system.ttc")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	for i, weight := range []font.Weight{font.WeightBold, font.WeightNormal} {
		resource := loadFace(path, i, 'A')
		require.NotNil(t, resource)
		face, err := font.ParseTTF(bytes.NewReader(resource.Content()))
		require.NoError(t, err)
		require.Equal(t, int(weight), int(face.Describe().Aspect.Weight))
	}
	require.Nil(t, loadFace(path, 2, 'A'))
	require.NoError(t, os.WriteFile(path, data[:36], 0o600))
	require.Nil(t, loadFace(path, 0, 'A'))
	require.Nil(t, loadFace(path, 1, 'A'))
}

func TestRegionalFontFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vendor.ttf")
	require.NoError(t, os.WriteFile(path, theme.DefaultTextFont().Content(), 0o600))
	installed := []fontscan.Footprint{
		{Family: "notosanscjkjp", Location: font.FontID{File: path}, Aspect: font.Aspect{Weight: font.WeightNormal}},
		{Family: "notosanscjksc", Location: font.FontID{File: filepath.Join(dir, "missing.ttf")}, Aspect: font.Aspect{Weight: font.WeightNormal}},
		{Family: "notosanssc", Location: font.FontID{File: path}, Aspect: font.Aspect{Weight: font.WeightNormal}},
	}
	require.NotNil(t, regionalFace(installed, "SC", 'A', font.WeightNormal))
	require.Nil(t, regionalFace(installed, "SC", '网', font.WeightNormal))
	require.Nil(t, regionalFace(installed, "TC", 'A', font.WeightNormal))
}
