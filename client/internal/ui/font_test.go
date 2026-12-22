package ui

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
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
		resource := loadFontFace(path, i, 'A')
		require.NotNil(t, resource)
		face, err := font.ParseTTF(bytes.NewReader(resource.Content()))
		require.NoError(t, err)
		require.Equal(t, int(weight), int(face.Describe().Aspect.Weight))
	}
	require.Nil(t, loadFontFace(path, 1, '网'))
	require.Nil(t, loadFontFace(path, 2, 'A'))
	require.NoError(t, os.WriteFile(path, data[:36], 0o600))
	require.Nil(t, loadFontFace(path, 0, 'A'))
	require.Nil(t, loadFontFace(path, 1, 'A'))
}

func TestChaosRegionalFontFallback(t *testing.T) {
	dir := t.TempDir()
	install := func(name string, resource fyne.Resource) fontscan.Footprint {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, resource.Content(), 0o600))
		face, err := font.ParseTTF(bytes.NewReader(resource.Content()))
		require.NoError(t, err)
		desc := face.Describe()
		return fontscan.Footprint{
			Location: font.FontID{File: path},
			Family:   font.NormalizeFamily(desc.Family),
			Aspect:   desc.Aspect,
		}
	}
	primary := install("primary.ttf", theme.DefaultTextMonospaceFont())
	regular := install("regular.ttf", theme.DefaultTextFont())
	bold := install("bold.ttf", theme.DefaultTextBoldFont())
	installed := []fontscan.Footprint{bold, regular, primary}
	pref := fontPreference{sample: 'A', families: []string{primary.Family, regular.Family}}
	p := palette{Theme: theme.DefaultTheme()}
	p.regular, p.bold = pref.loadInstalled(installed)
	require.NotNil(t, p.regular)
	require.Same(t, p.regular, p.Font(fyne.TextStyle{Bold: true}))
	for _, style := range []fyne.TextStyle{{Monospace: true}, {Symbol: true}} {
		require.Same(t, p.Theme.Font(style), p.Font(style))
	}

	require.NoError(t, os.WriteFile(primary.Location.File, theme.DefaultTextFont().Content(), 0o600))
	p.regular, p.bold = pref.loadInstalled(installed)
	require.NotNil(t, p.regular)
	require.NotNil(t, p.bold)
	require.True(t, bytes.Equal(p.Font(fyne.TextStyle{Bold: true}).Content(), theme.DefaultTextBoldFont().Content()))

	require.NoError(t, os.Remove(primary.Location.File))
	require.NoError(t, os.WriteFile(regular.Location.File, []byte("damaged"), 0o600))
	p.regular, p.bold = pref.loadInstalled(installed)
	require.Same(t, p.Theme.Font(fyne.TextStyle{}), p.Font(fyne.TextStyle{}))

	require.NoError(t, os.WriteFile(primary.Location.File, theme.DefaultTextMonospaceFont().Content(), 0o600))
	p.regular, p.bold = pref.loadInstalled(installed)
	require.NotNil(t, p.regular)
	require.Equal(t, primary.Family, font.NormalizeFamily(p.regular.Name()))
}
