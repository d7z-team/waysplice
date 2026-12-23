package ui

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"github.com/go-text/typesetting/font"
	"github.com/go-text/typesetting/fontscan"
)

type fontPreference struct {
	sample   rune
	families []string
}

// All regional faces of a CJK collection can cover the same Han characters.
// Prefer the family for the UI language before checking glyph coverage.
var cjkFonts = map[i18n.Language]fontPreference{
	"zh-Hans": {'网', []string{
		"PingFang SC", "Microsoft YaHei UI", "Microsoft YaHei", "Noto Sans CJK SC", "Noto Sans SC",
		"Source Han Sans SC", "Source Han Sans CN",
	}},
	"zh-Hant": {'網', []string{
		"PingFang TC", "Microsoft JhengHei UI", "Microsoft JhengHei", "Noto Sans CJK TC", "Noto Sans TC",
		"Source Han Sans TC", "Source Han Sans TW",
	}},
	"ja": {'あ', []string{
		"Hiragino Sans", "Yu Gothic UI", "Yu Gothic", "Meiryo UI", "Noto Sans CJK JP", "Noto Sans JP",
		"Source Han Sans JP", "Source Han Sans",
	}},
	"ko": {'한', []string{
		"Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans CJK KR", "Noto Sans KR", "Source Han Sans KR", "Source Han Sans K",
	}},
}

func (p *palette) Font(style fyne.TextStyle) fyne.Resource {
	if p.regular == nil || style.Monospace || style.Symbol {
		return p.Theme.Font(style)
	}
	if style.Bold && p.bold != nil {
		return p.bold
	}
	return p.regular
}

func (p *palette) setFonts(tag i18n.Language) {
	p.regular, p.bold = nil, nil
	pref, ok := cjkFonts[tag]
	if !ok {
		return
	}

	path, index := platform.MatchFont(tag, pref.sample, int(font.WeightNormal))
	p.regular = loadFontFace(path, index, pref.sample)
	if p.regular != nil {
		boldPath, boldIndex := platform.MatchFont(tag, pref.sample, int(font.WeightBold))
		if path != boldPath || index != boldIndex {
			p.bold = loadFontFace(boldPath, boldIndex, pref.sample)
		}
		return
	}

	// Use the same process-wide index and cache directory as Fyne.
	var cacheDir string
	if runtime.GOOS == "android" {
		cacheDir = filepath.Join(os.Getenv("FILESDIR"), "fontcache")
	}
	installed, _ := fontscan.SystemFonts(log.New(io.Discard, "", 0), cacheDir)
	p.regular, p.bold = pref.loadInstalled(installed)
}

func (pref fontPreference) loadInstalled(installed []fontscan.Footprint) (fyne.Resource, fyne.Resource) {
	load := func(family string, weight font.Weight) fyne.Resource {
		for i := range installed {
			f := &installed[i]
			if f.Family != family || f.Aspect.Weight != weight || f.Aspect.Style == font.StyleItalic {
				continue
			}
			// A replaced collection can have a different family at the cached index.
			face := loadFontFace(f.Location.File, int(f.Location.Index), pref.sample)
			if face != nil && font.NormalizeFamily(face.Name()) == family {
				return face
			}
		}
		return nil
	}
	for _, family := range pref.families {
		name := font.NormalizeFamily(family)
		if regular := load(name, font.WeightNormal); regular != nil {
			return regular, load(name, font.WeightBold)
		}
	}
	return nil, nil
}

func loadFontFace(path string, index int, sample rune) fyne.Resource {
	if path == "" || index < 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 12 {
		return nil
	}
	if string(data[:4]) == "ttcf" {
		// TTC table offsets are absolute. Moving just the selected directory
		// to the start gives Fyne a single face without copying the glyph data.
		be := binary.BigEndian
		if index >= int(be.Uint32(data[8:])) || index >= (len(data)-12)/4 {
			return nil
		}
		start := int(be.Uint32(data[12+4*index:]))
		if start < 12 || start > len(data)-12 {
			return nil
		}
		end := start + 12 + 16*int(be.Uint16(data[start+4:]))
		if end > len(data) {
			return nil
		}
		copy(data, data[start:end])
	} else if index != 0 {
		return nil
	}
	face, err := font.ParseTTF(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	// AFontMatcher also returns a font for the missing-glyph placeholder.
	glyph, ok := face.NominalGlyph(sample)
	if !ok || glyph == 0 || face.GlyphData(glyph) == nil {
		return nil
	}
	return fyne.NewStaticResource(face.Describe().Family, data)
}
