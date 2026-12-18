package ui

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.d7z.net/waysplice/client/internal/i18n"
	"gopkg.d7z.net/waysplice/client/internal/platform"

	"fyne.io/fyne/v2"
	"github.com/go-text/typesetting/font"
	"github.com/go-text/typesetting/fontscan"
)

func (p *palette) Font(style fyne.TextStyle) fyne.Resource {
	if p.regular == nil || style.Monospace || style.Symbol || style.Italic {
		return p.Theme.Font(style)
	}
	if style.Bold && p.bold != nil {
		return p.bold
	}
	return p.regular
}

func (p *palette) setFonts(tag i18n.Language) {
	p.regular, p.bold = nil, nil
	if runtime.GOOS != "android" {
		return
	}
	var sample rune
	var region string
	switch tag {
	case "zh-Hans":
		sample, region = '网', "SC"
	case "zh-Hant":
		sample, region = '網', "TC"
	case "ja":
		sample, region = 'あ', "JP"
	case "ko":
		sample, region = '한', "KR"
	default:
		return
	}

	path, index := platform.MatchFont(tag, sample, int(font.WeightNormal))
	p.regular = loadFace(path, index, sample)
	if p.regular == nil {
		// Share Fyne's system index on Android 8/9 and when the matcher misses.
		installed, _ := fontscan.SystemFonts(nil, filepath.Join(os.Getenv("FILESDIR"), "fontcache"))
		p.regular = regionalFace(installed, region, sample, font.WeightNormal)
		if p.regular != nil {
			p.bold = regionalFace(installed, region, sample, font.WeightBold)
		}
		return
	}
	boldPath, boldIndex := platform.MatchFont(tag, sample, int(font.WeightBold))
	if path != boldPath || index != boldIndex {
		p.bold = loadFace(boldPath, boldIndex, sample)
	}
}

func regionalFace(installed []fontscan.Footprint, region string, sample rune, weight font.Weight) fyne.Resource {
	for _, family := range []string{"Noto Sans CJK " + region, "Noto Sans " + region, "Source Han Sans " + region} {
		name := font.NormalizeFamily(family)
		for _, f := range installed {
			if f.Family != name || f.Aspect.Weight != weight || f.Aspect.Style == font.StyleItalic {
				continue
			}
			if face := loadFace(f.Location.File, int(f.Location.Index), sample); face != nil {
				return face
			}
		}
	}
	return nil
}

func loadFace(path string, index int, sample rune) fyne.Resource {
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
