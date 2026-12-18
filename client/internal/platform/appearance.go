package platform

import "math"

// DisplayMetrics contains pixels per dp and system-scaled font sizes in pixels.
type DisplayMetrics struct {
	Density, Text, Heading, Subheading, Caption float32
}

// ColorScheme uses opaque Android ARGB values. Zero means the role is unavailable.
type ColorScheme struct {
	Primary, OnPrimary, SecondaryContainer  uint32
	Surface, OnSurface, OnSurfaceVariant    uint32
	Panel, Button, Overlay                  uint32
	Outline, OutlineVariant, Error, OnError uint32
}

type Appearance struct {
	Light, Dark   ColorScheme
	ReducedMotion bool
}

type DisplaySettings struct {
	DisplayMetrics
	Appearance
}

// DesktopAppearance derives readable foreground and selection colors from the
// single accent supplied by the desktop for both light and dark surfaces.
func DesktopAppearance(accent uint32) Appearance {
	if accent == 0 {
		return Appearance{}
	}
	linear := func(channel uint8) float64 {
		v := float64(channel) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	mix := func(a, b, percent uint32) uint32 {
		result := uint32(0xff000000)
		for _, shift := range []int{0, 8, 16} {
			part := ((a>>shift&255)*(100-percent) + (b>>shift&255)*percent) / 100
			result |= part << shift
		}
		return result
	}
	var colors Appearance
	for _, s := range []*ColorScheme{&colors.Light, &colors.Dark} {
		dark := s == &colors.Dark
		ink, background, tint := uint32(0xff000000), uint32(0xffffffff), uint32(14)
		s.OnPrimary = 0xffffffff
		if dark {
			ink, background, tint = 0xffffffff, 0xff1f2a2d, 25
			s.OnPrimary = 0xff000000
		}
		for percent := uint32(0); percent <= 100; percent += 5 {
			c := mix(accent, ink, percent)
			y := 0.2126*linear(uint8(c>>16)) + 0.7152*linear(uint8(c>>8)) + 0.0722*linear(uint8(c))
			if dark && y >= 0.34 || !dark && y <= 0.14 {
				s.Primary = c
				break
			}
		}
		s.SecondaryContainer = mix(background, s.Primary, tint)
	}
	return colors
}
