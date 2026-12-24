// Package theme is the colour theme catalogue shared by SierranaTech apps, so
// a person's choice means the same thing in each of them. Each theme is three
// complementary colours, background, text and accent, and every other surface
// colour is derived from those so contrast holds across light and dark
// palettes. Lifted from vidistet's internal/theme, itself ported from
// CopyWrite's; each app keeps its own default and CSS custom property names.
package theme

import (
	"fmt"
	"strconv"
	"strings"
)

// Theme is a named colour palette.
type Theme struct {
	ID         string
	Name       string
	Background string // page background, hex #rrggbb
	Text       string // primary text, hex #rrggbb
	Accent     string // accent colour, hex #rrggbb
}

// Palette holds the fully derived CSS colour values for a Theme.
type Palette struct {
	Background  string `json:"background"`
	Text        string `json:"text"`
	Accent      string `json:"accent"`
	Surface     string `json:"surface"`      // card/panel background
	Muted       string `json:"muted"`        // secondary text
	Border      string `json:"border"`       // borders and dividers
	AccentHover string `json:"accent_hover"` // accent, darkened toward Text
	OnAccent    string `json:"on_accent"`    // text drawn on the accent colour
}

// Option is a Theme plus its derived Palette, ready for JSON serialisation.
type Option struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Palette
}

// themes is the catalogue of user-selectable themes. "default" is vidistet's
// original look; CopyWrite's default is "paper".
var themes = []Theme{
	{ID: "default", Name: "Default", Background: "#fafafa", Text: "#1f2937", Accent: "#2563eb"},
	{ID: "paper", Name: "Paper", Background: "#fafafa", Text: "#18181b", Accent: "#18181b"},
	{ID: "sage", Name: "Sage", Background: "#f2f5f0", Text: "#22302a", Accent: "#4d7c4a"},
	{ID: "ocean", Name: "Ocean", Background: "#eef4f8", Text: "#16324a", Accent: "#0e7490"},
	{ID: "sky", Name: "Sky", Background: "#f4f7fd", Text: "#1e293b", Accent: "#2563eb"},
	{ID: "lavender", Name: "Lavender", Background: "#f6f4fb", Text: "#31264f", Accent: "#7c3aed"},
	{ID: "rose", Name: "Rose", Background: "#fcf4f5", Text: "#3d1f24", Accent: "#be123c"},
	{ID: "sunset", Name: "Sunset", Background: "#fdf5ef", Text: "#40251a", Accent: "#c2410c"},
	{ID: "forest", Name: "Forest", Background: "#f1f7f4", Text: "#14332c", Accent: "#047857"},
	{ID: "midnight", Name: "Midnight", Background: "#0f172a", Text: "#e2e8f0", Accent: "#38bdf8"},
	{ID: "espresso", Name: "Espresso", Background: "#1c1917", Text: "#e7e5e4", Accent: "#f59e0b"},
}

// All returns every selectable theme, each with its derived palette.
func All() []Option {
	out := make([]Option, 0, len(themes))
	for _, t := range themes {
		out = append(out, Option{ID: t.ID, Name: t.Name, Palette: t.Palette()})
	}
	return out
}

// ByID returns the theme with the given ID and whether it exists.
func ByID(id string) (Theme, bool) {
	for _, t := range themes {
		if t.ID == id {
			return t, true
		}
	}
	return Theme{}, false
}

// Palette derives every CSS colour from the three base colours.
func (t Theme) Palette() Palette {
	bg := t.Background
	fg := t.Text

	surface := "#ffffff"
	if relativeLuminance(bg) <= 0.5 {
		// Dark themes need a slightly lighter surface than the page background.
		surface = blend("#ffffff", bg, 0.06)
	}

	return Palette{
		Background:  bg,
		Text:        fg,
		Accent:      t.Accent,
		Surface:     surface,
		Muted:       blend(fg, bg, 0.55),
		Border:      blend(fg, bg, 0.12),
		AccentHover: blend(fg, t.Accent, 0.15),
		OnAccent:    onAccent(t.Accent),
	}
}

// Names are an app's CSS custom property names for each palette colour,
// without the leading dashes. An empty name leaves that colour out.
type Names struct {
	Background, Text, Accent, Surface, Muted, Border, AccentHover, OnAccent string
}

// CSS renders the palette as a single :root rule using names.
func (p Palette) CSS(names Names) string {
	var b strings.Builder
	b.WriteString(":root{")
	for _, v := range [][2]string{
		{names.Background, p.Background}, {names.Surface, p.Surface}, {names.Border, p.Border},
		{names.Text, p.Text}, {names.Muted, p.Muted}, {names.Accent, p.Accent},
		{names.AccentHover, p.AccentHover}, {names.OnAccent, p.OnAccent},
	} {
		if v[0] != "" {
			fmt.Fprintf(&b, "--%s:%s;", v[0], v[1])
		}
	}
	b.WriteString("}")
	return b.String()
}

// rgb holds 8-bit colour channels normalised to 0..1.
type rgb struct{ r, g, b float64 }

// parseHex converts "#rrggbb" into normalised 0..1 channels.
func parseHex(s string) (rgb, bool) {
	s = strings.TrimPrefix(s, "#")
	if len(s) != 6 {
		return rgb{}, false
	}
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return rgb{}, false
	}
	return rgb{
		r: float64(n>>16&0xff) / 255,
		g: float64(n>>8&0xff) / 255,
		b: float64(n&0xff) / 255,
	}, true
}

// toHex renders normalised 0..1 channels as "#rrggbb".
func toHex(c rgb) string {
	clamp := func(v float64) int {
		if v < 0 {
			v = 0
		}
		if v > 1 {
			v = 1
		}
		return int(v*255 + 0.5)
	}
	return fmt.Sprintf("#%02x%02x%02x", clamp(c.r), clamp(c.g), clamp(c.b))
}

// blend mixes fg into bg at weight t (0..1): result = bg*(1-t) + fg*t.
func blend(fg, bg string, t float64) string {
	a, okA := parseHex(fg)
	b, okB := parseHex(bg)
	if !okA || !okB {
		return bg
	}
	return toHex(rgb{
		r: b.r*(1-t) + a.r*t,
		g: b.g*(1-t) + a.g*t,
		b: b.b*(1-t) + a.b*t,
	})
}

// relativeLuminance implements the WCAG relative luminance of a hex colour.
func relativeLuminance(s string) float64 {
	c, ok := parseHex(s)
	if !ok {
		return 0
	}
	linear := func(v float64) float64 {
		if v <= 0.04045 {
			return v / 12.92
		}
		v = (v + 0.055) / 1.055
		return v * v * v
	}
	return 0.2126*linear(c.r) + 0.7152*linear(c.g) + 0.0722*linear(c.b)
}

// contrast returns the WCAG contrast ratio between two hex colours.
func contrast(a, b string) float64 {
	la := relativeLuminance(a)
	lb := relativeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// onAccent picks white or near-black text for an accent colour, whichever
// has the higher contrast ratio.
func onAccent(accent string) string {
	if contrast(accent, "#ffffff") >= contrast(accent, "#18181b") {
		return "#ffffff"
	}
	return "#18181b"
}
