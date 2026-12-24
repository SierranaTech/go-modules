package theme

import (
	"strings"
	"testing"
)

func TestAll_UniqueIDs(t *testing.T) {
	seen := map[string]bool{}
	for _, opt := range All() {
		if seen[opt.ID] {
			t.Errorf("duplicate theme ID %q", opt.ID)
		}
		seen[opt.ID] = true
	}
	if len(seen) == 0 {
		t.Fatal("expected at least one theme")
	}
}

func TestByID(t *testing.T) {
	if _, ok := ByID("sky"); !ok {
		t.Error("expected 'sky' to exist")
	}
	if _, ok := ByID("not-a-real-theme"); ok {
		t.Error("expected 'not-a-real-theme' to not exist")
	}
}

func TestCSSUsesTheAppsNames(t *testing.T) {
	sky, _ := ByID("sky")
	p := sky.Palette()
	got := p.CSS(Names{Background: "bg", Text: "fg", Accent: "accent"})
	want := ":root{--bg:" + p.Background + ";--fg:" + p.Text + ";--accent:" + p.Accent + ";}"
	if got != want {
		t.Errorf("CSS = %q, want %q", got, want)
	}
	all := p.CSS(Names{"bg", "text", "accent", "surface", "muted", "border", "accent-hover", "on-accent"})
	for _, prop := range []string{"--bg:", "--surface:", "--border:", "--text:", "--muted:", "--accent:", "--accent-hover:", "--on-accent:"} {
		if !strings.Contains(all, prop) {
			t.Errorf("CSS missing %q: %s", prop, all)
		}
	}
}

func TestTheCatalogueKeepsEveryAppsThemes(t *testing.T) {
	for _, id := range []string{"default", "paper", "sage", "ocean", "sky", "lavender", "rose", "sunset", "forest", "midnight", "espresso"} {
		if _, ok := ByID(id); !ok {
			t.Errorf("theme %q missing, which an app may have stored", id)
		}
	}
}

func TestOnAccent_PicksReadableContrast(t *testing.T) {
	// A near-black accent needs white text; a near-white accent needs dark text.
	dark := Theme{Accent: "#0a0a0a"}
	if got := dark.Palette().OnAccent; got != "#ffffff" {
		t.Errorf("dark accent: expected white on-accent, got %q", got)
	}

	light := Theme{Accent: "#fafafa", Background: "#ffffff", Text: "#000000"}
	if got := light.Palette().OnAccent; got != "#18181b" {
		t.Errorf("light accent: expected dark on-accent, got %q", got)
	}
}

func TestPalette_DerivedColoursAreValidHex(t *testing.T) {
	for _, opt := range All() {
		p := opt.Palette
		for name, hex := range map[string]string{
			"Surface": p.Surface, "Muted": p.Muted, "Border": p.Border,
			"AccentHover": p.AccentHover, "OnAccent": p.OnAccent,
		} {
			if _, ok := parseHex(hex); !ok {
				t.Errorf("theme %q: %s = %q is not valid hex", opt.ID, name, hex)
			}
		}
	}
}

func TestPalettesMatchWhatTheAppsShowed(t *testing.T) {
	for id, want := range map[string]Palette{
		"paper": {Background: "#fafafa", Text: "#18181b", Accent: "#18181b", Surface: "#ffffff",
			Muted: "#7e7e7f", Border: "#dfdfdf", AccentHover: "#18181b", OnAccent: "#ffffff"},
		"midnight": {Background: "#0f172a", Text: "#e2e8f0", Accent: "#38bdf8", Surface: "#1d2537",
			Muted: "#838a97", Border: "#283042", AccentHover: "#52c3f7", OnAccent: "#18181b"},
	} {
		th, _ := ByID(id)
		if got := th.Palette(); got != want {
			t.Errorf("%s palette = %+v, want %+v", id, got, want)
		}
	}
}
