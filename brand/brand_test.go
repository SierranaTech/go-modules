package brand

import (
	"bytes"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEveryLogoIsPresentAndParses(t *testing.T) {
	for _, name := range []string{IconDark, IconLight, WordmarkDark, WordmarkLight} {
		t.Run(name, func(t *testing.T) {
			svg, err := FS.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			shapes := 0
			for dec := xml.NewDecoder(bytes.NewReader(svg)); ; {
				tok, err := dec.Token()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatalf("invalid SVG: %v", err)
				}
				if el, ok := tok.(xml.StartElement); ok {
					switch el.Name.Local {
					case "path":
						shapes++
					case "text", "script":
						t.Errorf("found <%s>: logos must be drawn as plain shapes", el.Name.Local)
					}
				}
			}
			if shapes == 0 {
				t.Error("SVG draws nothing")
			}

			raster, err := FS.ReadFile(strings.TrimSuffix(name, ".svg") + ".png")
			if err != nil {
				t.Fatal(err)
			}
			img, err := png.Decode(bytes.NewReader(raster))
			if err != nil {
				t.Fatalf("invalid PNG: %v", err)
			}
			if _, _, _, alpha := img.At(0, 0).RGBA(); alpha != 0 {
				t.Error("PNG background is not transparent")
			}
		})
	}
}

func TestServesSVGWithItsContentType(t *testing.T) {
	rec := httptest.NewRecorder()
	http.FileServerFS(FS).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+IconLight, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "image/svg+xml" {
		t.Errorf("Content-Type = %q, want image/svg+xml", got)
	}
}
