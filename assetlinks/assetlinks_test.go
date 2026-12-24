package assetlinks

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func serve(h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil))
	return rec
}

func TestHandler_NotFoundWithoutFingerprints(t *testing.T) {
	cases := map[string]http.Handler{
		"no apps":         Handler(),
		"all apps empty":  Handler(App{Package: "a.b"}, App{Package: "c.d", Fingerprints: []string{}}),
		"parsed as empty": Handler(App{Package: "a.b", Fingerprints: ParseFingerprints(" , ")}),
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			if rec := serve(h); rec.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404", rec.Code)
			}
		})
	}
}

func TestHandler_OneStatementPerApp(t *testing.T) {
	rec := serve(Handler(
		App{Package: "uk.co.sierrana.copywrite", Fingerprints: []string{"AA:BB"}},
		App{Package: "uk.co.sierrana.unsigned"},
		App{Package: "uk.co.sierrana.portal", Fingerprints: []string{"CC:DD", "EE:FF"}},
	))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	want := `[{"relation":["delegate_permission/common.handle_all_urls"],` +
		`"target":{"namespace":"android_app","package_name":"uk.co.sierrana.copywrite","sha256_cert_fingerprints":["AA:BB"]}},` +
		`{"relation":["delegate_permission/common.handle_all_urls"],` +
		`"target":{"namespace":"android_app","package_name":"uk.co.sierrana.portal","sha256_cert_fingerprints":["CC:DD","EE:FF"]}}]`
	if got := rec.Body.String(); got != want {
		t.Errorf("body =\n%s\nwant\n%s", got, want)
	}
}

func TestHandler_Headers(t *testing.T) {
	rec := serve(Handler(App{Package: "a.b", Fingerprints: []string{"AA"}}))
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q", got)
	}
}

func TestParseFingerprints(t *testing.T) {
	cases := map[string][]string{
		"":                nil,
		" ":               nil,
		",,":              nil,
		"AA:BB":           {"AA:BB"},
		" AA:BB , CC:DD ": {"AA:BB", "CC:DD"},
		"AA:BB,,CC:DD,":   {"AA:BB", "CC:DD"},
	}
	for in, want := range cases {
		if got := ParseFingerprints(in); !reflect.DeepEqual(got, want) {
			t.Errorf("ParseFingerprints(%q) = %q, want %q", in, got, want)
		}
	}
}
