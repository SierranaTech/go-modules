package applelinks

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func serve(h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/apple-app-site-association", nil))
	return rec
}

func TestHandler_NotFoundWithoutAppID(t *testing.T) {
	if rec := serve(Handler("", "/auth/*")); rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestHandler_Body(t *testing.T) {
	cases := map[string]struct {
		browserOnly []string
		want        string
	}{
		"every link": {
			want: `{"applinks":{"details":[{"appIDs":["ABCDE12345.a.b"],"components":[{"/":"/*"}]}]}}`,
		},
		"exclusions come before the catch-all": {
			browserOnly: []string{"/auth/*", "/login/sso/*"},
			want: `{"applinks":{"details":[{"appIDs":["ABCDE12345.a.b"],"components":[` +
				`{"/":"/auth/*","exclude":true},{"/":"/login/sso/*","exclude":true},{"/":"/*"}]}]}}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := serve(Handler("ABCDE12345.a.b", tc.browserOnly...))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := rec.Body.String(); got != tc.want {
				t.Errorf("body =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestHandler_Headers(t *testing.T) {
	rec := serve(Handler("ABCDE12345.a.b"))
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q", got)
	}
}
