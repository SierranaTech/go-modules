// Package assetlinks serves the Digital Asset Links statement at
// /.well-known/assetlinks.json, which lets Android apps open a site's links
// and run it full-screen as a Trusted Web Activity. Lifted from CopyWrite's
// handler, generalised to any number of apps.
package assetlinks

import (
	"encoding/json"
	"net/http"
	"strings"
)

// App is an Android app the site vouches for.
type App struct {
	Package      string   // application ID, such as uk.co.sierrana.portal
	Fingerprints []string // SHA-256 signing certificate fingerprints
}

type statement struct {
	Relation []string `json:"relation"`
	Target   target   `json:"target"`
}

type target struct {
	Namespace    string   `json:"namespace"`
	PackageName  string   `json:"package_name"`
	Fingerprints []string `json:"sha256_cert_fingerprints"`
}

// Handler serves one statement per app. Apps with no fingerprints are left
// out, and if none remain it answers 404: an empty statement would make
// Android fall back to the browser without saying why.
func Handler(apps ...App) http.Handler {
	var statements []statement
	for _, a := range apps {
		if len(a.Fingerprints) == 0 {
			continue
		}
		statements = append(statements, statement{
			Relation: []string{"delegate_permission/common.handle_all_urls"},
			Target: target{
				Namespace:    "android_app",
				PackageName:  a.Package,
				Fingerprints: a.Fingerprints,
			},
		})
	}
	if len(statements) == 0 {
		return http.NotFoundHandler()
	}
	body, err := json.Marshal(statements)
	if err != nil {
		panic(err) // only strings, so unreachable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(body)
	})
}

// ParseFingerprints splits a comma-separated environment value into
// fingerprints, trimming spaces and dropping empty entries.
func ParseFingerprints(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
