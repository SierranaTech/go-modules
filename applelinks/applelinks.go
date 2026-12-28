// Package applelinks serves the site association file at
// /.well-known/apple-app-site-association, which lets an iPhone app open a
// site's links. It is the iOS counterpart of assetlinks.
package applelinks

import (
	"encoding/json"
	"net/http"
)

type file struct {
	AppLinks appLinks `json:"applinks"`
}

type appLinks struct {
	Details []detail `json:"details"`
}

type detail struct {
	AppIDs     []string    `json:"appIDs"`
	Components []component `json:"components"`
}

type component struct {
	Path    string `json:"/"`
	Exclude bool   `json:"exclude,omitempty"`
}

// Handler lets the app open every link to the site except the browserOnly
// paths. In those, * matches anything, but /auth/* doesn't cover /auth itself.
// appID is the Apple team ID and bundle ID, such as
// ABCDE12345.uk.co.sierrana.portal. An empty one answers 404.
//
// Pass the sign-in callback as browserOnly. Safari and the app don't share
// cookies, so a sign-in started in Safari fails if its last step opens the app.
func Handler(appID string, browserOnly ...string) http.Handler {
	if appID == "" {
		return http.NotFoundHandler()
	}
	// iOS takes the first component that matches, so exclusions come first.
	var components []component
	for _, path := range browserOnly {
		components = append(components, component{Path: path, Exclude: true})
	}
	components = append(components, component{Path: "/*"})
	body, err := json.Marshal(file{AppLinks: appLinks{Details: []detail{{AppIDs: []string{appID}, Components: components}}}})
	if err != nil {
		panic(err) // only strings and booleans, so unreachable
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(body)
	})
}
