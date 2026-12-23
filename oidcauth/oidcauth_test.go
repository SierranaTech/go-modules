package oidcauth_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/SierranaTech/go-modules/oidcauth"
)

// newTestDB opens an isolated, schema-applied Postgres database for one test,
// dropped on cleanup. Skips when TEST_DATABASE_URL is unset. pgx/v5/stdlib is
// test-only here, exactly as a consumer would use it to build the *sql.DB that
// New takes; the package itself imports only database/sql.
func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	adminDSN := os.Getenv("TEST_DATABASE_URL")
	if adminDSN == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping database integration test")
	}
	ctx := context.Background()
	name := "oidcauth_test_" + randToken()

	withAdmin(t, adminDSN, func(admin *sql.DB) {
		if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+quoteIdent(name)); err != nil {
			t.Fatalf("create database %s: %v", name, err)
		}
	})
	t.Cleanup(func() {
		withAdmin(t, adminDSN, func(admin *sql.DB) {
			if _, err := admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+quoteIdent(name)+` WITH (FORCE)`); err != nil {
				t.Logf("cleanup: drop database %s: %v", name, err)
			}
		})
	})

	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatalf("parse TEST_DATABASE_URL: %v", err)
	}
	u.Path = "/" + name
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ExecContext(ctx, oidcauth.Schema); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
	return db
}

func withAdmin(t *testing.T, dsn string, fn func(*sql.DB)) {
	t.Helper()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open admin connection: %v", err)
	}
	defer func() { _ = admin.Close() }()
	fn(admin)
}

func randToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// clock is the injected time source. Tests advance it instead of sleeping.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// fakeIssuer is an in-process OpenID Connect provider: discovery,
// authorization (which redirects straight back with a code), token (which
// checks client_secret_basic, the code and a PKCE verifier) and userinfo
// (which checks the bearer token). ID tokens carry a junk signature: the
// package under test does not verify them (ADR 0003).
type fakeIssuer struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string
	now          func() time.Time

	mu            sync.Mutex
	user          map[string]any
	lastNonce     string
	down          bool
	tokenEndpoint string
	authError     string
	idTokenEdit   func(map[string]any)
}

func newFakeIssuer(t *testing.T, user map[string]any, now func() time.Time) *fakeIssuer {
	t.Helper()
	// The secret carries reserved characters so the RFC 6749 2.3.1 form
	// encoding of the Basic header is exercised, not just assumed.
	f := &fakeIssuer{clientID: "test-client", clientSecret: "s3cr3t+with/reserved=chars%", user: user, now: now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		down, tokenEndpoint := f.down, f.tokenEndpoint
		f.mu.Unlock()
		if down {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if tokenEndpoint == "" {
			tokenEndpoint = f.srv.URL + "/token"
		}
		writeJSON(w, map[string]string{
			"issuer":                 f.srv.URL,
			"authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint":         tokenEndpoint,
			"userinfo_endpoint":      f.srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.lastNonce = q.Get("nonce")
		authError := f.authError
		f.mu.Unlock()
		back, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		bq := back.Query()
		bq.Set("state", q.Get("state"))
		if authError != "" {
			bq.Set("error", authError)
		} else {
			bq.Set("code", "fake-code")
		}
		back.RawQuery = bq.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		rawID, rawSecret, ok := r.BasicAuth()
		id, _ := url.QueryUnescape(rawID)
		secret, _ := url.QueryUnescape(rawSecret)
		if !ok || id != f.clientID || secret != f.clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			writeJSON(w, map[string]string{"error": "invalid_client"})
			return
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "authorization_code" ||
			r.PostForm.Get("code") != "fake-code" || r.PostForm.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_grant"})
			return
		}
		f.mu.Lock()
		payload := map[string]any{
			"iss": f.srv.URL, "sub": f.user["sub"], "aud": f.clientID,
			"exp": f.now().Add(5 * time.Minute).Unix(), "iat": f.now().Unix(), "nonce": f.lastNonce,
		}
		if f.idTokenEdit != nil {
			f.idTokenEdit(payload)
		}
		f.mu.Unlock()
		writeJSON(w, map[string]string{
			"access_token": "fake-access", "token_type": "Bearer", "id_token": fakeIDToken(t, payload),
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-access" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, f.user)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIssuer) set(fn func(*fakeIssuer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func fakeIDToken(t *testing.T, payload map[string]any) string {
	t.Helper()
	seg := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return seg(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + seg(payload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("not-a-signature"))
}

func defaultUser() map[string]any {
	return map[string]any{
		"sub": "user-1", "preferred_username": "alice", "name": "Alice Example",
		"email": "alice@example.com", "picture": "https://img.example.com/alice.png",
		"groups": []string{"app-users", "other"},
	}
}

// stack wires an Auth against a fake issuer and a real database, mounted
// behind a jar-carrying http.Client so cookies flow between requests exactly
// as they would in a browser.
type stack struct {
	auth   *oidcauth.Auth
	db     *sql.DB
	clock  *clock
	issuer *fakeIssuer
	srv    *httptest.Server
	client *http.Client
	// noRedirect shares the jar but stops at the first redirect.
	noRedirect *http.Client
}

func newStack(t *testing.T, user map[string]any, mod func(*oidcauth.Config)) *stack {
	t.Helper()
	db := newTestDB(t)
	clk := &clock{t: time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)}
	issuer := newFakeIssuer(t, user, clk.Now)

	var auth *oidcauth.Auth
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) { auth.LoginHandler(w, r) })
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) { auth.CallbackHandler(w, r) })
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) { auth.LogoutHandler(w, r) })
	mux.Handle("GET /auth/me", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.RequireAuth(http.HandlerFunc(auth.MeHandler)).ServeHTTP(w, r)
	}))
	mux.Handle("GET /protected", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, _ := oidcauth.UserFromContext(r.Context())
			_, _ = io.WriteString(w, "hello "+u.Username)
		})).ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "home") })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := oidcauth.Config{
		IssuerURL:    issuer.srv.URL,
		ClientID:     issuer.clientID,
		ClientSecret: issuer.clientSecret,
		RedirectURL:  srv.URL + "/auth/callback",
		BaseURL:      srv.URL,
		Now:          clk.Now,
	}
	if mod != nil {
		mod(&cfg)
	}
	var err error
	auth, err = oidcauth.New(db, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &stack{
		auth: auth, db: db, clock: clk, issuer: issuer, srv: srv,
		client: &http.Client{Jar: jar},
		noRedirect: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

func (s *stack) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := s.client.Get(s.srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// login runs the whole redirect chain and returns the final response.
func (s *stack) login(t *testing.T) (*http.Response, string) {
	t.Helper()
	return s.get(t, "/auth/login")
}

func (s *stack) sessionCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestLoginFlowCreatesSessionAndAuthenticates(t *testing.T) {
	s := newStack(t, defaultUser(), func(c *oidcauth.Config) { c.AllowedGroups = []string{"app-users"} })

	resp, body := s.login(t)
	if resp.StatusCode != http.StatusOK || body != "home" {
		t.Fatalf("login landed on %d %q, want 200 home", resp.StatusCode, body)
	}
	if n := s.sessionCount(t); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}

	resp, body = s.get(t, "/protected")
	if resp.StatusCode != http.StatusOK || body != "hello alice" {
		t.Fatalf("/protected = %d %q", resp.StatusCode, body)
	}

	resp, body = s.get(t, "/auth/me")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/me = %d %q", resp.StatusCode, body)
	}
	var me oidcauth.User
	if err := json.Unmarshal([]byte(body), &me); err != nil {
		t.Fatal(err)
	}
	if me.Subject != "user-1" || me.Username != "alice" || me.Email != "alice@example.com" ||
		me.AvatarURL != "https://img.example.com/alice.png" || strings.Join(me.Groups, ",") != "app-users,other" {
		t.Errorf("me = %+v", me)
	}

	// Signing in again updates the same user rather than creating another.
	s.issuer.set(func(f *fakeIssuer) { f.user["name"] = "Alice Renamed" })
	s.login(t)
	var users int
	var name string
	if err := s.db.QueryRow(`SELECT count(*), max(name) FROM users`).Scan(&users, &name); err != nil {
		t.Fatal(err)
	}
	if users != 1 || name != "Alice Renamed" {
		t.Errorf("users = %d, name = %q", users, name)
	}
}

func TestLoginRejectedWhenNotInAllowedGroups(t *testing.T) {
	s := newStack(t, defaultUser(), func(c *oidcauth.Config) { c.AllowedGroups = []string{"admins"} })

	resp, _ := s.login(t)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login = %d, want 403", resp.StatusCode)
	}
	if n := s.sessionCount(t); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
	if resp, _ := s.get(t, "/protected"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/protected = %d, want 401", resp.StatusCode)
	}
}

func TestIssuerErrorRedirect(t *testing.T) {
	for name, tc := range map[string]struct {
		authError string
		want      int
	}{
		"access_denied is forbidden":   {"access_denied", http.StatusForbidden},
		"other errors are bad request": {"server_error", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, defaultUser(), nil)
			s.issuer.set(func(f *fakeIssuer) { f.authError = tc.authError })
			resp, _ := s.login(t)
			if resp.StatusCode != tc.want {
				t.Fatalf("login = %d, want %d", resp.StatusCode, tc.want)
			}
			if n := s.sessionCount(t); n != 0 {
				t.Fatalf("sessions = %d, want 0", n)
			}
		})
	}
}

func TestTamperedStateRejected(t *testing.T) {
	s := newStack(t, defaultUser(), nil)

	// Start the flow so the state cookie exists, but stop at the redirect.
	resp, err := s.noRedirect.Get(s.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login = %d, want 302", resp.StatusCode)
	}

	resp, _ = s.get(t, "/auth/callback?code=fake-code&state=wrong")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback = %d, want 400", resp.StatusCode)
	}
	if n := s.sessionCount(t); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
}

func TestInvalidIDTokenRejected(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"nonce mismatch":                func(p map[string]any) { p["nonce"] = "someone-elses" },
		"audience is another app":       func(p map[string]any) { p["aud"] = "other-client" },
		"expired":                       func(p map[string]any) { p["exp"] = time.Date(2026, 10, 25, 11, 0, 0, 0, time.UTC).Unix() },
		"subject differs from userinfo": func(p map[string]any) { p["sub"] = "user-2" },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, defaultUser(), nil)
			s.issuer.set(func(f *fakeIssuer) { f.idTokenEdit = edit })
			resp, _ := s.login(t)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("login = %d, want 400", resp.StatusCode)
			}
			if n := s.sessionCount(t); n != 0 {
				t.Fatalf("sessions = %d, want 0", n)
			}
		})
	}
}

func TestAuthenticateDistinguishesNoSessionFromAUser(t *testing.T) {
	s := newStack(t, defaultUser(), nil)

	anon, _ := http.NewRequest(http.MethodGet, s.srv.URL+"/", nil)
	if _, err := s.auth.Authenticate(anon); !errors.Is(err, oidcauth.ErrUnauthenticated) {
		t.Fatalf("Authenticate without cookie: err = %v, want ErrUnauthenticated", err)
	}

	s.login(t)
	signedIn, _ := http.NewRequest(http.MethodGet, s.srv.URL+"/", nil)
	for _, c := range s.client.Jar.Cookies(signedIn.URL) {
		signedIn.AddCookie(c)
	}
	user, err := s.auth.Authenticate(signedIn)
	if err != nil || user.Username != "alice" {
		t.Fatalf("Authenticate with session: user = %+v, err = %v", user, err)
	}
}

func TestProtectedRouteRejectsNoCookie(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	resp, body := s.get(t, "/protected")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "authentication required") {
		t.Fatalf("/protected = %d %q", resp.StatusCode, body)
	}
}

func TestUnauthenticatedHandlerReplacesDefault401(t *testing.T) {
	s := newStack(t, defaultUser(), func(c *oidcauth.Config) {
		c.Unauthenticated = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
		})
	})
	resp, err := s.noRedirect.Get(s.srv.URL + "/protected")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/auth/login" {
		t.Fatalf("/protected = %d Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	s.login(t)

	resp, err := s.client.Post(s.srv.URL+"/auth/logout", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout landed on %d", resp.StatusCode)
	}
	if n := s.sessionCount(t); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
	if resp, _ := s.get(t, "/protected"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/protected after logout = %d, want 401", resp.StatusCode)
	}
}

func TestSessionExpires(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	s.login(t)

	s.clock.Advance(7*24*time.Hour - time.Minute)
	if resp, _ := s.get(t, "/protected"); resp.StatusCode != http.StatusOK {
		t.Fatalf("/protected just before expiry = %d, want 200", resp.StatusCode)
	}
	s.clock.Advance(2 * time.Minute)
	if resp, _ := s.get(t, "/protected"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/protected after expiry = %d, want 401", resp.StatusCode)
	}
}

func TestDiscoveryRetriedAfterIssuerOutage(t *testing.T) {
	s := newStack(t, defaultUser(), nil)

	s.issuer.set(func(f *fakeIssuer) { f.down = true })
	if resp, _ := s.login(t); resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("login with issuer down = %d, want 500", resp.StatusCode)
	}

	s.issuer.set(func(f *fakeIssuer) { f.down = false })
	if resp, body := s.login(t); resp.StatusCode != http.StatusOK || body != "home" {
		t.Fatalf("login after recovery = %d %q, want 200 home", resp.StatusCode, body)
	}
}

func TestPlainHTTPEndpointInDiscoveryRejected(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	s.issuer.set(func(f *fakeIssuer) { f.tokenEndpoint = "http://auth.example.com/token" })
	if resp, _ := s.login(t); resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("login with a plain-http token endpoint = %d, want 500", resp.StatusCode)
	}
	if n := s.sessionCount(t); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
}

func TestCallbackWithoutCodeRejected(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	resp, err := s.noRedirect.Get(s.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	resp, _ = s.get(t, "/auth/callback?state="+url.QueryEscape(loc.Query().Get("state")))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("callback without code = %d, want 400", resp.StatusCode)
	}
}

func TestCreateSweepsTheUsersExpiredSessions(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	s.login(t)
	s.clock.Advance(8 * 24 * time.Hour)
	s.login(t)
	if n := s.sessionCount(t); n != 1 {
		t.Fatalf("sessions after re-login past expiry = %d, want 1", n)
	}
}

// An app with its own users and sessions gets the identity and nothing else:
// no database, no oidcauth cookie, the app writes the response.
func TestOnSignInReceivesTheIdentityWithoutADatabase(t *testing.T) {
	clk := &clock{t: time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)}
	user := defaultUser()
	user["email_verified"] = true
	issuer := newFakeIssuer(t, user, clk.Now)

	var got *oidcauth.Identity
	var auth *oidcauth.Auth
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) { auth.LoginHandler(w, r) })
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) { auth.CallbackHandler(w, r) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var err error
	auth, err = oidcauth.New(nil, oidcauth.Config{
		IssuerURL: issuer.srv.URL, ClientID: issuer.clientID, ClientSecret: issuer.clientSecret,
		RedirectURL: srv.URL + "/auth/callback", BaseURL: srv.URL, AllowedGroups: []string{"app-users"}, Now: clk.Now,
		OnSignIn: func(w http.ResponseWriter, r *http.Request, id *oidcauth.Identity) {
			got = id
			w.WriteHeader(http.StatusTeapot)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("login landed on %d, want the OnSignIn response", resp.StatusCode)
	}
	if got == nil || got.Subject != "user-1" || got.Username != "alice" || !got.EmailVerified || !got.GroupsPresent ||
		strings.Join(got.Groups, ",") != "app-users,other" {
		t.Fatalf("identity = %+v", got)
	}
	for _, c := range jar.Cookies(resp.Request.URL) {
		if c.Name == "session" {
			t.Fatal("oidcauth set its own session cookie despite OnSignIn")
		}
	}

	// The session handlers refuse cleanly rather than touching a nil db.
	bare, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if _, err := auth.Authenticate(bare); !errors.Is(err, oidcauth.ErrNoDatabase) {
		t.Fatalf("Authenticate without db: err = %v, want ErrNoDatabase", err)
	}
	rec := httptest.NewRecorder()
	auth.LogoutHandler(rec, bare)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("LogoutHandler without db = %d, want 500", rec.Code)
	}
}

// A cross-site GET to the callback carrying only ?error= must not wipe a
// sign-in that is still in flight.
func TestErrorRedirectWithoutMatchingStateKeepsTheFlow(t *testing.T) {
	s := newStack(t, defaultUser(), nil)
	// Walk the flow by hand up to the issuer's redirect back, without
	// following it.
	resp, err := s.noRedirect.Get(s.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp, err = s.noRedirect.Get(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}

	if resp, _ := s.get(t, "/auth/callback?error=access_denied"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("stray error callback = %d, want 400", resp.StatusCode)
	}
	// Finishing the real flow still works: the cookies survived.
	resp, _ = s.get(t, back.RequestURI())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("real callback after stray error = %d, want 200", resp.StatusCode)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	valid := oidcauth.Config{
		IssuerURL: "https://auth.example.com", ClientID: "c", ClientSecret: "s",
		RedirectURL: "https://app.example.com/auth/callback", BaseURL: "https://app.example.com",
	}
	// A closed handle is enough: New never touches the database.
	db, _ := sql.Open("pgx", "postgres://unused")
	_ = db.Close()
	if _, err := oidcauth.New(db, valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := oidcauth.New(nil, valid); err == nil || !strings.Contains(err.Error(), "OnSignIn") {
		t.Fatalf("nil db without OnSignIn: err = %v, want a db requirement", err)
	}

	loopback := valid
	loopback.IssuerURL = "http://127.0.0.1:9999"
	if _, err := oidcauth.New(db, loopback); err != nil {
		t.Fatalf("loopback http issuer rejected: %v", err)
	}

	plain := valid
	plain.IssuerURL = "http://auth.example.com"
	if _, err := oidcauth.New(db, plain); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http issuer: err = %v, want https requirement", err)
	}

	withHook := valid
	withHook.OnSignIn = func(http.ResponseWriter, *http.Request, *oidcauth.Identity) {}
	if _, err := oidcauth.New(nil, withHook); err != nil {
		t.Fatalf("nil db with OnSignIn rejected: %v", err)
	}

	missing := valid
	missing.ClientSecret = ""
	missing.BaseURL = ""
	_, err := oidcauth.New(db, missing)
	if err == nil || !strings.Contains(err.Error(), "ClientSecret") || !strings.Contains(err.Error(), "BaseURL") {
		t.Fatalf("missing fields: err = %v", err)
	}
}

func TestAfterSignIn(t *testing.T) {
	for name, tc := range map[string]struct {
		hook         func(context.Context, *oidcauth.User) error
		wantStatus   int
		wantSessions int
	}{
		"nil hook keeps the default flow": {nil, http.StatusOK, 1},
		"nil error creates the session": {
			func(context.Context, *oidcauth.User) error { return nil }, http.StatusOK, 1,
		},
		"refusal answers 403 with no session": {
			func(context.Context, *oidcauth.User) error {
				return fmt.Errorf("not a member: %w", oidcauth.ErrSignInRefused)
			}, http.StatusForbidden, 0,
		},
		"other error answers 500 with no session": {
			func(context.Context, *oidcauth.User) error { return errors.New("db down") },
			http.StatusInternalServerError, 0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, defaultUser(), func(c *oidcauth.Config) { c.AfterSignIn = tc.hook })
			resp, body := s.login(t)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("login = %d %q, want %d", resp.StatusCode, body, tc.wantStatus)
			}
			if n := s.sessionCount(t); n != tc.wantSessions {
				t.Fatalf("sessions = %d, want %d", n, tc.wantSessions)
			}
			if tc.wantSessions == 0 {
				if resp, _ := s.get(t, "/protected"); resp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("/protected = %d, want 401", resp.StatusCode)
				}
			}
		})
	}
}

// The hook gets the upserted User and, through the ctx, whether the groups
// claim was sent at all: the stored User.Groups is [] either way.
func TestAfterSignInSeesWhetherTheGroupsClaimWasSent(t *testing.T) {
	for name, tc := range map[string]struct {
		groups      any
		omit        bool
		wantPresent bool
	}{
		"groups sent":       {groups: []string{"app-users"}, wantPresent: true},
		"empty groups list": {groups: []string{}, wantPresent: true},
		"null groups":       {groups: nil, wantPresent: false},
		"no groups claim":   {omit: true, wantPresent: false},
	} {
		t.Run(name, func(t *testing.T) {
			user := defaultUser()
			if tc.omit {
				delete(user, "groups")
			} else {
				user["groups"] = tc.groups
			}
			var gotUser *oidcauth.User
			var gotID *oidcauth.Identity
			s := newStack(t, user, func(c *oidcauth.Config) {
				c.AfterSignIn = func(ctx context.Context, u *oidcauth.User) error {
					gotUser = u
					gotID, _ = oidcauth.IdentityFromContext(ctx)
					return nil
				}
			})
			if resp, body := s.login(t); resp.StatusCode != http.StatusOK {
				t.Fatalf("login = %d %q", resp.StatusCode, body)
			}
			if gotUser == nil || gotUser.ID == 0 || gotUser.Subject != "user-1" {
				t.Fatalf("hook user = %+v, want the upserted row", gotUser)
			}
			if gotID == nil || gotID.Subject != "user-1" || gotID.GroupsPresent != tc.wantPresent {
				t.Fatalf("hook identity = %+v, want GroupsPresent %v", gotID, tc.wantPresent)
			}
		})
	}
	if _, ok := oidcauth.IdentityFromContext(context.Background()); ok {
		t.Fatal("IdentityFromContext found an identity on a bare context")
	}
}

func TestSignInWithoutAGroupsClaimKeepsStoredGroups(t *testing.T) {
	var got []string
	s := newStack(t, defaultUser(), func(c *oidcauth.Config) {
		c.AfterSignIn = func(ctx context.Context, u *oidcauth.User) error {
			got = u.Groups
			if id, _ := oidcauth.IdentityFromContext(ctx); !id.GroupsPresent {
				return oidcauth.ErrSignInRefused
			}
			return nil
		}
	})
	s.issuer.set(func(f *fakeIssuer) { f.user["groups"] = []string{"app-users"} })
	if resp, body := s.login(t); resp.StatusCode != http.StatusOK {
		t.Fatalf("first login = %d %q", resp.StatusCode, body)
	}
	s.issuer.set(func(f *fakeIssuer) { delete(f.user, "groups") })
	if resp, _ := s.login(t); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login without groups claim = %d, want 403", resp.StatusCode)
	}
	if !slices.Equal(got, []string{"app-users"}) {
		t.Fatalf("stored groups after refused sign-in = %v, want [app-users]", got)
	}
}

func TestRequireGroup(t *testing.T) {
	errCheck := errors.New("snapshot unavailable")
	for name, tc := range map[string]struct {
		group  string
		check  func(context.Context, *oidcauth.User) (bool, error)
		signIn bool
		want   int
	}{
		"in the group with no check passes": {"app-users", nil, true, http.StatusOK},
		"in the group and check true passes": {
			"app-users", func(_ context.Context, u *oidcauth.User) (bool, error) { return u.Subject == "user-1", nil },
			true, http.StatusOK,
		},
		"missing group is forbidden":    {"admins", nil, true, http.StatusForbidden},
		"empty group name is forbidden": {"", nil, true, http.StatusForbidden},
		"check false is forbidden": {
			"app-users", func(context.Context, *oidcauth.User) (bool, error) { return false, nil }, true, http.StatusForbidden,
		},
		"check error is forbidden": {
			"app-users", func(context.Context, *oidcauth.User) (bool, error) { return true, errCheck }, true, http.StatusForbidden,
		},
		"no session is unauthenticated": {"app-users", nil, false, http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStack(t, defaultUser(), nil)
			if tc.signIn {
				s.login(t)
			}
			reached := false
			h := s.auth.RequireGroup(tc.group, tc.check)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if u, ok := oidcauth.UserFromContext(r.Context()); !ok || u.Subject != "user-1" {
					t.Errorf("handler user = %+v, %v", u, ok)
				}
				reached = true
			}))
			req := httptest.NewRequest(http.MethodGet, s.srv.URL+"/admin", nil)
			srvURL, _ := url.Parse(s.srv.URL)
			for _, c := range s.client.Jar.Cookies(srvURL) {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			if reached != (tc.want == http.StatusOK) {
				t.Fatalf("handler reached = %v with status %d", reached, rec.Code)
			}
		})
	}
}
