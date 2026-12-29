package obs

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
)

func TestScrubFormBody(t *testing.T) {
	s := scrubber{headers: defaultScrubHeaders, fields: defaultScrubFields}

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"no equals", "not a form body", "not a form body"},
		{"single secret", "password=hunter2", "password=[scrubbed]"},
		{"secret among fields", "a=1&password=hunter2&c=3", "a=1&password=[scrubbed]&c=3"},
		{"case insensitive name", "Password=hunter2", "Password=[scrubbed]"},
		{"session token", "session_token=abc.def", "session_token=[scrubbed]"},
		{"nothing sensitive", "email=a@b.com&page=2", "email=a@b.com&page=2"},
		{"valueless pair kept", "flag&password=x", "flag&password=[scrubbed]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.scrubFormBody(tc.in); got != tc.want {
				t.Fatalf("scrubFormBody(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestBeforeSendScrubsRequest(t *testing.T) {
	s := scrubber{headers: defaultScrubHeaders, fields: defaultScrubFields}

	event := sentry.NewEvent()
	event.Request = &sentry.Request{
		Headers: map[string]string{
			"Authorization": "Bearer secret",
			"X-Request-Id":  "keep-me",
		},
		Cookies: "session=abc",
		Data:    "user=alice&password=hunter2",
	}

	got := s.beforeSend(event, nil)

	if got.Request.Headers["Authorization"] != "[scrubbed]" {
		t.Errorf("Authorization header not scrubbed: %q", got.Request.Headers["Authorization"])
	}
	if got.Request.Headers["X-Request-Id"] != "keep-me" {
		t.Errorf("non-sensitive header was altered: %q", got.Request.Headers["X-Request-Id"])
	}
	if got.Request.Cookies != "[scrubbed]" {
		t.Errorf("cookies not scrubbed: %q", got.Request.Cookies)
	}
	if got.Request.Data != "user=alice&password=[scrubbed]" {
		t.Errorf("body not scrubbed: %q", got.Request.Data)
	}
}

func TestBeforeSendNoRequest(t *testing.T) {
	s := scrubber{headers: defaultScrubHeaders, fields: defaultScrubFields}
	event := sentry.NewEvent()
	if got := s.beforeSend(event, nil); got != event {
		t.Fatal("beforeSend should return the event unchanged when Request is nil")
	}
}

func TestExtraScrubEntriesAppendToDefaults(t *testing.T) {
	scrub := scrubber{
		headers: append(append([]string(nil), defaultScrubHeaders...), "X-Api-Key"),
		fields:  append(append([]string(nil), defaultScrubFields...), "otp"),
	}

	if got := scrub.scrubFormBody("otp=123456&token=t&keep=1"); got != "otp=[scrubbed]&token=[scrubbed]&keep=1" {
		t.Errorf("extra field not scrubbed alongside defaults: %q", got)
	}

	event := sentry.NewEvent()
	event.Request = &sentry.Request{Headers: map[string]string{"X-Api-Key": "k", "Cookie": "c"}}
	got := scrub.beforeSend(event, nil)
	if got.Request.Headers["X-Api-Key"] != "[scrubbed]" {
		t.Errorf("extra header not scrubbed: %q", got.Request.Headers["X-Api-Key"])
	}
	if got.Request.Headers["Cookie"] != "[scrubbed]" {
		t.Errorf("default header no longer scrubbed after adding an extra: %q", got.Request.Headers["Cookie"])
	}
}

func TestInitPanicsWithoutService(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Init(Config{}) should panic when Service is empty")
		}
	}()
	Init(Config{})
}

func TestInitNoDSNReturnsUsableFlush(t *testing.T) {
	t.Setenv("SENTRY_DSN", "")
	flush := Init(Config{Service: "widget"})
	if flush == nil {
		t.Fatal("Init returned a nil flush func")
	}
	flush() // must not panic
}

func TestInitEnablesTracingWhenSampleRateSet(t *testing.T) {
	t.Setenv("SENTRY_DSN", "https://key@example.test/1")
	t.Setenv("SENTRY_TRACES_SAMPLE_RATE", "0.5")
	mock := &sentry.MockTransport{}
	t.Cleanup(func() { sentry.CurrentHub().BindClient(nil) })

	flush := initWith(Config{Service: "widget"}, mock)
	defer flush()

	opts := sentry.CurrentHub().Client().Options()
	if !opts.EnableTracing {
		t.Error("EnableTracing = false, want true when SENTRY_TRACES_SAMPLE_RATE > 0 — otherwise sentry-go silently ignores TracesSampleRate and samples nothing")
	}
	if opts.TracesSampleRate != 0.5 {
		t.Errorf("TracesSampleRate = %v, want 0.5", opts.TracesSampleRate)
	}
}

func TestInitDisablesTracingWhenSampleRateUnset(t *testing.T) {
	t.Setenv("SENTRY_DSN", "https://key@example.test/1")
	t.Setenv("SENTRY_TRACES_SAMPLE_RATE", "")
	mock := &sentry.MockTransport{}
	t.Cleanup(func() { sentry.CurrentHub().BindClient(nil) })

	flush := initWith(Config{Service: "widget"}, mock)
	defer flush()

	if sentry.CurrentHub().Client().Options().EnableTracing {
		t.Error("EnableTracing = true, want false when SENTRY_TRACES_SAMPLE_RATE is unset")
	}
}

func TestInitSetsServiceTag(t *testing.T) {
	t.Setenv("SENTRY_DSN", "https://key@example.test/1")
	mock := &sentry.MockTransport{}

	// initWith binds a client onto the global hub, like every real caller.
	// Unbind it afterwards so a later test cannot capture into this mock.
	t.Cleanup(func() { sentry.CurrentHub().BindClient(nil) })

	flush := initWith(Config{Service: "widget"}, mock)
	defer flush()

	sentry.CaptureException(errors.New("boom"))
	flush()

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].Tags["service"] != "widget" {
		t.Errorf("service tag = %q, want %q", events[0].Tags["service"], "widget")
	}
}

func TestCaptureUsesContextHub(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	Capture(ctx, "widget lookup failed", errors.New("boom"), "widget_id", 42, "attempt", "final")
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events on the context hub, want 1", len(events))
	}
	if got := events[0].Tags["widget_id"]; got != "42" {
		t.Errorf("widget_id tag = %q, want %q", got, "42")
	}
	if got := events[0].Tags["attempt"]; got != "final" {
		t.Errorf("attempt tag = %q, want %q", got, "final")
	}
}

func TestCaptureFallsBackToCurrentHub(t *testing.T) {
	// No hub on ctx: Capture must still reach the current hub rather than
	// silently dropping the event.
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sentry.CurrentHub().BindClient(client)
	t.Cleanup(func() { sentry.CurrentHub().BindClient(nil) })

	Capture(context.Background(), "widget lookup failed", errors.New("boom"), "widget_id", 7)
	sentry.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if got := events[0].Tags["widget_id"]; got != "7" {
		t.Errorf("widget_id tag = %q, want %q", got, "7")
	}
}

func TestCaptureWithoutErrorSendsTheMessage(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	Capture(ctx, "invoice.paid: no user_id in subscription metadata", nil, "stripe_event_id", "evt_1")
	CaptureFingerprint(ctx, "reconcile skipped", nil, []string{"reconcile", "skipped"})
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if got := events[0].Message; got != "invoice.paid: no user_id in subscription metadata" {
		t.Errorf("message = %q, want the capture message", got)
	}
	if len(events[0].Exception) != 0 {
		t.Errorf("exception = %v, want none", events[0].Exception)
	}
	if got := events[0].Tags["stripe_event_id"]; got != "evt_1" {
		t.Errorf("stripe_event_id tag = %q, want %q", got, "evt_1")
	}
	if got := events[1].Message; got != "reconcile skipped" {
		t.Errorf("fingerprinted message = %q, want %q", got, "reconcile skipped")
	}
}

func TestCaptureWithErrorKeepsTheMessage(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	Capture(ctx, "refund already made in stripe; reconcile by hand", errors.New("charge_already_refunded"), "payment_id", "p1")
	CaptureFingerprint(ctx, "reconcile failed", errors.New("conflict"), []string{"reconcile", "conflict"})
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	for i, want := range []struct{ msg, err string }{
		{"refund already made in stripe; reconcile by hand", "charge_already_refunded"},
		{"reconcile failed", "conflict"},
	} {
		ev := events[i]
		if ev.Message != want.msg {
			t.Errorf("event %d message = %q, want %q", i, ev.Message, want.msg)
		}
		if ev.Level != sentry.LevelError {
			t.Errorf("event %d level = %q, want error", i, ev.Level)
		}
		if len(ev.Exception) == 0 || ev.Exception[len(ev.Exception)-1].Value != want.err {
			t.Errorf("event %d exception = %+v, want value %q", i, ev.Exception, want.err)
		}
	}
	if got := events[0].Tags["payment_id"]; got != "p1" {
		t.Errorf("payment_id tag = %q, want %q", got, "p1")
	}
}

func TestCaptureWithErrorAndNoClientDoesNotPanic(t *testing.T) {
	hub := sentry.NewHub(nil, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)
	Capture(ctx, "no sentry configured", errors.New("boom"))
}

func TestCaptureFingerprintSetsFingerprint(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	CaptureFingerprint(ctx, "reconcile failed", errors.New("conflict"), []string{"microservice", "Conflict"}, "namespace", "prod")
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	got := events[0].Fingerprint
	want := []string{"microservice", "Conflict"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("fingerprint = %v, want %v", got, want)
	}
	if got := events[0].Tags["namespace"]; got != "prod" {
		t.Errorf("namespace tag = %q, want %q", got, "prod")
	}
}

func TestCaptureFingerprintFallsBackToCurrentHub(t *testing.T) {
	// No hub on ctx: CaptureFingerprint must still set the fingerprint via
	// the current hub rather than silently dropping it.
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sentry.CurrentHub().BindClient(client)
	t.Cleanup(func() { sentry.CurrentHub().BindClient(nil) })

	CaptureFingerprint(context.Background(), "reconcile failed", errors.New("invalid"), []string{"microservice", "Invalid"})
	sentry.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
}

func TestAddBreadcrumbAppearsOnLaterCapture(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	AddBreadcrumb(ctx, "reconcile", "resources reconciled")
	AddBreadcrumb(ctx, "reconcile", "status updated")
	Capture(ctx, "reconcile failed", errors.New("boom"))
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if len(events[0].Breadcrumbs) != 2 {
		t.Fatalf("got %d breadcrumbs, want 2", len(events[0].Breadcrumbs))
	}
	if got := events[0].Breadcrumbs[0].Message; got != "resources reconciled" {
		t.Errorf("breadcrumb[0].Message = %q, want %q", got, "resources reconciled")
	}
	if got := events[0].Breadcrumbs[1].Message; got != "status updated" {
		t.Errorf("breadcrumb[1].Message = %q, want %q", got, "status updated")
	}
}

func TestClearBreadcrumbsDropsPriorTrail(t *testing.T) {
	mock := &sentry.MockTransport{}
	client, err := sentry.NewClient(sentry.ClientOptions{
		Dsn:       "https://key@example.test/1",
		Transport: mock,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	hub := sentry.NewHub(client, sentry.NewScope())
	ctx := sentry.SetHubOnContext(context.Background(), hub)

	AddBreadcrumb(ctx, "reconcile", "leftover from an earlier, unrelated reconcile")
	ClearBreadcrumbs(ctx)
	AddBreadcrumb(ctx, "reconcile", "this reconcile's own step")
	Capture(ctx, "reconcile failed", errors.New("boom"))
	hub.Flush(0)

	events := mock.Events()
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if len(events[0].Breadcrumbs) != 1 {
		t.Fatalf("got %d breadcrumbs, want 1 (ClearBreadcrumbs should have dropped the earlier one)", len(events[0].Breadcrumbs))
	}
	if got := events[0].Breadcrumbs[0].Message; got != "this reconcile's own step" {
		t.Errorf("breadcrumb.Message = %q, want %q", got, "this reconcile's own step")
	}
}

func TestServerErrorWritesJSON500(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/things/1", nil)

	ServerError(rec, req, "could not load thing", errors.New("db down"))

	if rec.Code != 500 {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if body := rec.Body.String(); body != "{\"error\":\"could not load thing\"}\n" {
		t.Errorf("body = %q", body)
	}
}

func TestServerErrorSentryReporting(t *testing.T) {
	cases := []struct {
		name       string
		ctx        func() (context.Context, context.CancelFunc)
		wantEvents int
	}{
		{"live request is reported", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, 1},
		{"client disconnect is not reported", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, 0},
		{"request timeout is still reported", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Unix(0, 0))
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := &sentry.MockTransport{}
			client, err := sentry.NewClient(sentry.ClientOptions{
				Dsn:       "https://key@example.test/1",
				Transport: mock,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			hub := sentry.NewHub(client, sentry.NewScope())
			ctx, cancel := tc.ctx()
			defer cancel()
			ctx = sentry.SetHubOnContext(ctx, hub)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/videos/1/segment/0.ts", nil).WithContext(ctx)

			ServerError(rec, req, "internal server error", fmt.Errorf("get video by id: %w", ctx.Err()))
			hub.Flush(0)

			if got := len(mock.Events()); got != tc.wantEvents {
				t.Errorf("got %d Sentry events, want %d", got, tc.wantEvents)
			}
			if rec.Code != 500 {
				t.Errorf("status = %d, want 500", rec.Code)
			}
		})
	}
}

func TestCaptureSentryReporting(t *testing.T) {
	contexts := []struct {
		name       string
		ctx        func() (context.Context, context.CancelFunc)
		wantEvents int
	}{
		{"live context is reported", func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, 1},
		{"cancelled context is not reported", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, 0},
		{"timed-out context is still reported", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Unix(0, 0))
		}, 1},
	}
	captures := map[string]func(ctx context.Context){
		"Capture": func(ctx context.Context) {
			Capture(ctx, "photo download failed", errors.New("write: broken pipe"), "photo_id", "p1")
		},
		"CaptureFingerprint": func(ctx context.Context) {
			CaptureFingerprint(ctx, "reconcile failed", errors.New("boom"), []string{"reconcile"})
		},
	}
	for fn, capture := range captures {
		for _, tc := range contexts {
			t.Run(fn+"/"+tc.name, func(t *testing.T) {
				mock := &sentry.MockTransport{}
				client, err := sentry.NewClient(sentry.ClientOptions{
					Dsn:       "https://key@example.test/1",
					Transport: mock,
				})
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				hub := sentry.NewHub(client, sentry.NewScope())
				ctx, cancel := tc.ctx()
				defer cancel()

				capture(sentry.SetHubOnContext(ctx, hub))
				hub.Flush(0)

				if got := len(mock.Events()); got != tc.wantEvents {
					t.Errorf("got %d Sentry events, want %d", got, tc.wantEvents)
				}
			})
		}
	}
}

func TestStrFormatsNonStringFields(t *testing.T) {
	// str falls through to jsonString for values that are neither string
	// nor error; logFields must not panic on them.
	logFields("mixed fields", nil, "count", 3, "meta", map[string]int{"a": 1})
}

func TestTagsFromFields(t *testing.T) {
	got := tagsFromFields("widget_id", 42, "attempt", "final", "err", errors.New("boom"), 7, "skipped: non-string key", "odd_key_no_value")
	want := map[string]string{"widget_id": "42", "attempt": "final", "err": "boom"}
	if len(got) != len(want) {
		t.Fatalf("tagsFromFields() = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("tag %q = %q, want %q", k, got[k], v)
		}
	}
}

func TestRevisionSafeInTest(t *testing.T) {
	// In `go test` the binary carries no vcs.revision, so this is "".
	// The point is that Revision never panics and returns a plain string.
	if r := Revision(); r != "" && len(r) != 40 {
		t.Errorf("Revision() = %q, want empty or a 40-char SHA", r)
	}
}
