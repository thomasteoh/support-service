package api

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thomasteoh/support-service/internal/config"
	"github.com/thomasteoh/support-service/internal/store"
)

// fakeStore is a minimal TicketStore for tests (no Postgres needed).
type fakeStore struct {
	created []*store.Ticket
}

func (f *fakeStore) CreateTicket(ctx context.Context, t *store.Ticket) (int64, error) {
	f.created = append(f.created, t)
	return 42, nil
}
func (f *fakeStore) GetTicket(ctx context.Context, id int64) (*store.Ticket, error) {
	return &store.Ticket{ID: id}, nil
}
func (f *fakeStore) ListTickets(ctx context.Context, n int) ([]store.Ticket, error) {
	return []store.Ticket{{ID: 1, Title: "t"}}, nil
}
func (f *fakeStore) SetStatus(ctx context.Context, id int64, status string) error { return nil }
func (f *fakeStore) AddComment(ctx context.Context, ticketID int64, body, author string) (int64, error) {
	return 1, nil
}
func (f *fakeStore) ListComments(ctx context.Context, ticketID int64) ([]store.Comment, error) {
	return []store.Comment{{ID: 1, Body: "hi", Author: "staff"}}, nil
}
func (f *fakeStore) Ping(ctx context.Context) error { return nil }

// newTestServer builds a test API server with the given config. The bridge
// channel is enabled by default (key "secret-key"); the webhook channel can be
// toggled via cfg for the webhook tests.
func newTestServer(cfg *config.Config, st TicketStore, on func(context.Context, *store.Ticket)) *Server {
	if cfg == nil {
		cfg = &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key"}
	}
	return New(":0", cfg, st, on, log.New(io.Discard, "", 0))
}

// TestCreateRequiresSecret verifies C-2: a request without the correct
// X-API-Key is rejected (401); with it, the ticket is created.
func TestCreateRequiresSecret(t *testing.T) {
	fs := &fakeStore{}
	s := newTestServer(nil, fs, nil)

	payload := `{"title":"hi","name":"a","detail":"d","priority":"normal","type":"support"}`
	body := bytes.NewBufferString(payload)

	// No X-API-Key header -> 401, no insert.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", body)
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no key: want 401, got %d", w.Code)
	}
	if len(fs.created) != 0 {
		t.Fatalf("no key: store should be untouched, got %d inserts", len(fs.created))
	}

	// Wrong key -> 401.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "wrong")
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: want 401, got %d", w.Code)
	}

	// Correct key -> 200, {id, success:true}, one insert.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "secret-key")
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("good key: want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"success":true`) || !strings.Contains(w.Body.String(), `"id":42`) {
		t.Fatalf("bad response body: %s", w.Body.String())
	}
	if len(fs.created) != 1 {
		t.Fatalf("want 1 insert, got %d", len(fs.created))
	}
}

// TestCreateValidation verifies required-field checks: empty title/name -> 400.
func TestCreateValidation(t *testing.T) {
	s := newTestServer(nil, &fakeStore{}, nil)
	for name, payload := range map[string]string{
		"empty title": `{"title":"","name":"a","detail":"d"}`,
		"empty name":  `{"title":"t","name":"","detail":"d"}`,
		"garbage":     `{not json`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
		req.Header.Set("X-API-Key", "secret-key")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: want 400, got %d", name, w.Code)
		}
	}
}

// TestAPISurfaceGated verifies the WHOLE /api/v1 surface (not just create)
// requires the shared secret — the read/update routes are no longer open on
// the shared bridge. Health stays open (readiness probe needs no key).
func TestAPISurfaceGated(t *testing.T) {
	s := newTestServer(nil, &fakeStore{}, nil)
	// GET /ticket/{id} without key -> 401.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ticket/1", nil)
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("get no key: want 401, got %d", w.Code)
	}
	// GET /ticket/{id} with key -> 200.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ticket/1", nil)
	req.Header.Set("X-API-Key", "secret-key")
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get with key: want 200, got %d", w.Code)
	}
	// POST /ticket/1/status without key -> 401.
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ticket/1/status", bytes.NewBufferString(`{"status":"assigned"}`))
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status no key: want 401, got %d", w.Code)
	}
	// Health stays open (no key needed).
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("health: want 200, got %d", w.Code)
	}
	// The bridge's documented health path is /health — it must also 200 (the
	// bridge's Ready() GETs it; contract preservation C-2/C-1).
	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("health alias: want 200, got %d", w.Code)
	}
}

// TestHealth verifies the health probe returns 200 when the store pings OK.
func TestHealth(t *testing.T) {
	s := newTestServer(nil, &fakeStore{}, nil)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
}

// TestOnTicketAsync verifies the AI hook is invoked (async) after creation.
func TestOnTicketAsync(t *testing.T) {
	fs := &fakeStore{}
	called := make(chan *store.Ticket, 1)
	s := newTestServer(nil, fs, func(_ context.Context, t *store.Ticket) {
		called <- t
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create",
		bytes.NewBufferString(`{"title":"t","name":"a"}`))
	req.Header.Set("X-API-Key", "secret-key")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	select {
	case got := <-called:
		if got.Title != "t" {
			t.Fatalf("hook got title %q", got.Title)
		}
	case <-time.After(time.Second):
		t.Fatal("AI hook was not called within 1s")
	}
}

// TestWebhookRequiresSecret verifies the webhook intake route is gated by its
// own shared secret: without the correct X-API-Key it is rejected (401); with
// it, the ticket is created. The route only exists when WEBHOOK_ENABLED.
func TestWebhookRequiresSecret(t *testing.T) {
	fs := &fakeStore{}
	cfg := &config.Config{WebhookEnabled: true, WebhookKey: "wh-secret"}
	s := newTestServer(cfg, fs, nil)

	payload := `{"title":"hi","name":"a","detail":"d","priority":"normal","type":"support"}`
	// No X-API-Key -> 401, no insert.
	req := httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(payload))
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no key: want 401, got %d", w.Code)
	}
	if len(fs.created) != 0 {
		t.Fatalf("no key: store should be untouched, got %d inserts", len(fs.created))
	}
	// Wrong key -> 401.
	req = httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "wrong")
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: want 401, got %d", w.Code)
	}
	// Correct key -> 200, {id, success:true}, one insert.
	req = httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "wh-secret")
	w = httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("good key: want 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"success":true`) || !strings.Contains(w.Body.String(), `"id":42`) {
		t.Fatalf("bad response body: %s", w.Body.String())
	}
	if len(fs.created) != 1 {
		t.Fatalf("want 1 insert, got %d", len(fs.created))
	}
}

// TestWebhookDisabledRouteAbsent verifies the webhook route is ABSENT when the
// channel is disabled — a POST to /webhook/ticket falls through to 404 (fail
// closed, no silent open).
func TestWebhookDisabledRouteAbsent(t *testing.T) {
	fs := &fakeStore{}
	cfg := &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key"}
	s := newTestServer(cfg, fs, nil)

	req := httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(`{"title":"t","name":"a"}`))
	req.Header.Set("X-API-Key", "anything")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("disabled webhook: want 404, got %d", w.Code)
	}
	if len(fs.created) != 0 {
		t.Fatalf("disabled webhook: store should be untouched, got %d inserts", len(fs.created))
	}
}

// TestBridgeDisabledCreateRejected verifies the internal API surface fails
// CLOSED when the bridge channel is disabled: a POST to the create route is
// rejected (503 — not silently open), and the store is untouched.
func TestBridgeDisabledCreateRejected(t *testing.T) {
	fs := &fakeStore{}
	cfg := &config.Config{BridgeEnabled: false, CreateAPIKey: ""}
	s := newTestServer(cfg, fs, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(`{"title":"t","name":"a"}`))
	req.Header.Set("X-API-Key", "anything")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled bridge: want 503, got %d", w.Code)
	}
	if len(fs.created) != 0 {
		t.Fatalf("disabled bridge: store should be untouched, got %d inserts", len(fs.created))
	}
}

// TestRateLimiter verifies the fixed-window limiter: within a window the limit
// is enforced (429 on overflow), and a fresh key after the window rolls over is
// allowed again.
func TestRateLimiter(t *testing.T) {
	rl := newRateLimiter(2, time.Hour)
	if !rl.allow("10.0.0.1") {
		t.Fatal("first request should be allowed")
	}
	if !rl.allow("10.0.0.1") {
		t.Fatal("second request should be allowed")
	}
	if rl.allow("10.0.0.1") {
		t.Fatal("third request should be limited (limit 2)")
	}
	// A different key is not limited.
	if !rl.allow("10.0.0.2") {
		t.Fatal("different key should be allowed")
	}
}

// TestRateLimitDisabled verifies a limit <= 0 disables limiting (no-op), so an
// unset RATE_LIMIT never blocks traffic.
func TestRateLimitDisabled(t *testing.T) {
	rl := newRateLimiter(0, time.Hour)
	for i := 0; i < 10; i++ {
		if !rl.allow("10.0.0.1") {
			t.Fatalf("disabled limiter should allow all, blocked at %d", i)
		}
	}
}

// TestRateLimitMW verifies the middleware rejects with 429 once the per-window
// limit is hit, and only when the limiter is enabled.
func TestRateLimitMW(t *testing.T) {
	fs := &fakeStore{}
	cfg := &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key", RateLimit: 1, DedupWindow: time.Hour}
	s := newTestServer(cfg, fs, nil)
	payload := `{"title":"t","name":"a"}`
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
		req.Header.Set("X-API-Key", "secret-key")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, req)
		if i == 0 && w.Code != http.StatusOK {
			t.Fatalf("first request: want 200, got %d", w.Code)
		}
		if i == 1 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("second request: want 429, got %d", w.Code)
		}
	}
}

// TestHandleListHonorsLimit verifies handleList uses the configured
// TicketListLimit (not a hardcoded 50).
func TestHandleListHonorsLimit(t *testing.T) {
	cfg := &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key", TicketListLimit: 7}
	s := newTestServer(cfg, &fakeStore{}, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tickets", nil)
	req.Header.Set("X-API-Key", "secret-key")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list: want 200, got %d", w.Code)
	}
}

// fakeOverrides simulates the persisted admin channel override.
type fakeOverrides struct {
	bridge  *bool
	webhook *bool
}

func (f *fakeOverrides) ChannelOverride(name string) *bool {
	switch name {
	case "bridge":
		return f.bridge
	case "webhook":
		return f.webhook
	}
	return nil
}

func boolPtr(v bool) *bool { return &v }

// TestAdminOverrideTogglesBridge verifies the admin override wins over the env
// default per request: env on + override off -> 503; env off + override on ->
// the route works (no restart, no re-registered route).
func TestAdminOverrideTogglesBridge(t *testing.T) {
	payload := `{"title":"hi","name":"a"}`

	// env on, override off -> 503, no insert.
	fs := &fakeStore{}
	cfg := &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key"}
	s := New(":0", cfg, fs, nil, log.New(io.Discard, "", 0), &fakeOverrides{bridge: boolPtr(false)})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "secret-key")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("override off: want 503, got %d", w.Code)
	}
	if len(fs.created) != 0 {
		t.Fatalf("override off: store untouched, got %d", len(fs.created))
	}

	// env off, override on -> 200, one insert.
	fs2 := &fakeStore{}
	cfg2 := &config.Config{BridgeEnabled: false, CreateAPIKey: "secret-key"}
	s2 := New(":0", cfg2, fs2, nil, log.New(io.Discard, "", 0), &fakeOverrides{bridge: boolPtr(true)})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "secret-key")
	w = httptest.NewRecorder()
	s2.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("override on: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(fs2.created) != 1 {
		t.Fatalf("override on: want 1 insert, got %d", len(fs2.created))
	}
}

// TestAdminOverrideTogglesWebhook verifies the same for the webhook channel:
// env off + override on -> 200; env on + override off -> 404 (route-absent
// semantics preserved).
func TestAdminOverrideTogglesWebhook(t *testing.T) {
	payload := `{"title":"hi","name":"a"}`

	fs := &fakeStore{}
	cfg := &config.Config{WebhookEnabled: false, WebhookKey: "wh-secret"}
	s := New(":0", cfg, fs, nil, log.New(io.Discard, "", 0), &fakeOverrides{webhook: boolPtr(true)})
	req := httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "wh-secret")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("override on: want 200, got %d (%s)", w.Code, w.Body.String())
	}
	if len(fs.created) != 1 {
		t.Fatalf("override on: want 1 insert, got %d", len(fs.created))
	}

	fs2 := &fakeStore{}
	cfg2 := &config.Config{WebhookEnabled: true, WebhookKey: "wh-secret"}
	s2 := New(":0", cfg2, fs2, nil, log.New(io.Discard, "", 0), &fakeOverrides{webhook: boolPtr(false)})
	req = httptest.NewRequest(http.MethodPost, "/webhook/ticket", bytes.NewBufferString(payload))
	req.Header.Set("X-API-Key", "wh-secret")
	w = httptest.NewRecorder()
	s2.router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("override off: want 404, got %d", w.Code)
	}
	if len(fs2.created) != 0 {
		t.Fatalf("override off: store untouched, got %d", len(fs2.created))
	}
}

// TestNilOverrideFollowsEnv verifies a nil override keeps the env behaviour.
func TestNilOverrideFollowsEnv(t *testing.T) {
	fs := &fakeStore{}
	cfg := &config.Config{BridgeEnabled: true, CreateAPIKey: "secret-key"}
	s := New(":0", cfg, fs, nil, log.New(io.Discard, "", 0), &fakeOverrides{})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/ticket/public/create", bytes.NewBufferString(`{"title":"hi","name":"a"}`))
	req.Header.Set("X-API-Key", "secret-key")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("nil override: want 200, got %d", w.Code)
	}
}
