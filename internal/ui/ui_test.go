package ui

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/thomasteoh/support-service/internal/llmesh"
	"github.com/thomasteoh/support-service/internal/oidc"
	"github.com/thomasteoh/support-service/internal/store"
)

// fakeStore satisfies ui.TicketStore.
type fakeStore struct {
	tickets    []store.Ticket
	comments   []store.Comment
	commentErr error
	lastStatus  string
	settings    store.Settings
	hasSettings bool // simulates a persisted settings row
}

func (f *fakeStore) GetTicket(ctx context.Context, id int64) (*store.Ticket, error) {
	return &store.Ticket{ID: id, Title: "t", Status: "open"}, nil
}
func (f *fakeStore) CreateTicket(ctx context.Context, t *store.Ticket) (int64, error) {
	if t.Title == "" || t.Name == "" {
		return 0, errors.New("missing required")
	}
	f.tickets = append(f.tickets, *t)
	return int64(len(f.tickets)), nil
}
func (f *fakeStore) ListTickets(ctx context.Context, n int) ([]store.Ticket, error) {
	return f.tickets, nil
}
func (f *fakeStore) SetStatus(ctx context.Context, id int64, status string) error {
	f.lastStatus = status
	return nil
}
func (f *fakeStore) AddComment(ctx context.Context, ticketID int64, body, author string) (int64, error) {
	if f.commentErr != nil {
		return 0, f.commentErr
	}
	f.comments = append(f.comments, store.Comment{ID: 1, Body: body, Author: author})
	return 1, nil
}
func (f *fakeStore) ListComments(ctx context.Context, ticketID int64) ([]store.Comment, error) {
	return f.comments, nil
}
func (f *fakeStore) GetSettings(ctx context.Context) (store.Settings, bool, error) {
	return f.settings, f.hasSettings, nil
}

// newTestUI builds a UI server. enabled=true configures OIDC (provider
// unreachable but the session-cookie guard still works); enabled=false means
// SSO is disabled and every protected route 403s (fail closed).
func newTestUI(st TicketStore, enabled bool) (*Server, error) {
	issuer := ""
	if enabled {
		issuer = "https://auth.harmonicr.com"
	}
	auth, _ := oidc.New(oidc.Config{
		Issuer:        issuer,
		ClientID:      "x",
		ClientSecret:  "s",
		RedirectURL:   "https://support.harmonicr.com/callback",
		SessionSecret: "secret",
	}, log.New(io.Discard, "", 0))
	return New(":0", st, auth, log.New(io.Discard, "", 0), nil, nil, Brand{
		Name:        "harmonicr Support",
		Colour:      "#2A7F6F",
		Accent:      "#C4883A",
		Paper:       "#FAF7F1",
		Ink:         "#26252E",
		LogoEnabled: true,
	}, "") // no AI endpoint by default (AI disabled)
}

// Brand is injected from config, never hardcoded: a custom brand changes the
// wordmark and accent on the login page, and the logo is omitted when disabled.
func TestBrandConfigDriven(t *testing.T) {
	// Auth must be enabled for /login to render (it 403s fail-closed when SSO
	// is disabled), so use the enabled test UI.
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.brand = Brand{Name: "acme", Colour: "#123456", Paper: "#EEEEEE", Ink: "#111111", LogoEnabled: false}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	srv.router.ServeHTTP(w, req)
	body := w.Body.String()
	if !strings.Contains(body, "acme") {
		t.Fatalf("wordmark not injected")
	}
	if !strings.Contains(body, "--teal:#123456") {
		t.Fatalf("colour not injected: %q", body)
	}
	if !strings.Contains(body, "--paper:#EEEEEE") || !strings.Contains(body, "--ink:#111111") {
		t.Fatalf("paper/ink not injected")
	}
	if strings.Contains(body, `src="/logo.svg"`) {
		t.Fatalf("logo shown but LogoEnabled=false")
	}
}

// TestProtectedRouteFailClosed verifies a protected route 403s when OIDC is
// disabled (the UI is never silently open).
func TestProtectedRouteFailClosed(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, false)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	srv.router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 (auth disabled), got %d", w.Code)
	}
}

// TestLoginFailClosed verifies /login 403s when SSO is disabled.
func TestLoginFailClosed(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, false)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	w := httptest.NewRecorder()
	srv.router.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 (sso disabled), got %d", w.Code)
	}
}

// TestCSRFMiddlewareRejectsMissing verifies the CSRF middleware rejects a POST
// without a valid token (fail closed). A POST with no session/token is 403.
func TestCSRFMiddlewareRejectsMissing(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/1/comment", nil)
	w := httptest.NewRecorder()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv.csrfMW(next).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("want 403 (no CSRF token), got %d", w.Code)
	}
}

// TestCSRFMiddlewareAllowsGET verifies GET requests pass the CSRF middleware.
func TestCSRFMiddlewareAllowsGET(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/tickets/1", nil)
	w := httptest.NewRecorder()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv.csrfMW(next).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200 (GET passes CSRF), got %d", w.Code)
	}
}

// TestParseTriage verifies the AI suggestion JSON is flattened into labeled
// fields (human-readable, not a raw JSON blob). Invalid JSON falls back to the
// raw text (nothing silently dropped).
func TestParseTriage(t *testing.T) {
	tv := parseTriage(`{"priority":"high","type":"bug","suggested_action":"contact the vendor"}`)
	if tv.Priority != "high" || tv.Type != "bug" || tv.SuggestedAction != "contact the vendor" {
		t.Fatalf("unexpected triage: %+v", tv)
	}
	// Invalid JSON → raw text preserved.
	tv = parseTriage(`not json`)
	if tv.SuggestedAction != "not json" {
		t.Fatalf("invalid json should fall back to raw text, got %+v", tv)
	}
	// Empty → zero view.
	tv = parseTriage("")
	if tv.Priority != "" || tv.Type != "" || tv.SuggestedAction != "" {
		t.Fatalf("empty should be zero view, got %+v", tv)
	}
}

// TestCommentsTemplate renders the comments partial standalone.
func TestCommentsTemplate(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "comments", map[string]any{
		"Comments": []store.Comment{{ID: 1, Body: "first reply", Author: "staff"}},
	}); err != nil {
		t.Fatalf("render comments: %v", err)
	}
	if !strings.Contains(w.Body.String(), "first reply") {
		t.Fatalf("missing comment body: %s", w.Body.String())
	}
}

// TestStatusTemplate renders the status pill standalone.
func TestStatusTemplate(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "status", map[string]any{
		"Ticket": &store.Ticket{ID: 1, Status: "assigned"},
	}); err != nil {
		t.Fatalf("render status: %v", err)
	}
	if !strings.Contains(w.Body.String(), "assigned") {
		t.Fatalf("missing status: %s", w.Body.String())
	}
}

// TestDetailTemplateParses verifies the detail template executes (with layout).
func TestDetailTemplateParses(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "detail", map[string]any{
		"Ticket":   &store.Ticket{ID: 7, Title: "printer", Status: "open"},
		"Comments": []store.Comment{},
		"Session":  nil,
	}); err != nil {
		t.Fatalf("render detail: %v", err)
	}
	if !strings.Contains(w.Body.String(), "printer") {
		t.Fatalf("missing ticket title: %s", w.Body.String())
	}
}

// TestIndexTemplateParses verifies the index template executes (with layout).
func TestIndexTemplateParses(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "index", map[string]any{
		"Tickets": []store.Ticket{{ID: 1, Title: "hello", Status: "open"}},
		"Session": nil,
	}); err != nil {
		t.Fatalf("render index: %v", err)
	}
	if !strings.Contains(w.Body.String(), "hello") {
		t.Fatalf("missing title: %s", w.Body.String())
	}
}

// fakeActioner is a stub Actioner for P2 tests.
type fakeActioner struct {
	action llmesh.Action
	err    error
}

func (f fakeActioner) DraftReply(ctx context.Context, t llmesh.TicketFields) (llmesh.Action, error) {
	return f.action, f.err
}

// TestAIDraftDisabled verifies the draft route errors (and never writes) when
// AI is not configured.
func TestAIDraftDisabled(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/1/ai/draft", nil)
	w := httptest.NewRecorder()
	srv.handleAIDraft(w, req)
	if !strings.Contains(w.Body.String(), "AI is not configured") {
		t.Fatalf("missing disabled message: %s", w.Body.String())
	}
}

// TestAIDraftShows verifies a draft is shown and the store is never written
// (P2 — draft is advisory; only the apply route writes).
func TestAIDraftShows(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.actioner = fakeActioner{action: llmesh.Action{
		SuggestedReply: "We're on it.",
		SuggestedStep:  "escalate to engineering",
		Status:         "assigned",
	}}
	req := httptest.NewRequest(http.MethodPost, "/tickets/7/ai/draft", nil)
	req.SetPathValue("id", "7")
	w := httptest.NewRecorder()
	srv.handleAIDraft(w, req)
	if !strings.Contains(w.Body.String(), "We&#39;re on it.") {
		t.Fatalf("missing draft: %s", w.Body.String())
	}
	// Store must NOT have been written by the draft route.
	if len(fs.comments) != 0 {
		t.Fatalf("draft route wrote %d comments", len(fs.comments))
	}
}

// TestAIApplyApproved verifies the apply route writes a comment + status ONLY
// after staff approval (P2), and priority is never auto-applied.
func TestAIApplyApproved(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/7/ai/apply", nil)
	req.SetPathValue("id", "7")
	req.Form = url.Values{
		"reply":  {"We're on it."},
		"status": {"assigned"},
	}
	w := httptest.NewRecorder()
	srv.handleAIApply(w, req)
	if len(fs.comments) != 1 {
		t.Fatalf("apply route wrote %d comments, want 1", len(fs.comments))
	}
	if fs.comments[0].Body != "We're on it." {
		t.Fatalf("comment body = %q", fs.comments[0].Body)
	}
}

// TestAIApplyInvalidStatus verifies an untrusted (AI-hallucinated) status is
// rejected before reaching the DB (never persisted), and no comment is written
// on a failed apply.
func TestAIApplyInvalidStatus(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/7/ai/apply", nil)
	req.SetPathValue("id", "7")
	req.Form = url.Values{
		"reply":  {"ok"},
		"status": {"hallucinated"},
	}
	w := httptest.NewRecorder()
	srv.handleAIApply(w, req)
	// The invalid status must NOT be written.
	if fs.lastStatus != "" {
		t.Fatalf("invalid status %q was persisted", fs.lastStatus)
	}
	// Comment still applied (reply is trusted staff input), status skipped.
	if len(fs.comments) != 1 {
		t.Fatalf("wrote %d comments, want 1", len(fs.comments))
	}
}

// TestAIApplyWriteErrorSurfaced verifies a failed DB write is surfaced (error
// rendered), not silently shown as success.
func TestAIApplyWriteErrorSurfaced(t *testing.T) {
	fs := &fakeStore{commentErr: errors.New("db down")}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/7/ai/apply", nil)
	req.SetPathValue("id", "7")
	req.Form = url.Values{"reply": {"hello"}}
	w := httptest.NewRecorder()
	srv.handleAIApply(w, req)
	if !strings.Contains(w.Body.String(), "could not apply suggestion") {
		t.Fatalf("expected error surfaced, got: %s", w.Body.String())
	}
}

// TestAdminTemplateParses verifies the settings page renders through the
// real handler (layout + every section: AI assist, AI behaviour, Integrations,
// Queue, Access). The test auth has no AdminRole configured, so the gate is
// inert and the handler is exercised end to end.
func TestAdminTemplateParses(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.settings = &fakeSettings{}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	srv.handleAdmin(w, req)
	body := w.Body.String()
	for _, want := range []string{"triage-fast", "AI behaviour", "Integrations", "Queue", "Access", "bridge_mode", "webhook_mode"} {
		if !strings.Contains(body, want) {
			t.Fatalf("admin page missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "API_KEY") || strings.Contains(body, "secret-key") {
		t.Fatalf("admin page leaked a key name/value: %s", body)
	}
}

// TestAdminForbidsNonAdmin verifies the second tier: when ADMIN_ROLE is set,
// a session without the admin flag is refused the settings page.
func TestAdminForbidsNonAdmin(t *testing.T) {
	auth, _ := oidc.New(oidc.Config{
		Issuer:        "https://auth.harmonicr.com",
		ClientID:      "x",
		ClientSecret:  "s",
		RedirectURL:   "https://support.harmonicr.com/callback",
		SessionSecret: "secret",
		StaffRole:     "support",
		AdminRole:     "admin",
	}, log.New(io.Discard, "", 0))
	srv, err := New(":0", &fakeStore{}, auth, log.New(io.Discard, "", 0), nil, &fakeSettings{}, Brand{Name: "harmonicr Support"}, "")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	srv.handleAdmin(w, req)
	if !strings.Contains(w.Body.String(), "forbidden: administrator role required") {
		t.Fatalf("missing forbidden message: %s", w.Body.String())
	}
	// POST is refused the same way (no session -> not an admin).
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
	srv.handleAdminSettings(w, req)
	if !strings.Contains(w.Body.String(), "forbidden: administrator role required") {
		t.Fatalf("POST missing forbidden message: %s", w.Body.String())
	}
}

// TestAdminAllowed covers the Authenticator gate: no AdminRole configured means
// no second tier; with AdminRole set, only sessions flagged Admin pass.
func TestAdminAllowed(t *testing.T) {
	noTier, err := oidc.New(oidc.Config{SessionSecret: "s", RedirectURL: "https://support.harmonicr.com/callback"}, nil)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if !noTier.AdminAllowed(nil) {
		t.Fatal("no ADMIN_ROLE: any staff session should be allowed")
	}
	gated, err := oidc.New(oidc.Config{SessionSecret: "s", RedirectURL: "https://support.harmonicr.com/callback", AdminRole: "admin"}, nil)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if gated.AdminAllowed(nil) {
		t.Fatal("ADMIN_ROLE set: a nil session must not be allowed")
	}
	if gated.AdminAllowed(&oidc.Session{Admin: false}) {
		t.Fatal("ADMIN_ROLE set: non-admin session must not be allowed")
	}
	if !gated.AdminAllowed(&oidc.Session{Admin: true}) {
		t.Fatal("ADMIN_ROLE set: admin session must be allowed")
	}
}

// TestAdminSettingsPersist verifies the admin POST persists the settings via
// the SettingsProvider and re-renders with a success message.
func TestAdminSettingsPersist(t *testing.T) {
	fs := &fakeStore{settings: store.Settings{AIEnabled: true, Model: "triage-fast", TicketListLimit: 50}, hasSettings: true}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	fset := &fakeSettings{}
	srv.settings = fset
	req := httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
	req.Form = url.Values{
		"ai_enabled":   {"on"},
		"model":        {"triage-fast"},
		"limit":        {"25"},
		"temperature":  {"0.4"},
		"max_tokens":   {"512"},
		"bridge_mode":  {"off"},
		"webhook_mode": {"on"},
	}
	w := httptest.NewRecorder()
	srv.handleAdminSettings(w, req)
	if !strings.Contains(w.Body.String(), "settings saved") {
		t.Fatalf("missing success: %s", w.Body.String())
	}
	got := fset.persisted
	if !got.AIEnabled || got.Model != "triage-fast" || got.TicketListLimit != 25 {
		t.Fatalf("bad persisted core settings: %+v", got)
	}
	if got.Temperature != 0.4 || got.MaxTokens != 512 {
		t.Fatalf("AI behaviour not persisted: %+v", got)
	}
	if got.BridgeEnabled == nil || *got.BridgeEnabled != false {
		t.Fatalf("bridge override not persisted: %+v", got)
	}
	if got.WebhookEnabled == nil || *got.WebhookEnabled != true {
		t.Fatalf("webhook override not persisted: %+v", got)
	}
}

// TestAdminSettingsChannelFollowEnv verifies "env" clears the override (nil),
// so the channel follows BRIDGE_ENABLED/WEBHOOK_ENABLED again.
func TestAdminSettingsChannelFollowEnv(t *testing.T) {
	fs := &fakeStore{hasSettings: true}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	fset := &fakeSettings{}
	srv.settings = fset
	req := httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
	req.Form = url.Values{
		"model":        {"triage-fast"},
		"limit":        {"50"},
		"bridge_mode":  {"env"},
		"webhook_mode": {"env"},
	}
	w := httptest.NewRecorder()
	srv.handleAdminSettings(w, req)
	if fset.persisted.BridgeEnabled != nil || fset.persisted.WebhookEnabled != nil {
		t.Fatalf("env should clear the override: %+v", fset.persisted)
	}
}

// TestAdminSettingsRejectsBadKnobs verifies the AI behaviour bounds.
func TestAdminSettingsRejectsBadKnobs(t *testing.T) {
	cases := []struct{ field, value, want string }{
		{"temperature", "3", "temperature must be between 0 and 2"},
		{"temperature", "-1", "temperature must be between 0 and 2"},
		{"max_tokens", "0", "max tokens must be between 1 and 4096"},
		{"max_tokens", "99999", "max tokens must be between 1 and 4096"},
	}
	for _, c := range cases {
		fs := &fakeStore{}
		srv, err := newTestUI(fs, true)
		if err != nil {
			t.Fatalf("new: %v", err)
		}
		srv.settings = &fakeSettings{}
		req := httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
		req.Form = url.Values{"model": {"triage-fast"}, "limit": {"50"}, c.field: {c.value}}
		w := httptest.NewRecorder()
		srv.handleAdminSettings(w, req)
		if !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s=%s: missing %q: %s", c.field, c.value, c.want, w.Body.String())
		}
	}
}

// TestAdminSettingsRejectsEmptyModel verifies a missing model is rejected.
func TestAdminSettingsRejectsEmptyModel(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.settings = &fakeSettings{}
	req := httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
	req.Form = url.Values{"model": {"  "}, "limit": {"50"}}
	w := httptest.NewRecorder()
	srv.handleAdminSettings(w, req)
	if !strings.Contains(w.Body.String(), "model is required") {
		t.Fatalf("missing validation error: %s", w.Body.String())
	}
}

// TestAdminSettingsRejectsBadLimit verifies a non-positive limit is rejected.
func TestAdminSettingsRejectsBadLimit(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.settings = &fakeSettings{}
	req := httptest.NewRequest(http.MethodPost, "/admin/settings", nil)
	req.Form = url.Values{"model": {"triage-fast"}, "limit": {"-1"}}
	w := httptest.NewRecorder()
	srv.handleAdminSettings(w, req)
	if !strings.Contains(w.Body.String(), "limit must be a positive number") {
		t.Fatalf("missing limit error: %s", w.Body.String())
	}
}

// fakeSettings is a stub SettingsProvider for admin tests.
type fakeSettings struct {
	persisted store.Settings
}

func (f *fakeSettings) AIEnabled() bool   { return true }
func (f *fakeSettings) Model() string     { return "triage-fast" }
func (f *fakeSettings) Temperature() float64 { return 0.2 }
func (f *fakeSettings) MaxTokens() int    { return 300 }
func (f *fakeSettings) ListLimit() int    { return 50 }
func (f *fakeSettings) Env() EnvState {
	return EnvState{BridgeEnv: true, BridgeKeySet: true, RateLimit: 0, DedupWindow: "1h0m0s", StaffRole: "support", AdminRole: "admin"}
}
func (f *fakeSettings) Persist(ctx context.Context, s store.Settings) error {
	f.persisted = s
	return nil
}

// TestNewTicketTemplateParses verifies the new-ticket form template executes
// (with layout) and renders the form fields.
func TestNewTicketTemplateParses(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "new-ticket", map[string]any{
		"Session": nil,
	}); err != nil {
		t.Fatalf("render new-ticket: %v", err)
	}
	if !strings.Contains(w.Body.String(), "New ticket") {
		t.Fatalf("missing heading: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `action="/tickets/new"`) {
		t.Fatalf("missing form action: %s", w.Body.String())
	}
}

// TestIndexRendersFullPage verifies the /tickets route (now handleIndex)
// renders the FULL page (layout + header), not a bare partial. This is the
// regression test for the "No tickets yet." with no page rendering bug.
func TestIndexRendersFullPage(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/tickets", nil)
	w := httptest.NewRecorder()
	srv.handleIndex(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("want 200, got %d", w.Code)
	}
	// The full page must include the layout chrome (header nav + brand),
	// not just the fragment.
	body := w.Body.String()
	if !strings.Contains(body, "<html") || !strings.Contains(body, "<header") {
		t.Fatalf("missing page chrome (layout/header): %s", body)
	}
	if !strings.Contains(body, "Tickets") {
		t.Fatalf("missing Tickets heading: %s", body)
	}
}

// TestHandleNewTicketCreates verifies POST /tickets/new creates a ticket and
// redirects to its detail page. Required fields (title, name) are validated.
func TestHandleNewTicketCreates(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/new", nil)
	req.Form = url.Values{
		"title": {"printer jam"},
		"name":  {"Alex"},
	}
	w := httptest.NewRecorder()
	srv.handleNewTicket(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("want 302 (redirect), got %d", w.Code)
	}
	if len(fs.tickets) != 1 {
		t.Fatalf("want 1 ticket created, got %d", len(fs.tickets))
	}
	if fs.tickets[0].Title != "printer jam" || fs.tickets[0].Name != "Alex" {
		t.Fatalf("wrong ticket fields: %+v", fs.tickets[0])
	}
	if !strings.Contains(w.Header().Get("Location"), "/tickets/1") {
		t.Fatalf("wrong redirect: %s", w.Header().Get("Location"))
	}
}

// TestHandleNewTicketValidation verifies missing required fields are rejected
// (title + name), rendering the form with an error and creating nothing.
func TestHandleNewTicketValidation(t *testing.T) {
	fs := &fakeStore{}
	srv, err := newTestUI(fs, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tickets/new", nil)
	req.Form = url.Values{"title": {""}}
	w := httptest.NewRecorder()
	srv.handleNewTicket(w, req)
	if !strings.Contains(w.Body.String(), "title and name are required") {
		t.Fatalf("missing validation error: %s", w.Body.String())
	}
	if len(fs.tickets) != 0 {
		t.Fatalf("no ticket should be created, got %d", len(fs.tickets))
	}
}

// ---------- redesign assets & chrome ----------

// TestStaticAssetsServed verifies the redesign assets are embedded and served
// with the right content types (stylesheet, script, fonts, PWA icons, manifest).
func TestStaticAssetsServed(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	cases := []struct {
		path, ctype string
	}{
		{"/static/app.css", "text/css"},
		{"/static/app.js", "application/javascript"},
		{"/static/icon-192.png", "image/png"},
		{"/static/fonts/inter-latin.woff2", "font/woff2"},
		{"/static/fonts/source-serif-4-italic-latin.woff2", "font/woff2"},
		{"/manifest.webmanifest", "application/manifest+json"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		w := httptest.NewRecorder()
		srv.router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("%s: want 200, got %d", c.path, w.Code)
			continue
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, c.ctype) {
			t.Errorf("%s: content-type %q, want prefix %q", c.path, ct, c.ctype)
		}
		if w.Body.Len() == 0 {
			t.Errorf("%s: empty body", c.path)
		}
	}
}

// TestFontAllowlistRejectsUnknown verifies only embedded fonts are served.
func TestFontAllowlistRejectsUnknown(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	for _, p := range []string{"/static/fonts/nope.woff2", "/static/fonts/../app.css", "/static/fonts/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		w := httptest.NewRecorder()
		srv.router.ServeHTTP(w, req)
		if w.Code == http.StatusOK {
			t.Errorf("%s: served but not allowlisted", p)
		}
	}
}

// TestManifestUsesBrand verifies the manifest is config-driven, not hardcoded.
func TestManifestUsesBrand(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	srv.brand.Name = "acme desk"
	srv.brand.Paper = "#EEEEEE"
	req := httptest.NewRequest(http.MethodGet, "/manifest.webmanifest", nil)
	w := httptest.NewRecorder()
	srv.router.ServeHTTP(w, req)
	body := w.Body.String()
	if !strings.Contains(body, "acme desk") || !strings.Contains(body, "#EEEEEE") {
		t.Fatalf("manifest not brand-driven: %s", body)
	}
}

// TestLayoutHasNoExternalFontCDN verifies fonts are self-hosted and the CSP
// no longer allows fonts.googleapis.com / fonts.gstatic.com.
func TestLayoutHasNoExternalFontCDN(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "index", map[string]any{"Tickets": []store.Ticket{}}); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := w.Body.String()
	for _, bad := range []string{"fonts.googleapis.com", "fonts.gstatic.com", "fonts.googleapis"} {
		if strings.Contains(body, bad) {
			t.Errorf("page still references external font host %q", bad)
		}
	}
	for _, want := range []string{"/static/app.css", "/static/app.js", "font-src 'self'", "/manifest.webmanifest", "/static/fonts/inter-latin.woff2"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
}

// TestNavActiveState verifies the header marks the current section.
func TestNavActiveState(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "index", map[string]any{"Nav": "tickets", "Tickets": []store.Ticket{}}); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := w.Body.String()
	if !strings.Contains(body, `aria-current="page"`) {
		t.Errorf("no aria-current on active nav link")
	}
	if !strings.Contains(body, "is-active") {
		t.Errorf("no active class on nav link")
	}
}

// TestInitials covers the avatar helper (names, emails, empty, non-ASCII).
func TestInitials(t *testing.T) {
	cases := map[string]string{
		"Thomas Teoh":          "TT",
		"thomas@awry.com.au":   "T",
		"jane.doe@example.com": "JD",
		"":                     "",
		"  ":                   "",
		"123":                  "",
		"---":                  "",
		"Ana":                  "A",
		"李 明":                  "李明",
	}
	for in, want := range cases {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCountStatus covers the queue summary helper and empty tolerance.
func TestCountStatus(t *testing.T) {
	if got := countStatus(nil, "open"); got != 0 {
		t.Errorf("nil slice: got %d", got)
	}
	ts := []store.Ticket{{Status: "open"}, {Status: "closed"}, {Status: "open"}, {Status: "assigned"}}
	if got := countStatus(ts, "open"); got != 2 {
		t.Errorf("open: got %d, want 2", got)
	}
	if got := countStatus(ts, "assigned"); got != 1 {
		t.Errorf("assigned: got %d, want 1", got)
	}
}

// TestQueueRendersRowsAndSummary verifies the queue renders ticket rows with
// filter metadata and the status summary, and the empty state still shows the
// legacy "No tickets yet." text.
func TestQueueRendersRowsAndSummary(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	ts := []store.Ticket{
		{ID: 1, Title: "hello", Status: "open", Priority: "high", Type: "bug", Name: "Alex", Company: "Acme"},
		{ID: 2, Title: "printer jam", Status: "closed", Priority: "normal", Type: "support", Name: "Bea"},
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "index", map[string]any{"Tickets": ts}); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := w.Body.String()
	for _, want := range []string{`data-status="open"`, `data-status="closed"`, `data-filter="closed"`, "printer jam", "Alex · Acme"} {
		if !strings.Contains(body, want) {
			t.Errorf("queue missing %q", want)
		}
	}
	// Summary counts render (2 tickets: one open, one closed).
	if !strings.Contains(body, `data-filter="open"`) {
		t.Errorf("missing open filter control")
	}
}

// TestEmptyStateRenders verifies the empty queue has the empty-state card.
func TestEmptyStateRenders(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "index", map[string]any{"Tickets": []store.Ticket{}}); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := w.Body.String()
	if !strings.Contains(body, "No tickets yet") || !strings.Contains(body, "Open the first ticket") {
		t.Errorf("empty state missing copy")
	}
}

// TestLoginIsSplitPanel verifies the login surface renders the branded split
// layout with the SSO action, and still honours LogoEnabled=false.
func TestLoginIsSplitPanel(t *testing.T) {
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	w := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w, "login", map[string]any{"Brand": srv.brand}); err != nil {
		t.Fatalf("render: %v", err)
	}
	body := w.Body.String()
	for _, want := range []string{"auth-shell", "Continue with Zitadel", `href="/login/start"`, "harmonicr Support"} {
		if !strings.Contains(body, want) {
			t.Errorf("login missing %q", want)
		}
	}
	srv.brand.LogoEnabled = false
	w2 := httptest.NewRecorder()
	if err := srv.tmpl.ExecuteTemplate(w2, "login", map[string]any{"Brand": srv.brand}); err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(w2.Body.String(), `src="/logo.svg"`) {
		t.Errorf("logo shown with LogoEnabled=false")
	}
}
