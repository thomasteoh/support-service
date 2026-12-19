// Package ui serves the staff helpdesk UI. Server-rendered Go templates +
// htmx (locked O-02), authenticated via Zitadel OIDC cookie session (O-04).
//
// Every route is wrapped in RequireAuth EXCEPT /login, /callback, and /logout.
// The login surface FAILS CLOSED: if OIDC is disabled, /login and /callback
// 403 so the UI is never silently open.
package ui

import (
	"context"
	"embed"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/thomasteoh/support-service/internal/llmesh"
	"github.com/thomasteoh/support-service/internal/oidc"
	"github.com/thomasteoh/support-service/internal/store"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed templates/logo.svg templates/favicon.png static/htmx.min.js
//go:embed static/app.css static/app.js static/fonts/*.woff2 static/icon-*.png
var staticFS embed.FS

// TicketStore is the persistence the UI reads/writes.
type TicketStore interface {
	CreateTicket(ctx context.Context, t *store.Ticket) (int64, error)
	GetTicket(ctx context.Context, id int64) (*store.Ticket, error)
	ListTickets(ctx context.Context, n int) ([]store.Ticket, error)
	SetStatus(ctx context.Context, id int64, status string) error
	AddComment(ctx context.Context, ticketID int64, body, author string) (int64, error)
	ListComments(ctx context.Context, ticketID int64) ([]store.Comment, error)
	GetSettings(ctx context.Context) (store.Settings, bool, error)
}

// Actioner drafts a staff-facing AI suggestion for a ticket. It is advisory
// and non-mutating; the UI shows the draft and requires explicit staff
// approval before applying (P2 — staff approves before any write).
type Actioner interface {
	DraftReply(ctx context.Context, t llmesh.TicketFields) (llmesh.Action, error)
}

// EnvState is the read-only, env-level operational state shown on the
// settings page. Secrets are never shown — only whether a channel key is set.
type EnvState struct {
	BridgeEnv     bool
	WebhookEnv    bool
	BridgeKeySet  bool
	WebhookKeySet bool
	// Email rides the event-triage SMTP -> bridge path; Slack/Teams POST the
	// webhook channel. They are not separate handlers in this service.
	EmailViaBridge bool
	RateLimit      int
	DedupWindow    string
	OIDCIssuer     string
	StaffRole      string
	AdminRole      string
	BrandName      string
}

// SettingsProvider is the runtime settings surface the UI reads/writes. The
// admin routes use it to load and persist non-secret operational settings
// (AI toggle/model/behaviour, ticket list limit, channel overrides). Secrets
// are never exposed here.
type SettingsProvider interface {
	AIEnabled() bool
	Model() string
	Temperature() float64
	MaxTokens() int
	ListLimit() int
	Env() EnvState
	Persist(ctx context.Context, s store.Settings) error
}

// Brand is the configurable branding for the UI. It is injected into every
// template render so the UI is branded through config, not hardcoded. Empty
// fields fall back to the embedded defaults.
type Brand struct {
	// Name is the wordmark (e.g. "harmonicr Support").
	Name string
	// Colour is the primary accent (e.g. "#2A7F6F").
	Colour string
	// Accent is the secondary accent (e.g. "#C4883A").
	Accent string
	// Paper is the page background.
	Paper string
	// Ink is the primary text colour.
	Ink string
	// LogoEnabled shows the embedded mark in the header when true.
	LogoEnabled bool
	// LogoURL overrides the embedded logo (served from /logo.svg).
	LogoURL string
	// Tagline is shown under the wordmark when set.
	Tagline string
}

// Server is the helpdesk UI server.
type Server struct {
	addr     string
	store    TicketStore
	actioner Actioner
	settings SettingsProvider
	auth     *oidc.Authenticator
	logger   *log.Logger
	router   chi.Router
	tmpl     *template.Template
	brand    Brand
	// aiURL is the non-secret AI endpoint (shown in admin, never the key).
	aiURL string
}

// New creates the UI server. auth must be non-nil (auth fails closed).
// actioner may be nil (AI disabled) — the draft route then shows an error and
// never writes. settings supplies runtime config (may be nil; the admin
// routes then show a read-only fallback). aiURL is the non-secret AI endpoint
// shown in the admin page (the key is env-only and never displayed).
func New(addr string, st TicketStore, auth *oidc.Authenticator, logger *log.Logger, actioner Actioner, settings SettingsProvider, brand Brand, aiURL string) (*Server, error) {
	// Template helpers for presentation only: initials for avatar chips,
	// per-status counts for the queue summary. Both tolerate missing/empty
	// data (templates are also executed standalone in tests).
	tmpl, err := template.New("support").Funcs(template.FuncMap{
		"initials":       initials,
		"avatarInitials": avatarInitials,
		"countStatus":    countStatus,
	}).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{
		addr:     addr,
		store:    st,
		actioner: actioner,
		settings: settings,
		auth:     auth,
		logger:   logger,
		tmpl:     tmpl,
		brand:    brand,
		aiURL:    aiURL,
	}
	s.router = s.routes()
	return s, nil
}

func (s *Server) routes() chi.Router {
	r := chi.NewRouter()
	// Defense-in-depth: nosniff + Referrer-Policy on every app response (the
	// Caddy layer already sets these; this covers direct-to-app and htmx swaps).
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			next.ServeHTTP(w, r)
		})
	})
	// Public (login flow).
	r.Get("/login", s.handleLogin)
	r.Get("/login/start", s.auth.BeginLogin)
	r.Get("/callback", s.auth.HandleCallback)
	r.Get("/logout", s.auth.Logout)
	// Static brand assets (public: logo, favicon) + vendored htmx.
	r.Get("/logo.svg", s.handleLogo)
	r.Get("/favicon.ico", s.handleFavicon)
	r.Get("/manifest.webmanifest", s.handleManifest)
	r.Get("/static/htmx.min.js", s.handleHTMX)
	// Redesign assets: shared stylesheet, progressive-enhancement script,
	// self-hosted fonts and PWA icons. Whitelisted (embedded) files only.
	r.Get("/static/app.css", s.handleStatic("static/app.css", "text/css; charset=utf-8"))
	r.Get("/static/app.js", s.handleStatic("static/app.js", "application/javascript; charset=utf-8"))
	r.Get("/static/icon-180.png", s.handleStatic("static/icon-180.png", "image/png"))
	r.Get("/static/icon-192.png", s.handleStatic("static/icon-192.png", "image/png"))
	r.Get("/static/icon-512.png", s.handleStatic("static/icon-512.png", "image/png"))
	r.Get("/static/fonts/{file}", s.handleFont)
	// Protected (staff).
	r.Group(func(r chi.Router) {
		r.Use(s.authMW)
		r.Use(s.csrfMW)
		r.Get("/", s.handleIndex)
		// The tickets link renders the FULL page (handleIndex), not a bare
		// partial — this fixes the "No tickets yet." with no page rendering.
		r.Get("/tickets", s.handleIndex)
		// New-ticket creation (staff interface).
		r.Get("/tickets/new", s.handleNewTicketForm)
		r.Post("/tickets/new", s.handleNewTicket)
		r.Get("/tickets/{id}", s.handleDetail)
		r.Post("/tickets/{id}/ai/draft", s.handleAIDraft)
		r.Post("/tickets/{id}/ai/apply", s.handleAIApply)
		r.Post("/tickets/{id}/comment", s.handleComment)
		r.Post("/tickets/{id}/status", s.handleStatus)
		r.Get("/tickets/{id}/comments", s.handleCommentsPartial) // htmx swap
		r.Get("/admin", s.handleAdmin)
		r.Post("/admin/settings", s.handleAdminSettings)
	})
	return r
}

// authMW adapts the oidc.RequireAuth middleware for chi's Use signature.
func (s *Server) authMW(next http.Handler) http.Handler {
	return http.HandlerFunc(s.auth.RequireAuth(next.ServeHTTP))
}

// csrfMW validates the per-session CSRF token on POST requests. It fails
// closed: any POST without a valid token is rejected. GET requests pass
// through untouched. This is defense-in-depth over the OIDC session guard.
func (s *Server) csrfMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if !s.auth.CSRFValid(r, r.FormValue("csrf_token")) {
			http.Error(w, "csrf token invalid", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleLogin shows the SSO entry page.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.Enabled() {
		http.Error(w, "sso disabled", http.StatusForbidden)
		return
	}
	// If already logged in, go straight to the UI.
	if s.auth.CurrentSession(r) != nil {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	s.render(w, "login", map[string]any{
		"SSOURL": "/callback", // BeginLogin is invoked via the /login form
		"Error":  r.URL.Query().Get("error"),
	})
}

// handleIndex lists the open tickets. It renders the FULL page (layout +
// header) so the tickets link lands on a complete page, not a bare partial.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	limit := 50
	if s.settings != nil {
		if l := s.settings.ListLimit(); l > 0 {
			limit = l
		}
	}
	list, err := s.store.ListTickets(ctx, limit)
	if err != nil {
		s.logger.Printf("list: %v", err)
		s.render(w, "error", map[string]any{"Error": "could not load tickets"})
		return
	}
	if list == nil {
		list = []store.Ticket{}
	}
	s.render(w, "index", map[string]any{
		"Tickets": list,
		"Session": s.auth.CurrentSession(r),
		"CSRF":    s.csrfToken(r),
		"Nav":     "tickets",
		"IsAdmin": s.auth.AdminAllowed(s.auth.CurrentSession(r)),
	})
}

// handleDetail shows one ticket + its comments.
func (s *Server) handleDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		s.render(w, "error", map[string]any{"Error": "invalid ticket id"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	t, err := s.store.GetTicket(ctx, id)
	if err != nil {
		s.render(w, "error", map[string]any{"Error": "ticket not found"})
		return
	}
	comments, _ := s.store.ListComments(ctx, id)
	if comments == nil {
		comments = []store.Comment{}
	}
	s.render(w, "detail", map[string]any{
		"Ticket":   t,
		"Comments": comments,
		"Session":  s.auth.CurrentSession(r),
		"CSRF":     s.csrfToken(r),
		"Nav":      "tickets",
		"IsAdmin":  s.auth.AdminAllowed(s.auth.CurrentSession(r)),
		"Triage":   parseTriage(t.AISuggestion),
	})
}

// csrfToken returns the current session's CSRF token for embedding in POST
// forms (empty if no session, which fails closed on submit).
func (s *Server) csrfToken(r *http.Request) string {
	sess := s.auth.CurrentSession(r)
	if sess == nil {
		return ""
	}
	return sess.CSRF
}

// handleNewTicketForm renders the staff "New ticket" form (GET /tickets/new).
func (s *Server) handleNewTicketForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, "new-ticket", map[string]any{
		"Session": s.auth.CurrentSession(r),
		"CSRF":    s.csrfToken(r),
		"Nav":     "tickets",
		"IsAdmin": s.auth.AdminAllowed(s.auth.CurrentSession(r)),
	})
}

// handleNewTicket creates a ticket from the staff form (POST /tickets/new).
// It validates required fields (title, name), creates the ticket, and
// redirects to its detail page. The author is the logged-in staff member.
func (s *Server) handleNewTicket(w http.ResponseWriter, r *http.Request) {
	title := strings.TrimSpace(r.FormValue("title"))
	name := strings.TrimSpace(r.FormValue("name"))
	if title == "" || name == "" {
		s.render(w, "new-ticket", map[string]any{
			"Error":   "title and name are required",
			"Session": s.auth.CurrentSession(r),
			"CSRF":    s.csrfToken(r),
		})
		return
	}
	author := ""
	if sess := s.auth.CurrentSession(r); sess != nil {
		author = sess.Name
		if author == "" {
			author = sess.Email
		}
	}
	t := &store.Ticket{
		Name:      name,
		Company:   strings.TrimSpace(r.FormValue("company")),
		Detail:    strings.TrimSpace(r.FormValue("detail")),
		Title:     title,
		Priority:  strings.TrimSpace(r.FormValue("priority")),
		Email:     strings.TrimSpace(r.FormValue("email")),
		Engineer:  strings.TrimSpace(r.FormValue("engineer")),
		Type:      strings.TrimSpace(r.FormValue("type")),
		CreatedBy: author,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id, err := s.store.CreateTicket(ctx, t)
	if err != nil {
		s.logger.Printf("new ticket: %v", err)
		s.render(w, "new-ticket", map[string]any{
			"Error":   "could not create ticket",
			"Session": s.auth.CurrentSession(r),
			"CSRF":    s.csrfToken(r),
		})
		return
	}
	// Redirect to the new ticket's detail page.
	http.Redirect(w, r, "/tickets/"+strconv.FormatInt(id, 10), http.StatusFound)
}

// handleLogo serves the embedded harmonicr logo (public).
func (s *Server) handleLogo(w http.ResponseWriter, r *http.Request) {
	b, _ := staticFS.ReadFile("templates/logo.svg")
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(b)
}

// handleFavicon serves the embedded harmonicr favicon (public).
func (s *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	b, _ := staticFS.ReadFile("templates/favicon.png")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(b)
}

// handleManifest serves the web app manifest (public). It is built from the
// configured brand so the installed app carries the right name and colour.
func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	name := s.brand.Name
	if name == "" {
		name = "Support"
	}
	paper := s.brand.Paper
	if paper == "" {
		paper = "#FAF7F1"
	}
	man := map[string]any{
		"name":             name,
		"short_name":       name,
		"start_url":        "/tickets",
		"scope":            "/",
		"display":          "standalone",
		"background_color": paper,
		"theme_color":      paper,
		"icons": []map[string]string{
			{"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
			{"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
		},
	}
	b, err := json.Marshal(man)
	if err != nil {
		http.Error(w, "manifest error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(b)
}

// handleStatic serves one embedded static asset. The embed path is fixed at
// route registration, so no user input reaches the filesystem.
func (s *Server) handleStatic(embedPath, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := staticFS.ReadFile(embedPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(b)
	}
}

// fontPath maps a requested font name to its fixed embedded path. Only these
// four files are served; anything else 404s — no path traversal, no directory
// listing, and no concatenation of user input into an embed path.
func fontPath(name string) string {
	switch name {
	case "inter-latin.woff2":
		return "static/fonts/inter-latin.woff2"
	case "source-serif-4-latin.woff2":
		return "static/fonts/source-serif-4-latin.woff2"
	case "source-serif-4-italic-latin.woff2":
		return "static/fonts/source-serif-4-italic-latin.woff2"
	case "jetbrains-mono-latin.woff2":
		return "static/fonts/jetbrains-mono-latin.woff2"
	}
	return ""
}

// handleFont serves a self-hosted woff2 from the embed dir (public).
func (s *Server) handleFont(w http.ResponseWriter, r *http.Request) {
	p := fontPath(r.PathValue("file"))
	if p == "" {
		http.NotFound(w, r)
		return
	}
	b, err := staticFS.ReadFile(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	_, _ = w.Write(b)
}

// initials derives up to two avatar initials from a display name or email.
// Presentation only; tolerates empty input and non-ASCII by falling back to
// the first rune of each word. Returns "" when no initials can be derived —
// the templates then render the generic silhouette rather than a "?" glyph.
func initials(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// Email: use the part before '@' and split on '.', '-' or '_'.
	if i := strings.IndexByte(s, '@'); i > 0 {
		s = s[:i]
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '.' || r == '-' || r == '_'
	})
	var out []rune
	for _, p := range parts {
		for _, r := range p {
			if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r > 127 {
				out = append(out, []rune(strings.ToUpper(string(r)))[0])
				break
			}
		}
		if len(out) == 2 {
			break
		}
	}
	return string(out)
}

// avatarInitials picks the display source for the header avatar: the name
// when present, else the email. Returns "" when neither yields initials (the
// template renders the generic silhouette).
func avatarInitials(name, email string) string {
	if in := initials(name); in != "" {
		return in
	}
	return initials(email)
}

// countStatus counts tickets in one status, tolerating a nil or empty slice.
func countStatus(tickets []store.Ticket, status string) int {
	n := 0
	for _, t := range tickets {
		if strings.EqualFold(t.Status, status) {
			n++
		}
	}
	return n
}

// handleHTMX serves the vendored htmx.min.js (public). Vendoring removes the
// unpinned unpkg CDN dependency (supply-chain hardening): the exact version
// ships in the image, so a third-party CDN can't be swapped or tampered with.
func (s *Server) handleHTMX(w http.ResponseWriter, r *http.Request) {
	b, _ := staticFS.ReadFile("static/htmx.min.js")
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(b)
}

// TriageView is the human-readable rendering of an AI triage suggestion. The
// stored value is JSON (e.g. {"priority":"high","type":"bug","suggested_action":"..."});
// this flattens it into labeled fields so staff see prose, not a JSON blob.
type TriageView struct {
	Priority        string
	Type            string
	SuggestedAction string
}

// parseTriage parses a raw AI suggestion JSON string into a TriageView. On
// parse failure it returns the raw text (so nothing is silently dropped).
func parseTriage(raw string) TriageView {
	var v struct {
		Priority        string `json:"priority"`
		Type            string `json:"type"`
		SuggestedAction string `json:"suggested_action"`
	}
	if raw == "" {
		return TriageView{}
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		// Not valid JSON — show it as-is (still auto-escaped by the template).
		return TriageView{SuggestedAction: raw}
	}
	return TriageView{Priority: v.Priority, Type: v.Type, SuggestedAction: v.SuggestedAction}
}

// handleCommentsPartial returns the comments list as an htmx partial.
func (s *Server) handleCommentsPartial(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		s.logger.Printf("comments: invalid id %q", chi.URLParam(r, "id"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	comments, err := s.store.ListComments(ctx, id)
	if err != nil {
		s.logger.Printf("comments: %v", err)
		return
	}
	if comments == nil {
		comments = []store.Comment{}
	}
	s.render(w, "comments", map[string]any{"Comments": comments, "CSRF": s.csrfToken(r)})
}

// handleAIDraft generates an AI suggestion for a ticket and shows it. It
// never writes — the returned draft is advisory only (P2). It honors the
// runtime AI toggle/model: if AI is disabled or no model is set, it shows an
// error and never calls the gateway.
func (s *Server) handleAIDraft(w http.ResponseWriter, r *http.Request) {
	if s.actioner == nil {
		s.renderAIDraft(w, map[string]any{"Error": "AI is not configured", "TicketID": chi.URLParam(r, "id"), "CSRF": s.csrfToken(r)})
		return
	}
	if s.settings != nil && (!s.settings.AIEnabled() || s.settings.Model() == "") {
		s.renderAIDraft(w, map[string]any{"Error": "AI is disabled", "TicketID": chi.URLParam(r, "id"), "CSRF": s.csrfToken(r)})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.renderAIDraft(w, map[string]any{"Error": "invalid ticket id", "TicketID": r.PathValue("id")})
		return
	}
	t, err := s.store.GetTicket(r.Context(), id)
	if err != nil {
		s.renderAIDraft(w, map[string]any{"Error": "ticket not found", "TicketID": id})
		return
	}
	act, err := s.actioner.DraftReply(r.Context(), llmesh.TicketFields{
		Title: t.Title, Detail: t.Detail, Priority: t.Priority,
		Type: t.Type, Status: t.Status,
	})
	if err != nil {
		s.logger.Printf("ai draft: %v", err)
		s.renderAIDraft(w, map[string]any{"Error": "could not draft: " + err.Error(), "TicketID": id, "CSRF": s.csrfToken(r)})
		return
	}
	s.renderAIDraft(w, map[string]any{"Action": act, "TicketID": id, "CSRF": s.csrfToken(r)})
}

// renderAIDraft renders the ai-draft partial (htmx swap target).
func (s *Server) renderAIDraft(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "ai-draft", data); err != nil {
		s.logger.Printf("ai draft render: %v", err)
	}
}

// handleAIApply applies an AI suggestion ONLY after staff approval: it writes
// a comment and optionally updates status, then returns the refreshed comments
// partial (P2 — staff approves before any write).
func (s *Server) handleAIApply(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.logger.Printf("ai apply: invalid id %q", r.PathValue("id"))
		return
	}
	reply := r.FormValue("reply")
	step := r.FormValue("step")
	status := r.FormValue("status")
	if reply == "" && step == "" {
		s.logger.Printf("ai apply %d: empty action", id)
		return
	}
	// Staff-approved: write the reply as a comment (if any) and set status (if
	// any). Priority changes are NOT auto-applied (staff sets those manually).
	// The AI status is UNTRUSTED — whitelist it against the known set before
	// writing; on mismatch, skip the status change (never write an invalid
	// value from model output).
	var statusErr error
	if status != "" {
		if !validStatus(status) {
			s.logger.Printf("ai apply %d: rejecting invalid status %q", id, status)
			status = "" // never persist an untrusted status
		} else {
			statusErr = s.store.SetStatus(r.Context(), id, status)
		}
	}
	var commentErr error
	if reply != "" {
		_, commentErr = s.store.AddComment(r.Context(), id, reply, "staff")
	}
	if statusErr != nil || commentErr != nil {
		s.logger.Printf("ai apply %d: comment=%v status=%v", id, commentErr, statusErr)
		s.render(w, "error", map[string]any{"Error": "could not apply suggestion"})
		return
	}
	s.handleCommentsPartial(w, r)
}

// validStatus reports whether s is one of the known ticket statuses. Used to
// reject AI-suggested (untrusted) status values before they reach the DB.
func validStatus(s string) bool {
	switch s {
	case "open", "assigned", "closed":
		return true
	}
	return false
}

// handleComment posts a staff comment (htmx form).
func (s *Server) handleComment(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		s.logger.Printf("add comment: invalid id %q", chi.URLParam(r, "id"))
		return
	}
	body := r.FormValue("body")
	if body == "" {
		s.render(w, "error", map[string]any{"Error": "comment body required"})
		return
	}
	author := ""
	if sess := s.auth.CurrentSession(r); sess != nil {
		author = sess.Name
		if author == "" {
			author = sess.Email
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if _, err := s.store.AddComment(ctx, id, body, author); err != nil {
		s.logger.Printf("add comment: %v", err)
		s.render(w, "error", map[string]any{"Error": "could not add comment"})
		return
	}
	comments, _ := s.store.ListComments(ctx, id)
	if comments == nil {
		comments = []store.Comment{}
	}
	s.render(w, "comments", map[string]any{"Comments": comments})
}

// handleStatus updates a ticket's status (htmx form).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		s.logger.Printf("set status: invalid id %q", chi.URLParam(r, "id"))
		return
	}
	status := r.FormValue("status")
	if status == "" {
		s.render(w, "error", map[string]any{"Error": "status required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.store.SetStatus(ctx, id, status); err != nil {
		s.logger.Printf("set status: %v", err)
		s.render(w, "error", map[string]any{"Error": "could not update status"})
		return
	}
	s.render(w, "status", map[string]any{"Ticket": &store.Ticket{ID: id, Status: status}})
}

// handleAdmin shows the settings page. Only administrators may use it: when
// ADMIN_ROLE is configured the session must hold that Zitadel role (resolved
// from the authoritative grants at login), otherwise 403. Secrets are never
// shown — only non-secret operational values and channel key presence.
func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	sess := s.auth.CurrentSession(r)
	if !s.auth.AdminAllowed(sess) {
		s.render(w, "error", map[string]any{"Error": "forbidden: administrator role required", "Session": sess, "Nav": "tickets", "IsAdmin": false})
		return
	}
	if s.settings == nil {
		s.render(w, "error", map[string]any{"Error": "settings not configured", "Session": sess, "Nav": "tickets", "IsAdmin": true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st, ok, err := s.store.GetSettings(ctx)
	if err != nil {
		s.logger.Printf("admin settings: %v", err)
		st, ok = store.Settings{}, false
	}
	// No persisted row: display the effective env defaults. When a row exists
	// the persisted values are shown as-is (no masking).
	if !ok {
		st = store.Settings{
			AIEnabled:       s.settings.AIEnabled(),
			Model:           s.settings.Model(),
			Temperature:     s.settings.Temperature(),
			MaxTokens:       s.settings.MaxTokens(),
			TicketListLimit: s.settings.ListLimit(),
		}
	} else {
		if st.Model == "" {
			st.Model = s.settings.Model()
		}
		if st.TicketListLimit <= 0 {
			st.TicketListLimit = s.settings.ListLimit()
		}
	}
	s.render(w, "admin", s.adminData(r, st, ok, "", ""))
}

// adminData builds the template payload for the settings page.
func (s *Server) adminData(r *http.Request, st store.Settings, persisted bool, okMsg, errMsg string) map[string]any {
	// Channel mode for the select: env / on / off, from the persisted
	// override (nil = follow env).
	bridgeMode := "env"
	if st.BridgeEnabled != nil {
		if *st.BridgeEnabled {
			bridgeMode = "on"
		} else {
			bridgeMode = "off"
		}
	}
	webhookMode := "env"
	if st.WebhookEnabled != nil {
		if *st.WebhookEnabled {
			webhookMode = "on"
		} else {
			webhookMode = "off"
		}
	}
	env := EnvState{}
	if s.settings != nil {
		env = s.settings.Env()
	}
	return map[string]any{
		"Settings":     st,
		"AIURL":        s.aiURL, // non-secret endpoint; key never shown
		"Env":          env,
		"BridgeMode":   bridgeMode,
		"WebhookMode":  webhookMode,
		"Persisted":    persisted,
		"Session":      s.auth.CurrentSession(r),
		"CSRF":         s.csrfToken(r),
		"Nav":          "admin",
		"IsAdmin":      true,
		"OK":           okMsg,
		"Error":        errMsg,
	}
}

// handleAdminSettings persists the runtime settings (POST). Administrator-only
// (same gate as handleAdmin). Only non-secret operational values are accepted:
// AI toggle, model, sampling temperature, max tokens, ticket list limit and
// the bridge/webhook channel overrides. On any failure it renders the settings
// page with an error and the submitted values preserved.
func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	if !s.auth.AdminAllowed(s.auth.CurrentSession(r)) {
		s.render(w, "error", map[string]any{"Error": "forbidden: administrator role required"})
		return
	}
	if s.settings == nil {
		s.render(w, "error", map[string]any{"Error": "settings not configured"})
		return
	}
	model := strings.TrimSpace(r.FormValue("model"))
	if model == "" {
		s.renderAdminErr(w, r, "model is required")
		return
	}
	limit, err := strconv.Atoi(r.FormValue("limit"))
	if err != nil || limit <= 0 {
		s.renderAdminErr(w, r, "limit must be a positive number")
		return
	}
	// AI behaviour knobs: absent fields fall back to the current effective
	// values (so an older form / test that omits them keeps working).
	temp := s.settings.Temperature()
	if v := strings.TrimSpace(r.FormValue("temperature")); v != "" {
		f, ferr := strconv.ParseFloat(v, 64)
		if ferr != nil || f < 0 || f > 2 {
			s.renderAdminErr(w, r, "temperature must be between 0 and 2")
			return
		}
		temp = f
	}
	maxTokens := s.settings.MaxTokens()
	if v := strings.TrimSpace(r.FormValue("max_tokens")); v != "" {
		n, nerr := strconv.Atoi(v)
		if nerr != nil || n < 1 || n > 4096 {
			s.renderAdminErr(w, r, "max tokens must be between 1 and 4096")
			return
		}
		maxTokens = n
	}
	enabled := r.FormValue("ai_enabled") == "on"
	st := store.Settings{
		AIEnabled:       enabled,
		Model:           model,
		Temperature:     temp,
		MaxTokens:       maxTokens,
		TicketListLimit: limit,
		BridgeEnabled:   channelOverride(r.FormValue("bridge_mode")),
		WebhookEnabled:  channelOverride(r.FormValue("webhook_mode")),
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.settings.Persist(ctx, st); err != nil {
		s.logger.Printf("admin persist: %v", err)
		s.renderAdminErr(w, r, "could not save settings")
		return
	}
	s.renderAdminOK(w, r, st)
}

// channelOverride maps the settings-page select to the persisted override:
// "on" -> true, "off" -> false, anything else ("env") -> nil (follow env).
func channelOverride(mode string) *bool {
	switch mode {
	case "on":
		v := true
		return &v
	case "off":
		v := false
		return &v
	}
	return nil
}

// renderAdminErr re-renders the settings page with the given error and the
// submitted values preserved (so staff can fix without re-entering).
func (s *Server) renderAdminErr(w http.ResponseWriter, r *http.Request, msg string) {
	st := store.Settings{
		AIEnabled:       r.FormValue("ai_enabled") == "on",
		Model:           r.FormValue("model"),
		Temperature:     floatSafe(r.FormValue("temperature"), 0.2),
		MaxTokens:       atoiSafe(r.FormValue("max_tokens")),
		TicketListLimit: atoiSafe(r.FormValue("limit")),
		BridgeEnabled:   channelOverride(r.FormValue("bridge_mode")),
		WebhookEnabled:  channelOverride(r.FormValue("webhook_mode")),
	}
	s.render(w, "admin", s.adminData(r, st, false, "", msg))
}

// renderAdminOK re-renders the settings page with a success message and the
// freshly persisted settings.
func (s *Server) renderAdminOK(w http.ResponseWriter, r *http.Request, st store.Settings) {
	s.render(w, "admin", s.adminData(r, st, true, "settings saved", ""))
}

// floatSafe parses a float, returning def on failure (never panics).
func floatSafe(s string, def float64) float64 {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return def
	}
	return f
}

// atoiSafe parses an int, returning 0 on failure (never panics).
func atoiSafe(s string) int {
	n, _ := strconv.Atoi(s)
	if n < 0 {
		return 0
	}
	return n
}

// render executes a template by name. Every render is injected with the brand
// so the UI is branded through config (s.brand), not hardcoded in templates.
func (s *Server) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if data == nil {
		data = map[string]any{}
	}
	data["Brand"] = s.brand
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		s.logger.Printf("render %s: %v", name, err)
		http.Error(w, "render error", http.StatusInternalServerError)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.router.ServeHTTP(w, r) }

func (s *Server) ListenAndServe() error {
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB header cap (resource-exhaustion hardening)
	}
	if err := srv.ListenAndServe(); err != nil {
		return err
	}
	return nil
}

var _ = json.Marshal // keep encoding/json if unused later
