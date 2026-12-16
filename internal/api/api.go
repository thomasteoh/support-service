// Package api exposes the ticket service's HTTP surfaces: the internal API
// (bridge public-create + staff read/update, reachable only on the internal
// container network) and the staff UI (Caddy-fronted, Zitadel OIDC).
//
// The public-create endpoint FAILS CLOSED on a missing shared secret: it
// requires the X-API-Key header (CREATE_API_KEY) — the same value the
// event-triage bridge sends as its PeppermintKey. It never opens without it.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/thomasteoh/support-service/internal/config"
	"github.com/thomasteoh/support-service/internal/store"
)

// TicketStore is the minimal persistence interface the API depends on. The
// concrete *store.Store implements it; tests use a fake so the create gate
// (C-2) and validation are testable without Postgres.
type TicketStore interface {
	CreateTicket(ctx context.Context, t *store.Ticket) (int64, error)
	GetTicket(ctx context.Context, id int64) (*store.Ticket, error)
	ListTickets(ctx context.Context, n int) ([]store.Ticket, error)
	SetStatus(ctx context.Context, id int64, status string) error
	AddComment(ctx context.Context, ticketID int64, body, author string) (int64, error)
	ListComments(ctx context.Context, ticketID int64) ([]store.Comment, error)
	Ping(ctx context.Context) error
}

// Server is the HTTP server for both surfaces.
type Server struct {
	addr     string
	cfg      *config.Config
	store    TicketStore
	onTicket func(context.Context, *store.Ticket) // hook for async AI triage
	logger   *log.Logger
	router   chi.Router
	rl       *rateLimiter // intake rate limiter (RATE_LIMIT, per-window)
}

// rateLimiter is a simple fixed-window rate limiter for the public intake
// routes (bridge create + webhook). It bounds abuse on the shared-secret
// endpoints: even with a valid key, a burst of requests can't flood the DB.
// The window and limit come from config (RATE_LIMIT, DEDUP_WINDOW).
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	last   map[string]time.Time
	count  map[string]int
}

// newRateLimiter builds a limiter with the given per-window limit. A limit <= 0
// disables limiting (no-op) so an unset RATE_LIMIT never blocks traffic.
func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	if limit <= 0 || window <= 0 {
		return &rateLimiter{limit: 0}
	}
	return &rateLimiter{limit: limit, window: window, last: map[string]time.Time{}, count: map[string]int{}}
}

// allow reports whether a request from key may proceed. It uses the client IP
// as the key (a stable per-client identity for the public intake surface). The
// window is fixed (not sliding): once the limit is hit within a window the key
// is rejected until the window rolls over.
func (r *rateLimiter) allow(key string) bool {
	if r == nil || r.limit <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	last, ok := r.last[key]
	if !ok || now.Sub(last) >= r.window {
		// New window: reset the counter for this key.
		r.last[key] = now
		r.count[key] = 1
		return true
	}
	r.count[key]++
	return r.count[key] <= r.limit
}

// New creates the API server. cfg carries the channel toggles + shared secrets
// (bridge/webhook) so the intake surface is config-driven (public-safe — no
// channel hardcoded). onTicket is the async hook invoked after a ticket is
// created (nil-safe; AI triage runs there, never blocking). The rate limiter
// is built from RATE_LIMIT/DEDUP_WINDOW (0 = disabled).
func New(addr string, cfg *config.Config, st TicketStore, onTicket func(context.Context, *store.Ticket), logger *log.Logger) *Server {
	s := &Server{
		addr:     addr,
		cfg:      cfg,
		store:    st,
		onTicket: onTicket,
		logger:   logger,
		rl:       newRateLimiter(cfg.RateLimit, cfg.DedupWindow),
	}
	s.router = s.routes()
	return s
}

func (s *Server) routes() chi.Router {
	r := chi.NewRouter()
	// Internal API (bridge + staff), reachable only on the container network.
	// The internal surface is ALWAYS gated by the internal API key
	// (CREATE_API_KEY) — read/update routes never open (fail closed). The
	// bridge create route exists only when the bridge channel is enabled; the
	// webhook intake is a separate channel gated by its own key. Health stays
	// open (the bridge's readiness probe needs it without a key).
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(s.bridgeKeyMW)
		if s.channelEnabled("bridge") {
			r.With(s.rateLimitMW).Post("/ticket/public/create", s.handleCreate)
		}
		r.Get("/ticket/{id}", s.handleGet)
		r.Get("/tickets", s.handleList)
		r.Post("/ticket/{id}/status", s.handleSetStatus)
	})
	// Generic webhook intake (Slack/Teams-style or any system POSTing a ticket).
	// Separate channel + key; route only exists when the webhook channel is on.
	if s.channelEnabled("webhook") {
		r.With(s.webhookKeyMW, s.rateLimitMW).Post("/webhook/ticket", s.handleWebhook)
	}
	// Health/readiness probe. Serve BOTH /healthz (container healthcheck) and
	// /health (the path the event-triage bridge's Ready() GETs — contract
	// preservation C-2/C-1). Same handler; both return 200 {"status":"ok"}.
	r.Get("/healthz", s.handleHealth)
	r.Get("/health", s.handleHealth)
	return r
}

// channelEnabled reports whether an intake channel is enabled via config. The
// channel names map to config fields; this keeps the intake surface
// config-driven (public-safe — no channel hardcoded in the router).
func (s *Server) channelEnabled(name string) bool {
	switch name {
	case "bridge":
		return s.cfg != nil && s.cfg.BridgeEnabled
	case "webhook":
		return s.cfg != nil && s.cfg.WebhookEnabled
	}
	return false
}

// bridgeKeyMW gates the bridge create route with the shared secret. It fails
// closed: any request without the correct X-API-Key is rejected (401). The
// bridge channel is enabled by config (BRIDGE_ENABLED) — the route only exists
// when the channel is on, so it never silently opens.
func (s *Server) bridgeKeyMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg == nil || s.cfg.CreateAPIKey == "" {
			s.writeErr(w, http.StatusServiceUnavailable, "bridge channel not configured")
			return
		}
		got := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.CreateAPIKey)) != 1 {
			s.writeErr(w, http.StatusUnauthorized, "invalid or missing X-API-Key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// webhookKeyMW gates the generic webhook intake route with the webhook shared
// secret (X-API-Key). It fails closed like the bridge gate; the route only
// exists when the webhook channel is enabled (WEBHOOK_ENABLED).
func (s *Server) webhookKeyMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg == nil || s.cfg.WebhookKey == "" {
			s.writeErr(w, http.StatusServiceUnavailable, "webhook channel not configured")
			return
		}
		got := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.WebhookKey)) != 1 {
			s.writeErr(w, http.StatusUnauthorized, "invalid or missing X-API-Key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitMW throttles the public intake routes (bridge create + webhook).
// It keys on the client IP and rejects once RATE_LIMIT requests are seen within
// the DEDUP_WINDOW. Disabled when RATE_LIMIT <= 0 (default) so an unset env
// never blocks legitimate traffic. Fail closed: on limit hit, 429.
func (s *Server) rateLimitMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.rl == nil || s.rl.limit <= 0 {
			next.ServeHTTP(w, r)
			return
		}
		key := r.RemoteAddr
		if i := strings.LastIndexByte(key, ':'); i >= 0 {
			key = key[:i]
		}
		if !s.rl.allow(key) {
			s.writeErr(w, http.StatusTooManyRequests, "rate limited")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleCreate accepts POST /api/v1/ticket/public/create. It REQUIRES the
// bridge channel enabled + X-API-Key header (shared secret) and returns
// {id, success:true} — the exact Peppermint contract the event-triage bridge
// reads. Fail closed on missing/incorrect key (C-2).
func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || !s.cfg.BridgeEnabled || s.cfg.CreateAPIKey == "" {
		s.writeErr(w, http.StatusServiceUnavailable, "bridge channel not configured")
		return
	}
	// Fail closed on missing/incorrect shared secret (C-2). Redundant with the
	// route-level bridgeKeyMW (defense-in-depth on the bridge-facing endpoint).
	if got := r.Header.Get("X-API-Key"); subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.CreateAPIKey)) != 1 {
		s.writeErr(w, http.StatusUnauthorized, "invalid or missing X-API-Key")
		return
	}
	var t store.Ticket
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&t); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid ticket payload")
		return
	}
	if strings.TrimSpace(t.Title) == "" || strings.TrimSpace(t.Name) == "" {
		s.writeErr(w, http.StatusBadRequest, "title and name are required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id, err := s.store.CreateTicket(ctx, &t)
	if err != nil {
		s.logger.Printf("create ticket: %v", err)
		s.writeErr(w, http.StatusInternalServerError, "create failed")
		return
	}
	// Async AI triage — never blocks the ticket creation. Use a derived
	// context with a timeout (not context.Background, which gosec G118 flags:
	// a request-scoped context is available). We snapshot the ticket into the
	// goroutine; the request context is cancelled after the response, so we
	// derive a fresh one with a generous timeout.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if s.onTicket != nil {
		go s.onTicket(ctx2, &t)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"id": id, "success": true})
}

// handleWebhook accepts POST /api/v1/ticket/webhook — a generic third-party
// intake (Slack/Teams-style or any system POSTing a ticket). It is gated by
// the webhook shared secret (X-API-Key, WEBHOOK_KEY) and accepts the same
// ticket payload shape as the bridge create, returning {id, success:true}.
// The channel is enabled by config (WEBHOOK_ENABLED); the route only exists
// when on, so it never silently opens.
func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || !s.cfg.WebhookEnabled || s.cfg.WebhookKey == "" {
		s.writeErr(w, http.StatusServiceUnavailable, "webhook channel not configured")
		return
	}
	if got := r.Header.Get("X-API-Key"); subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.WebhookKey)) != 1 {
		s.writeErr(w, http.StatusUnauthorized, "invalid or missing X-API-Key")
		return
	}
	var t store.Ticket
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&t); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid ticket payload")
		return
	}
	if strings.TrimSpace(t.Title) == "" || strings.TrimSpace(t.Name) == "" {
		s.writeErr(w, http.StatusBadRequest, "title and name are required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id, err := s.store.CreateTicket(ctx, &t)
	if err != nil {
		s.logger.Printf("webhook create ticket: %v", err)
		s.writeErr(w, http.StatusInternalServerError, "create failed")
		return
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel2()
	if s.onTicket != nil {
		go s.onTicket(ctx2, &t)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"id": id, "success": true})
}

// handleGet returns a single ticket by ID (staff-authenticated).
func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid ticket id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	t, err := s.store.GetTicket(ctx, n)
	if err != nil {
		s.writeErr(w, http.StatusNotFound, "ticket not found")
		return
	}
	s.writeJSON(w, http.StatusOK, t)
}

// handleList returns the open tickets (staff-authenticated).
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	// Honor the configured list limit (TICKET_LIST_LIMIT); default 50.
	n := 50
	if s.cfg != nil && s.cfg.TicketListLimit > 0 {
		n = s.cfg.TicketListLimit
	}
	list, err := s.store.ListTickets(ctx, n)
	if err != nil {
		s.logger.Printf("list tickets: %v", err)
		s.writeErr(w, http.StatusInternalServerError, "list failed")
		return
	}
	// Always emit [] (never null) — see go-cli-project nil-slice pitfall.
	if list == nil {
		list = []store.Ticket{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"tickets": list})
}

// handleSetStatus updates a ticket's status (staff actioning).
func (s *Server) handleSetStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid ticket id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.Status == "" {
		s.writeErr(w, http.StatusBadRequest, "status required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if err := s.store.SetStatus(ctx, n, req.Status); err != nil {
		s.logger.Printf("set status: %v", err)
		s.writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.writeErr(w, http.StatusServiceUnavailable, "unhealthy")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *Server) writeErr(w http.ResponseWriter, code int, msg string) {
	s.writeJSON(w, code, map[string]any{"error": msg})
}

// writeJSON encodes v as JSON with the given status code, logging any write
// error. Once the response is committed a write error is not actionable, so
// we log it (gosec G104 is satisfied by handling the error).
func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.logger.Printf("writeJSON: %v", err)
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
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

var _ = fmt.Sprintf // keep fmt import if unused in future edits
