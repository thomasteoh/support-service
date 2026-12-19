// Command support-service is the harmonicr helpdesk ticket service.
//
// It accepts ticket creation from the event-triage bridge via the internal
// public-create endpoint (gated by a shared secret X-API-Key), provides a
// staff helpdesk UI over Zitadel OIDC, stores tickets in a dedicated
// support-postgres container, and integrates with llmesh (llm.harmonicr.com)
// for AI-assisted triage/actioning (advisory only, never blocking).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/thomasteoh/support-service/internal/api"
	"github.com/thomasteoh/support-service/internal/config"
	"github.com/thomasteoh/support-service/internal/llmesh"
	"github.com/thomasteoh/support-service/internal/oidc"
	"github.com/thomasteoh/support-service/internal/store"
	"github.com/thomasteoh/support-service/internal/ui"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: support-service <serve> [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		apiAddr := fs.String("api-addr", "", "internal API listen address (default from env)")
		uiAddr := fs.String("ui-addr", "", "UI listen address (default from env)")
		if err := fs.Parse(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := run(*apiAddr, *uiAddr); err != nil {
			fmt.Fprintln(os.Stderr, "serve:", err)
			os.Exit(1)
		}
	case "healthcheck":
		// Container healthcheck (compose.yaml): ping the DB, exit non-zero on
		// failure so Podman restarts/retries. No secrets printed.
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck:", err)
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
			cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName)
		st, err := store.New(ctx, dsn)
		if err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck: db ping failed:", err)
			os.Exit(1)
		}
		defer st.Close()
		if err := st.Ping(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck: db ping failed:", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(2)
	}
}

func run(apiOverride, uiOverride string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	apiAddr := cfg.APIListenAddr
	if apiOverride != "" {
		apiAddr = apiOverride
	}
	// UI surface (staff helpdesk).
	uiAddr := cfg.UIListenAddr
	if uiOverride != "" {
		uiAddr = uiOverride
	}

	// Connect Postgres (dedicated support-postgres).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName)
	st, err := store.New(ctx, dsn)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	// AI triage client (generic OpenAI-compatible endpoint). The URL/key/model
	// are env-configured (AI_URL/AI_KEY/AI_MODEL), model runtime-overridable
	// via the staff admin UI (persisted settings). No hardcoded provider.
	ai := llmesh.New(cfg.AIURL, cfg.AIKey, cfg.AIModel)

	// Runtime settings provider: the admin UI reads/writes persisted settings;
	// the env config supplies the defaults when the settings row is absent.
	settings := &runtimeSettings{cfg: cfg, st: st, ai: ai}
	// Seed the llmesh client with the effective settings at boot (a persisted
	// row wins over the env defaults), so the first triage uses them.
	if m := settings.Model(); m != "" {
		ai.SetModel(m)
	}
	ai.Configure(settings.Temperature(), settings.MaxTokens())

	logger := log.New(os.Stderr, "support-service: ", log.LstdFlags)

	// OIDC SSO (staff UI). Fails closed: if the issuer is unreachable the
	// auth guard 403s — the UI is never silently open.
	auth, err := oidc.New(oidc.Config{
		Issuer:       cfg.OIDCIssuer,
		ClientID:     cfg.OIDCClientID,
		ClientSecret: cfg.OIDCClientSecret,
		RedirectURL:  cfg.OIDCRedirectURL,
		Scopes: []string{
			"openid", "email", "profile",
			"urn:zitadel:iam:org:project:roles",
			"urn:zitadel:iam:org:project:" + cfg.MGMTProjectID + ":roles",
		},
		SessionSecret: cfg.SessionSecret,
		// StaffRole gates session issuance (helpdesk staff). AdminRole is the
		// second tier for /admin. Both are env-driven (public-safe defaults:
		// "support" / "admin").
		StaffRole:     cfg.StaffRole,
		AdminRole:     cfg.AdminRole,
		// Authoritative role source: fetch user grants from the Zitadel
		// management API (internal roles don't ride the ID token in this
		// public-project setup). Falls back to the ID token claim. The Host +
		// project ID are config-driven (public-safe).
		MgmtAPI:       cfg.MGMTAPI,
		MgmtPAT:       cfg.MGMPAT,
		MgmtHost:      cfg.MGMTProjectHost,
		MgmtProjectID: cfg.MGMTProjectID,
	}, logger)
	if err != nil {
		return fmt.Errorf("oidc setup: %w", err)
	}

	// Async AI hook: classify the ticket, store the suggestion on it.
	// Never blocks ticket creation; on failure just log (no AI, no error).
	onTicket := func(ctx context.Context, t *store.Ticket) {
		// Honor the runtime AI toggle + model (admin UI). If AI is disabled or
		// the model is empty, skip triage entirely (never call the gateway).
		if !settings.AIEnabled() || settings.Model() == "" {
			return
		}
		sug, err := ai.Triage(ctx, t.Title, t.Detail, t.Priority, t.Type)
		if err != nil {
			logger.Printf("ai triage skipped: %v", err)
			return
		}
		b, err := json.Marshal(sug)
		if err != nil {
			logger.Printf("ai triage marshal: %v", err)
			return
		}
		t.AISuggestion = string(b)
		if err := st.SetSuggestion(ctx, t.ID, t.AISuggestion); err != nil {
			logger.Printf("ai triage store: %v", err)
		}
	}

	// API surface (internal, bridge + staff read/update). The onTicket hook
	// is the async AI triage (advisory); the settings provider gates it. The
	// channel toggles (bridge/webhook/email/slack/teams) are config-driven so
	// the repo is public-safe — no channel is hardcoded.
	apiSrv := api.New(apiAddr, cfg, st, onTicket, logger, settings)

	// Staff helpdesk UI (Caddy-fronted, Zitadel OIDC). The llmesh client is
	// passed as the Actioner so staff can request AI drafts (P2); the settings
	// provider supplies the runtime AI model/toggle + ticket list limit. The
	// brand is config-driven (BRAND_* env) so the UI is branded through config.
	// The non-secret AI endpoint (cfg.AIURL) is shown in the admin page; the
	// key stays env-only.
	uiSrv, err := ui.New(uiAddr, st, auth, logger, ai, settings, ui.Brand{
		Name:        cfg.BrandName,
		Colour:      cfg.BrandColour,
		Accent:      cfg.BrandAccent,
		Paper:       cfg.BrandPaper,
		Ink:         cfg.BrandInk,
		LogoEnabled: cfg.BrandLogo,
		LogoURL:     cfg.BrandLogoURL,
		Tagline:     cfg.BrandTagline,
	}, cfg.AIURL)
	if err != nil {
		return fmt.Errorf("ui setup: %w", err)
	}

	// Run both servers; block until SIGINT/SIGTERM.
	ctx2, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 2)
	go func() { errCh <- apiSrv.ListenAndServe() }()
	go func() { errCh <- uiSrv.ListenAndServe() }()

	select {
	case <-ctx2.Done():
		logger.Println("shutting down")
		return nil
	case err := <-errCh:
		return err
	}
}

// runtimeSettings is the runtime settings provider shared by the API hook and
// the UI. It reads the persisted settings row and falls back to the env config
// defaults when the row is absent. Writes go through the store (admin UI).
//
// The accessors share ONE cached snapshot (loaded at most once per TTL) so the
// per-ticket hot path (onTicket) doesn't pay a DB round-trip per accessor — it
// reads the snapshot in memory. Admin writes (Persist) invalidate the cache so
// the next access re-reads; TTL bounds staleness if a write is missed.
type runtimeSettings struct {
	cfg *config.Config
	st  settingsStore
	ai  *llmesh.Client // pushed AI behaviour knobs on Persist

	mu  sync.Mutex
	cur *settingsSnapshot // nil until first load
	at  time.Time         // last successful load
}

const settingsTTL = 5 * time.Second

// settingsStore is the subset of *store.Store the runtime provider needs. An
// interface keeps the snapshot logic testable without a live Postgres.
type settingsStore interface {
	GetSettings(ctx context.Context) (store.Settings, bool, error)
	UpdateSettings(ctx context.Context, st store.Settings) error
}

type settingsSnapshot struct {
	aiEnabled       bool
	model           string
	temperature     float64
	maxTokens       int
	ticketListLimit int
	// Channel overrides from the persisted row; nil = follow env.
	bridgeEnabled  *bool
	webhookEnabled *bool
}

// snapshot returns the cached settings, loading from the store at most once per
// TTL. On store error it returns the last good snapshot (stale is better than a
// query storm). When the row is ABSENT (ok == false) the cache is cleared and
// nil returned, so every accessor falls back to the env default — otherwise a
// deleted row would keep the last persisted overrides alive for the process
// lifetime. The cache is invalidated by Persist and by TTL expiry.
func (r *runtimeSettings) snapshot() *settingsSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cur != nil && time.Since(r.at) < settingsTTL {
		return r.cur
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, ok, err := r.st.GetSettings(ctx)
	switch {
	case err != nil:
		// Store unreadable: keep any prior snapshot, do not cache a nil — the
		// next call retries.
		return r.cur
	case !ok:
		// Row deleted/never created: drop the cache so env defaults apply.
		r.cur = nil
		return nil
	}
	r.cur = &settingsSnapshot{
		aiEnabled:       st.AIEnabled,
		model:           st.Model,
		temperature:     st.Temperature,
		maxTokens:       st.MaxTokens,
		ticketListLimit: st.TicketListLimit,
		bridgeEnabled:   st.BridgeEnabled,
		webhookEnabled:  st.WebhookEnabled,
	}
	r.at = time.Now()
	return r.cur
}

// AIEnabled reports whether AI triage/actioning is enabled. It prefers the
// persisted value, falling back to the env default (AI_ENABLED).
func (r *runtimeSettings) AIEnabled() bool {
	if s := r.snapshot(); s != nil {
		return s.aiEnabled
	}
	return r.cfg.AIEnabled
}

// Model reports the runtime AI model. It prefers the persisted value, falling
// back to the env default (AI_MODEL); empty means AI is not usable.
func (r *runtimeSettings) Model() string {
	if s := r.snapshot(); s != nil && s.model != "" {
		return s.model
	}
	return r.cfg.AIModel
}

// ListLimit reports the ticket list limit. It prefers the persisted value,
// falling back to the env default (TICKET_LIST_LIMIT).
func (r *runtimeSettings) ListLimit() int {
	if s := r.snapshot(); s != nil && s.ticketListLimit > 0 {
		return s.ticketListLimit
	}
	return r.cfg.TicketListLimit
}

// Temperature reports the AI sampling temperature: persisted value, else the
// env default (AI_TEMPERATURE). A persisted 0 is legitimate (deterministic),
// so the range check — not a truthiness check — decides validity.
func (r *runtimeSettings) Temperature() float64 {
	if s := r.snapshot(); s != nil && s.temperature >= 0 && s.temperature <= 2 {
		return s.temperature
	}
	if r.cfg.AITemperature >= 0 && r.cfg.AITemperature <= 2 {
		return r.cfg.AITemperature
	}
	return llmesh.DefaultTemperature
}

// MaxTokens reports the AI completion token cap: persisted value, else the
// env default (AI_MAX_TOKENS).
func (r *runtimeSettings) MaxTokens() int {
	if s := r.snapshot(); s != nil && s.maxTokens > 0 {
		return s.maxTokens
	}
	if r.cfg.AIMaxTokens > 0 {
		return r.cfg.AIMaxTokens
	}
	return llmesh.DefaultMaxTokens
}

// Env exposes the read-only env-level operational state for the settings
// page. It never includes a secret — only whether a channel key is set.
func (r *runtimeSettings) Env() ui.EnvState {
	return ui.EnvState{
		BridgeEnv:     r.cfg.BridgeEnabled,
		WebhookEnv:    r.cfg.WebhookEnabled,
		BridgeKeySet:  r.cfg.CreateAPIKey != "",
		WebhookKeySet: r.cfg.WebhookKey != "",
		EmailViaBridge: true,
		RateLimit:     r.cfg.RateLimit,
		DedupWindow:   r.cfg.DedupWindow.String(),
		OIDCIssuer:    r.cfg.OIDCIssuer,
		StaffRole:     r.cfg.StaffRole,
		AdminRole:     r.cfg.AdminRole,
		BrandName:     r.cfg.BrandName,
	}
}

// ChannelOverride returns the persisted admin override for an intake channel
// ("bridge"/"webhook"), or nil when the channel follows the env default. It
// reads the cached snapshot so the intake path pays no DB round-trip.
func (r *runtimeSettings) ChannelOverride(name string) *bool {
	s := r.snapshot()
	if s == nil {
		return nil
	}
	switch name {
	case "bridge":
		return s.bridgeEnabled
	case "webhook":
		return s.webhookEnabled
	}
	return nil
}

// Persist writes the runtime settings to the store (admin UI). It accepts
// only operational values — the caller has already validated them. It
// invalidates the cached snapshot so the next access re-reads, and pushes the
// AI behaviour knobs into the llmesh client.
func (r *runtimeSettings) Persist(ctx context.Context, s store.Settings) error {
	if err := r.st.UpdateSettings(ctx, s); err != nil {
		return err
	}
	if r.ai != nil {
		r.ai.SetModel(s.Model)
		r.ai.Configure(s.Temperature, s.MaxTokens)
	}
	r.mu.Lock()
	r.cur = &settingsSnapshot{
		aiEnabled:       s.AIEnabled,
		model:           s.Model,
		temperature:     s.Temperature,
		maxTokens:       s.MaxTokens,
		ticketListLimit: s.TicketListLimit,
		bridgeEnabled:   s.BridgeEnabled,
		webhookEnabled:  s.WebhookEnabled,
	}
	r.at = time.Now()
	r.mu.Unlock()
	return nil
}
