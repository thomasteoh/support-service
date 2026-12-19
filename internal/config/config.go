// Package config loads the support-service configuration from environment
// variables. Secrets (Postgres password, create endpoint key, llmesh key,
// OIDC client secret) are read from env — never committed, never logged.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the full support-service configuration, loaded from env vars.
type Config struct {
	// Postgres (dedicated support-postgres container).
	DBUser     string
	DBPassword string // env only, never committed/logged
	DBHost     string // e.g. "support-postgres"
	DBPort     string
	DBName     string

	// Create endpoint shared secret (X-API-Key). The event-triage bridge
	// sends this header; the endpoint rejects requests without it.
	CreateAPIKey string // env only

	// AI (generic OpenAI-compatible endpoint — parameterisable, no hardcoded
	// provider). The endpoint URL, API key and model are all env-driven so the
	// repo is public-safe (no harmonicr-specific default baked in). The model
	// is runtime-overridable through the staff admin UI (persisted settings);
	// the key is env-only (a secret, never persisted/displayed).
	AIURL     string // e.g. "https://llm.harmonicr.com" or any OpenAI-compatible base
	AIKey     string // API key (env only, never committed/logged/displayed)
	AIModel   string // model name (empty = AI off until configured)
	AIEnabled bool   // master AI toggle (triage + actioning)
	// AI behaviour defaults (runtime-overridable via /admin, persisted).
	AITemperature float64 // sampling temperature (0..2)
	AIMaxTokens   int     // completion token cap

	// Staff role gate: Zitadel role key required to obtain a session at all.
	// Admin role gate: additional role required for the /admin settings surface
	// (empty = no second tier; the default is "admin").
	StaffRole string
	AdminRole string

	// Ticket intake channels (all parameterisable via env). Each channel can be
	// toggled on/off independently; secrets are env-only. This makes the repo
	// public-safe — no channel or secret is hardcoded.
	BridgeEnabled  bool   // event-triage bridge POST /api/v1/ticket/public/create
	WebhookEnabled bool   // generic webhook intake POST /webhook/ticket
	WebhookKey     string // shared secret for the webhook channel (env only)
	EmailEnabled   bool   // email channel (fed via the event-triage SMTP → bridge path)
	SlackEnabled   bool   // Slack/Teams-style webhook intake (via the webhook channel)
	TeamsEnabled   bool   // Teams-style webhook intake (via the webhook channel)

	TicketListLimit int // default ticket list limit (runtime-overridable)

	// Zitadel OIDC (UI auth, app "support").
	OIDCIssuer       string // e.g. "https://auth.harmonicr.com"
	OIDCClientID     string
	OIDCClientSecret string // env only
	OIDCRedirectURL  string // e.g. "https://support.harmonicr.com/callback"

	// Zitadel management API (for fetching user grants — the authoritative
	// source of internal project roles, since the OIDC app lives in a public
	// project and internal roles do NOT ride the ID token).
	MGMTAPI string // e.g. "https://auth.harmonicr.com"
	MGMPAT  string // machine PAT with user.grant.read scope (env only)
	// MGMTProjectID/MGMTProjectHost: config-driven (public-safe) — the grants
	// search queries a specific project and sends the Zitadel Host header, but
	// neither is hardcoded in the repo. Defaults preserve the current deploy.
	MGMTProjectID   string
	MGMTProjectHost string

	// Session cookie.
	SessionSecret string // env only, HMAC key for the cookie

	// Listen addresses.
	APIListenAddr string // e.g. ":5003" (internal create/read/update)
	UIListenAddr  string // e.g. ":3000" (staff helpdesk, Caddy-fronted)

	// Triage/limits.
	DedupWindow time.Duration
	RateLimit   int

	// Brand — configurable UI branding. All optional; empty/zero falls back to
	// the embedded defaults. BrandColour is the primary accent (e.g. #2A7F6F);
	// BrandName is the wordmark shown in the header (e.g. "harmonicr Support").
	// BrandLogo toggles the mark; BrandLogoURL overrides the embedded logo.
	Brand        string
	BrandName    string
	BrandColour  string
	BrandLogo    bool
	BrandLogoURL string
	BrandTagline string
	BrandAccent  string
	BrandPaper   string
	BrandInk     string
}

// Load reads the config from environment variables. Missing required values
// produce an error so the service fails closed rather than silently running
// with an empty config.
func Load() (*Config, error) {
	cfg := &Config{
		DBUser:           os.Getenv("DB_USERNAME"),
		DBPassword:       os.Getenv("DB_PASSWORD"),
		DBHost:           getenv("DB_HOST", "support-postgres"),
		DBPort:           getenv("DB_PORT", "5432"),
		DBName:           getenv("DB_NAME", "support"),
		CreateAPIKey:     os.Getenv("CREATE_API_KEY"),
		AIURL:            getenv("AI_URL", ""), // empty = AI off (no hardcoded provider)
		AIKey:            os.Getenv("AI_KEY"),
		AIModel:          getenv("AI_MODEL", ""), // empty = AI off until configured
		AIEnabled:        boolDefault(getenv("AI_ENABLED", "false"), false),
		AITemperature:    floatDefault(getenv("AI_TEMPERATURE", "0.2"), 0.2),
		AIMaxTokens:      atoiDefault(getenv("AI_MAX_TOKENS", "300"), 300),
		StaffRole:        getenv("STAFF_ROLE", "support"),
		AdminRole:        getenv("ADMIN_ROLE", "admin"),
		BridgeEnabled:    boolDefault(getenv("BRIDGE_ENABLED", "false"), false),
		WebhookEnabled:   boolDefault(getenv("WEBHOOK_ENABLED", "false"), false),
		WebhookKey:       os.Getenv("WEBHOOK_KEY"),
		EmailEnabled:     boolDefault(getenv("EMAIL_ENABLED", "false"), false),
		SlackEnabled:     boolDefault(getenv("SLACK_ENABLED", "false"), false),
		TeamsEnabled:     boolDefault(getenv("TEAMS_ENABLED", "false"), false),
		TicketListLimit:  atoiDefault(getenv("TICKET_LIST_LIMIT", "50"), 50),
		OIDCIssuer:       getenv("OIDC_ISSUER", "https://auth.harmonicr.com"),
		OIDCClientID:     os.Getenv("OIDC_CLIENT_ID"),
		OIDCClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		OIDCRedirectURL:  getenv("OIDC_REDIRECT_URL", "https://support.harmonicr.com/callback"),
		MGMTAPI:          getenv("MGMT_API", "https://auth.harmonicr.com"),
		MGMPAT:           os.Getenv("MGMT_PAT"),
		MGMTProjectID:    getenv("MGMT_PROJECT_ID", "393153369008505467"),
		MGMTProjectHost:  getenv("MGMT_PROJECT_HOST", "auth.harmonicr.com"),
		SessionSecret:    os.Getenv("SESSION_SECRET"),
		APIListenAddr:    getenv("API_LISTEN_ADDR", ":5003"),
		UIListenAddr:     getenv("UI_LISTEN_ADDR", ":3000"),
		DedupWindow:      durDefault(getenv("DEDUP_WINDOW", "1h"), time.Hour),
		RateLimit:        atoiDefault(getenv("RATE_LIMIT", "0"), 0),
		Brand:            getenv("BRAND", "harmonicr"),
		BrandName:        getenv("BRAND_NAME", "harmonicr Support"),
		BrandColour:      getenv("BRAND_COLOUR", "#2A7F6F"),
		BrandLogo:        boolDefault(getenv("BRAND_LOGO", "true"), true),
		BrandLogoURL:     getenv("BRAND_LOGO_URL", ""),
		BrandTagline:     getenv("BRAND_TAGLINE", ""),
		BrandAccent:      getenv("BRAND_ACCENT", "#C4883A"),
		BrandPaper:       getenv("BRAND_PAPER", "#FAF7F1"),
		BrandInk:         getenv("BRAND_INK", "#26252E"),
	}
	// Fail closed on missing required secrets. Secrets are channel-scoped: a
	// secret is required only when its channel is enabled. AI is intentionally
	// OPTIONAL (PRD: AI is advisory — degrade gracefully, never block ticket
	// creation); a missing AI_URL/KEY/MODEL disables AI, not the service.
	// OIDC_CLIENT_SECRET is intentionally OPTIONAL: the Zitadel `support` app
	// is auth method NONE (public/PKCE) — the secret is never used by the flow.
	var missing []string
	if cfg.DBPassword == "" {
		missing = append(missing, "DB_PASSWORD")
	}
	if cfg.BridgeEnabled && cfg.CreateAPIKey == "" {
		missing = append(missing, "CREATE_API_KEY")
	}
	if cfg.WebhookEnabled && cfg.WebhookKey == "" {
		missing = append(missing, "WEBHOOK_KEY")
	}
	if cfg.OIDCClientID == "" {
		missing = append(missing, "OIDC_CLIENT_ID")
	}
	if cfg.SessionSecret == "" {
		missing = append(missing, "SESSION_SECRET")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required config: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

func floatDefault(s string, def float64) float64 {
	if s == "" {
		return def
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return def
	}
	return f
}

func boolDefault(s string, def bool) bool {
	if s == "" {
		return def
	}
	b, err := strconv.ParseBool(s)
	if err != nil {
		return def
	}
	return b
}

func durDefault(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}
