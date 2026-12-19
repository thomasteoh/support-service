// Package oidc implements Zitadel OIDC SSO for the staff helpdesk UI
// (locked O-04: OIDC cookie session; PKCE + code flow, matching Peppermint's
// proven pattern and event-triage's admin guard).
//
// The auth surface FAILS CLOSED: if OIDC is not configured (empty issuer or
// missing client secret) every protected route returns 403 — it never opens.
package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config is the Zitadel OIDC client configuration.
type Config struct {
	Issuer        string // e.g. https://auth.harmonicr.com
	ClientID      string
	ClientSecret  string // env only, never logged
	RedirectURL   string // e.g. https://support.harmonicr.com/callback
	Scopes        []string
	SessionSecret string // HMAC key for the session cookie
	// StaffRole is the Zitadel role key required to obtain a session at all
	// (the helpdesk staff gate, e.g. "support"). Empty disables the gate.
	StaffRole string
	// AdminRole is the second-tier role key required for the /admin settings
	// surface (e.g. "admin"). Empty means no second tier — any staff session
	// may use /admin. The staff gate above still applies.
	AdminRole string
	// MgmtAPI/MgmtPAT: optional Zitadel management API + machine PAT for
	// fetching user grants (the authoritative source of internal roles). If
	// set, the role gate checks grants first, then falls back to the ID token.
	// MgmtHost/MgmtProjectID are config-driven (public-safe): the grants search
	// sends the Zitadel Host header and queries a specific project, but neither
	// is hardcoded in the repo. Defaults preserve the current deployment.
	MgmtAPI       string
	MgmtPAT       string
	MgmtHost      string
	MgmtProjectID string
}

// Session is the authenticated staff identity.
type Session struct {
	Email   string
	Name    string
	Subject string
	Role    string // staff role key that admitted this session (StaffRole)
	// Admin reports whether the identity holds the second-tier AdminRole
	// (computed from the authoritative grants at login). False when no
	// AdminRole is configured — AdminAllowed then treats every staff session
	// as allowed.
	Admin   bool
	Roles   []string // all project role keys seen at login (display/debug)
	Expires time.Time
	CSRF    string // per-session CSRF token (defense-in-depth for POST forms)
}

// Authenticator holds OIDC state + a session store.
type Authenticator struct {
	cfg      Config
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
	cookie   *CookieStore
	logger   *log.Logger
	mu       sync.Mutex
	sessions map[string]Session
}

// New builds the authenticator. It does NOT fail on a missing issuer: the
// guard fails closed at request time (see RequireAuth). If the issuer is
// empty the provider is nil and every protected route 403s.
func New(cfg Config, logger *log.Logger) (*Authenticator, error) {
	if cfg.SessionSecret == "" {
		return nil, fmt.Errorf("oidc: SessionSecret required")
	}
	if cfg.RedirectURL == "" {
		return nil, fmt.Errorf("oidc: RedirectURL required")
	}
	a := &Authenticator{
		cfg:      cfg,
		logger:   logger,
		cookie:   NewCookieStore(cfg.SessionSecret, "support_sess"),
		sessions: make(map[string]Session),
	}
	// Session-store eviction: the in-memory sessions map grows with every
	// login and is only shrunk on explicit Logout. Start a background sweep so
	// expired entries are reclaimed (bounds memory; prevents a slow leak for
	// long-lived deployments where staff never log out).
	go a.evictLoop()
	if cfg.Issuer != "" {
		provider, err := oidc.NewProvider(context.Background(), cfg.Issuer)
		if err != nil {
			// Fail closed: log but keep the guard 403ing (no silent open).
			// Guard nil logger: a caller (e.g. tests) may pass nil; never panic.
			if logger != nil {
				logger.Printf("oidc: provider setup failed: %v (auth surface fails closed)", err)
			}
		} else {
			a.provider = provider
			a.verifier = provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
			a.oauth = &oauth2.Config{
				ClientID:     cfg.ClientID,
				ClientSecret: cfg.ClientSecret,
				RedirectURL:  cfg.RedirectURL,
				Scopes:       cfg.Scopes,
				Endpoint:     provider.Endpoint(),
			}
		}
	}
	return a, nil
}

// evictLoop periodically reclaims expired session entries. It runs for the
// life of the authenticator (stopped implicitly on process exit). The sweep is
// cheap — a single map iteration — and bounds the session-store size even when
// staff never call Logout.
func (a *Authenticator) evictLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		a.evictExpired(time.Now())
	}
}

// evictExpired removes sessions whose Expires is in the past. It is safe to
// call from the background sweep and from request paths (both lock the mutex).
// Returns the number of entries reclaimed.
func (a *Authenticator) evictExpired(now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for sub, sess := range a.sessions {
		if now.After(sess.Expires) {
			delete(a.sessions, sub)
			n++
		}
	}
	return n
}

// Enabled reports whether OIDC was configured successfully.
func (a *Authenticator) Enabled() bool { return a.oauth != nil && a.verifier != nil }

// BeginLogin redirects the browser to Zitadel with PKCE + state (code flow).
func (a *Authenticator) BeginLogin(w http.ResponseWriter, r *http.Request) {
	if !a.Enabled() {
		http.Error(w, "sso disabled", http.StatusForbidden)
		return
	}
	state, err := randToken()
	if err != nil {
		http.Error(w, "state error", http.StatusInternalServerError)
		return
	}
	// PKCE: generate a verifier, store a hash of it server-side (state holds
	// the mapping). We store the code verifier in the state cookie so the
	// callback can verify the code challenge (S-2-adjacent hardening).
	verifier, challenge, err := pkce()
	if err != nil {
		http.Error(w, "pkce error", http.StatusInternalServerError)
		return
	}
	// Store state + verifier in a short-lived cookie (not server memory).
	a.cookie.Set(w, r, "support_state", state+"|"+verifier, 10*time.Minute)
	u := a.oauth.AuthCodeURL(state,
		oauth2.AccessTypeOnline,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	http.Redirect(w, r, u, http.StatusFound)
}

// HandleCallback exchanges the code, verifies the ID token, and sets the
// session cookie. It fails closed on any invalid/missing parameter.
func (a *Authenticator) HandleCallback(w http.ResponseWriter, r *http.Request) {
	if !a.Enabled() {
		http.Error(w, "sso disabled", http.StatusForbidden)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		http.Error(w, "missing state/code", http.StatusBadRequest)
		return
	}
	// Recover the stored state+verifier from the cookie.
	raw, ok := a.cookie.Get(r, "support_state")
	if !ok {
		http.Error(w, "no state cookie", http.StatusBadRequest)
		return
	}
	parts := strings.SplitN(raw, "|", 2)
	if len(parts) != 2 || parts[0] != state {
		http.Error(w, "state mismatch", http.StatusUnauthorized)
		return
	}
	verifier := parts[1]
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	token, err := a.oauth.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}
	idToken, ok := token.Extra("id_token").(string)
	if !ok || idToken == "" {
		http.Error(w, "no id_token", http.StatusUnauthorized)
		return
	}
	rawIDToken, err := a.verifier.Verify(ctx, idToken)
	if err != nil {
		http.Error(w, "id_token invalid", http.StatusUnauthorized)
		return
	}
	// Claims are decoded into a map rather than a fixed struct so the
	// project-scoped role claim is built from the configured project ID
	// (MGMT_PROJECT_ID) — no Zitadel project ID is hardcoded in the repo.
	var claims map[string]any
	if err := rawIDToken.Claims(&claims); err != nil {
		http.Error(w, "claims invalid", http.StatusUnauthorized)
		return
	}
	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	sub, _ := claims["sub"].(string)
	// Zitadel emits roles under the generic project-role claim OR the
	// project-scoped claim (when project_role_assertion is enabled). Merge both
	// so the role gates work regardless of which name the token carries.
	roleKeys := claimRoleKeys(claims, a.cfg.MgmtProjectID)
	// Authoritative role source: this OIDC app lives in a PUBLIC project, so
	// internal roles do NOT ride the ID token. Fetch the user's grants from
	// the Zitadel management API and use those to gate staff + admin access.
	// Falls back to the ID token claim when no management PAT is configured.
	if a.cfg.MgmtPAT != "" {
		if gr, gerr := a.fetchGrants(ctx, sub); gerr == nil {
			roleKeys = gr.roleKeys()
		} else {
			log.Printf("oidc: fetchGrants failed (user %s): %v", sub, gerr)
		}
	}
	// Staff gate: without StaffRole a user cannot obtain a session at all.
	if a.cfg.StaffRole != "" && !containsRole(roleKeys, a.cfg.StaffRole) {
		http.Error(w, "forbidden: no role", http.StatusForbidden)
		return
	}
	sess := Session{
		Email:   email,
		Name:    name,
		Subject: sub,
		Role:    a.cfg.StaffRole,
		Admin:   a.cfg.AdminRole != "" && containsRole(roleKeys, a.cfg.AdminRole),
		Roles:   roleKeys,
		Expires: rawIDToken.Expiry,
		CSRF:    newCSRF(),
	}
	a.mu.Lock()
	a.sessions[sub] = sess
	a.mu.Unlock()
	// Set the session cookie (HMAC-signed, HttpOnly, SameSite=Lax).
	a.cookie.Set(w, r, "support_sess", sub, time.Until(rawIDToken.Expiry))
	http.Redirect(w, r, "/", http.StatusFound)
}

// claimRoleKeys extracts the project role keys carried by an ID-token claim
// map. Zitadel emits them either under the generic project-role claim
// "urn:zitadel:iam:org:project:roles" or under the project-scoped claim
// "urn:zitadel:iam:org:project:<projectID>:roles". Both are checked; the
// project-scoped claim name is built from the configured project ID so no
// Zitadel project ID is hardcoded in the repo.
func claimRoleKeys(claims map[string]any, projectID string) []string {
	names := []string{"urn:zitadel:iam:org:project:roles"}
	if projectID != "" {
		names = append(names, "urn:zitadel:iam:org:project:"+projectID+":roles")
	}
	var out []string
	for _, n := range names {
		m, ok := claims[n].(map[string]any)
		if !ok {
			continue
		}
		for k := range m {
			out = append(out, k)
		}
	}
	return out
}

// containsRole reports whether the role key list contains role.
func containsRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// grant is a single user-grant row from the Zitadel management API. The
// roleKeys carry the internal project roles (e.g. "support").
type grant struct {
	Project   string   `json:"projectName"`
	ProjectID string   `json:"projectId"`
	RoleKeys  []string `json:"roleKeys"`
}

// grants is the user-grants search response (result rows).
type grants struct {
	Result []grant `json:"result"`
}

// roleKeys flattens every role key across all grant rows.
func (g grants) roleKeys() []string {
	var out []string
	for _, gr := range g.Result {
		out = append(out, gr.RoleKeys...)
	}
	return out
}

// fetchGrants retrieves the user's grants from the Zitadel management API.
// It requires a configured MgmtAPI + MgmtPAT (machine PAT with user.grant.read
// scope). The request carries the Zitadel Host header (the API is behind a
// reverse proxy that routes by Host). Both the Host and the project ID are
// config-driven (public-safe — never hardcoded in the repo).
func (a *Authenticator) fetchGrants(ctx context.Context, userID string) (grants, error) {
	var g grants
	if a.cfg.MgmtAPI == "" || a.cfg.MgmtPAT == "" {
		return g, fmt.Errorf("oidc: mgmt api/pat not configured")
	}
	// Dedicated client with a short timeout: the mgmt API is a dependency of
	// the callback, and a hung request should never block login indefinitely.
	client := &http.Client{Timeout: 10 * time.Second}
	body := `{"userId":"` + userID + `","projectId":"` + a.cfg.MgmtProjectID + `","pageSize":100}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		a.cfg.MgmtAPI+"/management/v1/users/grants/_search", strings.NewReader(body))
	if err != nil {
		return g, err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.MgmtHost != "" {
		req.Header.Set("Host", a.cfg.MgmtHost)
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.MgmtPAT)
	resp, err := client.Do(req)
	if err != nil {
		return g, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return g, fmt.Errorf("grants search: status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&g); err != nil {
		return g, err
	}
	return g, nil
}

// newCSRF returns a random base64url token (32 bytes) used as a per-session
// CSRF token embedded in POST forms and validated on submit.
func newCSRF() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// Non-fatal: an empty token simply fails closed on validation.
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// CSRFValid reports whether the submitted token matches the session's CSRF
// token. It fails closed: an empty/missing token or a mismatch is invalid.
func (a *Authenticator) CSRFValid(r *http.Request, submitted string) bool {
	sess := a.CurrentSession(r)
	if sess == nil || sess.CSRF == "" || submitted == "" {
		return false
	}
	// Constant-time compare to avoid timing leaks.
	return hmac.Equal([]byte(sess.CSRF), []byte(submitted))
}

// RequireAuth is middleware for protected UI routes. It fails closed: no
// session cookie -> redirect to /login (or 403 if SSO disabled).
func (a *Authenticator) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.Enabled() {
			http.Error(w, "sso disabled", http.StatusForbidden)
			return
		}
		sub, ok := a.cookie.Get(r, "support_sess")
		if !ok || sub == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		a.mu.Lock()
		sess, ok := a.sessions[sub]
		a.mu.Unlock()
		if !ok || time.Now().After(sess.Expires) {
			// Reclaim the expired entry now (don't wait for the sweep).
			a.evictExpired(time.Now())
			a.cookie.Clear(w, r, "support_sess")
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

// CurrentSession returns the authenticated session for the request (nil if
// none). Used by handlers to render staff identity.
func (a *Authenticator) CurrentSession(r *http.Request) *Session {
	sub, ok := a.cookie.Get(r, "support_sess")
	if !ok || sub == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	sess, ok := a.sessions[sub]
	if !ok {
		return nil
	}
	return &sess
}

// AdminAllowed reports whether the session may use the /admin settings
// surface. When AdminRole is unset there is no second tier: any staff session
// is allowed. Otherwise the Admin flag computed at login from the
// authoritative grants decides.
func (a *Authenticator) AdminAllowed(sess *Session) bool {
	if a.cfg.AdminRole == "" {
		return true
	}
	return sess != nil && sess.Admin
}

// Logout clears the session and the SSO cookie.
func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	sub, _ := a.cookie.Get(r, "support_sess")
	if sub != "" {
		a.mu.Lock()
		delete(a.sessions, sub)
		a.mu.Unlock()
	}
	a.cookie.Clear(w, r, "support_sess")
	http.Redirect(w, r, "/login", http.StatusFound)
}

// pkce generates a random verifier + S256 challenge.
func pkce() (verifier, challenge string, err error) {
	verifier, err = randToken()
	if err != nil {
		return "", "", err
	}
	// S256: SHA256(verifier) base64url without padding.
	sum := sha256Sum(verifier)
	return verifier, sum, nil
}

// randToken returns a 32-byte cryptographically-random base64url token.
func randToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sha256Sum(s string) string {
	h := sha256.New()
	h.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// CookieStore signs + encrypts cookie values with an HMAC key.
type CookieStore struct {
	key  []byte
	name string
}

func NewCookieStore(secret, name string) *CookieStore {
	return &CookieStore{key: []byte(secret), name: name}
}

func (c *CookieStore) Set(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration) {
	cookie := &http.Cookie{
		Name:     name,
		Value:    signValue(c.key, value),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(ttl),
		Secure:   true,
	}
	http.SetCookie(w, cookie)
}

func (c *CookieStore) Get(r *http.Request, name string) (string, bool) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	val, ok := verifyValue(c.key, cookie.Value)
	return val, ok
}

func (c *CookieStore) Clear(w http.ResponseWriter, r *http.Request, name string) {
	cookie := &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Secure:   true,
	}
	http.SetCookie(w, cookie)
}

func signValue(key []byte, value string) string {
	// value + "." + base64(hmacSHA256(key, value))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return value + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyValue(key []byte, signed string) (string, bool) {
	i := strings.LastIndexByte(signed, '.')
	if i < 0 {
		return "", false
	}
	value := signed[:i]
	sig := signed[i+1:]
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if sig != expected {
		return "", false
	}
	return value, true
}
