# support-service

harmonicr helpdesk ticket service — a self-built replacement for the
abandoned Peppermint helpdesk. It preserves the event-triage bridge contract
exactly and adds a staff UI + AI-assisted triage via the existing llmesh LLM
gateway.

See the PRD: `../docs/projects/infrastructure/support-service-prd.md`.

## What it is

- **Internal API** (`:5003`, container-network only): the WHOLE `/api/v1`
  surface — create, read, list, status — is **gated by a shared secret**
  (`X-API-Key`, `CREATE_API_KEY`); only `/health` and `/healthz` are open
  (bridge readiness probe + container healthcheck). The bridge calls
  `POST /api/v1/ticket/public/create`; it returns `{id, success:true}` — the
  exact Peppermint contract (C-2). The route is always registered but gated per
  request: when the channel is off it answers **503** and the handler never
  runs (fail closed). The env default is `BRIDGE_ENABLED`; an admin override
  from `/admin` wins without a restart.
- **Generic webhook intake** (`POST /webhook/ticket`): a separate channel gated
  by its own shared secret (`X-API-Key`, `WEBHOOK_KEY`). It accepts the same
  ticket payload and returns `{id, success:true}`. Gated per request like the
  bridge channel: off ⇒ **404** (route-absent semantics), env default
  `WEBHOOK_ENABLED`, admin override wins live. Slack/Teams-style systems POST
  here; email rides the event-triage SMTP → bridge path. There are no separate
  email/Slack/Teams handlers in this service — `EMAIL_ENABLED`, `SLACK_ENABLED`
  and `TEAMS_ENABLED` are parsed for compatibility and gate nothing.
- **Staff UI** (`:3000`, Caddy-fronted, Zitadel OIDC) — list, view, assign,
  comment, close tickets, **and create a new ticket** (`/tickets/new`).
- **Dedicated Postgres** (`support-postgres`) — no reuse of Peppermint's DB.
- **AI triage/actioning** via a generic OpenAI-compatible endpoint
  (`AI_URL`/`AI_KEY`/`AI_MODEL` env) — advisory, async, never blocks ticket
  creation. Staff can request a **draft reply / next step**
  (`POST /tickets/{id}/ai/draft`) — **staff approves before any write**
  (`POST /tickets/{id}/ai/apply`); the draft route never mutates. Missing AI
  config disables AI (not the service).
- **Admin settings** (`/admin`, **administrator-only**) — maintain runtime
  non-secret settings:
  - **AI assist**: enabled toggle (`AI_ENABLED` env default), model
    (`AI_MODEL` env default), non-secret endpoint (`AI_URL` shown; the key
    never is).
  - **AI behaviour**: temperature (0–2, default `0.2`, `AI_TEMPERATURE`) and
    max tokens (1–4096, default `300`, `AI_MAX_TOKENS`) — applied to the next
    triage/draft call.
  - **Integrations**: bridge and webhook channel overrides (`env`/`on`/`off`)
    — applied per request, no restart; plus read-only env facts (key set or
    not, rate limit, dedup window, email/Slack/Teams routing).
  - **Queue**: ticket list limit (`TICKET_LIST_LIMIT` env default).
  - **Access**: read-only staff/admin role and issuer/brand facts.
  Persisted in the `settings` table (row id=1); env vars are the fallback when
  the row is absent. Secrets are never exposed here.
- **Role gate** — two tiers, both env-driven: `STAFF_ROLE` (default `support`)
  must be present in the Zitadel roles for a session to be issued (403
  otherwise); `ADMIN_ROLE` (default `admin`) gates `/admin` and
  `/admin/settings` per request via `Authenticator.AdminAllowed` (403
  `"forbidden: administrator role required"`). Setting `ADMIN_ROLE` empty
  disables the second tier. The Settings nav link is hidden for non-admins.

## Build & test

```sh
go build ./...
go vet ./...
go test ./...        # C-2 secret gate, S-2 JSON fallback, OIDC fail-closed, UI templates
go test -race ./...
```

## Deploy (solo.harmonicr.com, rootless Podman)

```sh
# Version-pin the pull — never float on :latest (the Peppermint escape).
# Substitute the built :sha (or a tagged release, e.g. :v1.0.0) for :sha.
podman pull ghcr.io/thomasteoh/support-service:<sha> --force-recreate
podman compose up -d
```

- **C-1**: join the `zitadel` bridge; reachable as `support-service:5003`.
  event-triage env changes `peppermint:5003` → `support-service:5003`.
- **C-3**: package public OR token in `~/.config/containers/auth.json` (600).
- **S-4**: `support-postgres` must be healthy before the service starts.

## Layout

```
cmd/support-service/     entry point (serve + healthcheck commands)
internal/api/            HTTP surfaces (create gate, health)
internal/config/         env config, fails closed on missing secrets
internal/llmesh/         AI triage client (JSON contract, parse fallback)
internal/oidc/           Zitadel OIDC SSO (PKCE, cookie session, fail-closed)
internal/store/          Postgres persistence (tickets + comments)
internal/ui/             staff helpdesk UI (htmx, OIDC-protected)
internal/ui/static/      design system CSS, progressive-enhancement JS,
                         self-hosted woff2 fonts, PWA icons
internal/ui/templates/   server-rendered templates (layout + partials)
compose.yaml             deploy compose (solo)
Dockerfile               multi-stage Go → scratch (uid 10001)
.github/workflows/       GHCR build+test+publish
```

## Security notes

- Secrets are env-only: `DB_PASSWORD`, `CREATE_API_KEY`, `WEBHOOK_KEY`,
  `AI_KEY`, `OIDC_CLIENT_SECRET`, `SESSION_SECRET` — never committed, never
  logged.
- Create endpoint fails closed on missing/incorrect `X-API-Key`.
- AI sends only ticket fields (title/detail/priority/type) — never secrets.
- **CSRF**: every protected POST route validates a per-session token
  (`csrf_token`), generated on OIDC session creation and embedded in all
  htmx POST forms; POSTs without a valid token are rejected (403). Defense
  in depth over the OIDC session guard.
- **Accessibility/UX**: skip-to-content link, `aria-live` on htmx swap
  targets (comments/AI draft), touch targets ≥ 44px, labelled form fields,
  `aria-pressed` queue filters, and AI triage rendered as labeled fields (not
  raw JSON).
- Runs as uid 10001 (non-root) via the image `USER`; no `userns_mode` is set
  on either container (rootless Podman maps it). Do **not** add `keep-id` to
  `support-postgres` — it breaks initdb.
- **Session-store eviction**: the OIDC in-memory session map is swept every
  10 min (and lazily on access) so expired sessions are reclaimed — bounds
  memory for long-lived deployments where staff never log out.
- **Grants search is config-driven**: the Zitadel mgmt-API Host + project ID
  are env vars (`MGMT_PROJECT_HOST`/`MGMT_PROJECT_ID`), never hardcoded — the
  repo is public-safe. The project-scoped role claim is built from
  `MGMT_PROJECT_ID` too. A dedicated 10s-timeout client is used (no
  `http.DefaultClient`).
- **Avatars are inline SVG** — initials when the name/email yields letters, a
  generic head-and-shoulders silhouette otherwise (never a `?` glyph). No
  external image request; CSP stays `'self'`.
- **Intake rate limiting**: `RATE_LIMIT` (per `DEDUP_WINDOW`, default off/0)
  throttles the public bridge-create + webhook routes by client IP (429 on
  overflow). Disabled when unset so it never blocks legitimate traffic.
- **htmx is vendored** (served from `/static/htmx.min.js`) — no unpinned
  `unpkg.com` CDN dependency (supply-chain hardening).
- **Security headers**: `X-Content-Type-Options: nosniff`, `Referrer-Policy:
  no-referrer`, and a Content-Security-Policy are set at the app layer and by
  the Caddy block (defense-in-depth). CSP is `'self'` only — self-hosted
  fonts, vendored htmx (`script-src 'self'`, `font-src 'self'`).
- **HTTP servers**: `IdleTimeout` + `MaxHeaderBytes` (1 MiB) set on both
  listeners (resource-exhaustion hardening).
