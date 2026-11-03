# Milestone M1 — Implementation Plan

**Status: completed (2026-11-03).** All work packages are implemented; tests were written with
each package (WP8). Deviations from the plan, all reflected in `DESIGN.md`:

- Stateless listen streams follow the catalog cache rather than a back-end instance (§4.7.2);
  a listen stream starts a back end only for resource subscriptions.
- A notification barrier restores the order of back-end notifications and responses, which the
  SDK's JSON-RPC connection may deliver out of order (§4.7.2).
- The session deadline is `exp − close_margin/2`, so streams of the same token are cut first
  (§6.1); the read timeout is applied per request body (§7.1).
- Lists are not paginated (complete lists, no cursors), which satisfies "pagination after
  inspection" (D40).

Scope (D55, `DESIGN.md` §9a): **single-back-end routes** with the full core — HTTP front end
with TLS and OAuth2 (reference JWT/JWKS verifier, D53), dispatcher for old/new protocol
versions, back-end lifecycle, probing and catalog cache, end-to-end version negotiation with
preference, token deadlines, and the complete inspector API with a pass-through inspector.

Not in M1: aggregated routes (M2), cancel and replay and insist detection (M3), metrics
endpoint (M3), the Unix-socket transport and back-end hardening (design round 2).

Conventions: module `github.com/e4t/mcp-secproxy`, Go 1.25, go-sdk pinned to `c15e86b`
(D35); every source file starts with `// Copyright SUSE LLC` and
`// SPDX-License-Identifier: MIT`; logging via `log/slog`; builds and tests via the
`Makefile` (local caches, vendoring). References `Dnn` / `§n` point into `DESIGN.md`.

## Work packages

Packages 2 and 3 are independent of each other; 5 is the core, 6 and 7 build on it. Tests
(8) are written together with each package.

### WP1 — Command and configuration

Packages: `cmd/mcp-secproxy`, `internal/config`

- Command-line flags: config path, `--insecure-no-tls`, `--insecure-no-auth` (loud warnings).
- Load the main file and `backends.d/*.yaml` (D24, `go.yaml.in/yaml/v3`, D51).
- Validation: start-up safety net (D48), `request_state.key_lifetime ≥ 2 × max_age` (D49),
  namespace character set and uniqueness (D25, D37), allowed/preferred protocol versions
  (D22, D45), required auth settings per route (D20).
- Defaults per §7 (timeouts D33, `close_margin` D32, `grace_period` D27, exposure D41).
- `log/slog` set-up; signal handling (`SIGHUP` reload hook, `SIGTERM`/`SIGINT` shutdown).

### WP2 — Inspector API

Package: `inspect`

- Types: `Direction`, `Kind`, `Message` (incl. `Backend`, `ID`), `SessionContext`
  (incl. `Auth`, `ClientInfo`, `VisibleCatalog`, `Terminate`), `Action`, `Verdict`, `Error`,
  error codes -31001…-31004 (D31, D43), `CredentialUpdate`, `Catalog`, `BackendEvent`.
- `Inspector` interface with `OnSessionOpen`, `Inspect`, `OnCredentialUpdate`, `OnCatalog`,
  `OnBackendEvent`, `OnSessionClose` (§5).
- `PassThrough`, `Chain` (first non-`Allow` wins, `Modify` output feeds the next), and a
  compile-time registry selected by `inspector.type` (D54).

### WP3 — Authorization

Package: `authz`

- `Info`, `TokenVerifier`, `KeyProvider`, `RevocationChecker` (optional) (§6).
- JWKS `KeyProvider`: `jwks_uri` or discovery via RFC 8414 / OIDC metadata, periodic refresh,
  rate-limited refresh on unknown `kid`.
- JWT verifier (RFC 9068, `go-jose/v4`): algorithm allow-list (never `none`/`HS*`), `iss`,
  `aud` = route resource (D20), `exp`/`nbf`/`iat` with clock skew, expiry checked before
  scopes, claim mapping (`sub`, `client_id`/`azp`, `scope`/`scp`, all claims) (D53).
- Middleware around `auth.RequireBearerToken`: `TokenInfo.UserID` = binding key
  `(iss, sub, client_id)` (D27), per-route options, 401 for tokens with no more than
  `close_margin` remaining (D32), warning for short token lifetimes.
- RFC 9728 protected-resource metadata per route (D20).

### WP4 — Back ends, probing and catalog cache

Package: `backend` (incl. `backend/stdio`)

- `Backend`, `BackendSession`, `SessionInfo`, `Launcher` (simple exec, D34) (§3.2).
- stdio back end over `mcp.CommandTransport`: environment allow-list, `workdir`,
  `terminate_after`, `max_line_length`, stderr capture.
- Probing (§4.8.2): supported versions (`server/discover`, `initialize` per allowed legacy
  version), catalog per used version, tool-schema validation (G11), failure handling (503).
- Catalog cache (§4.8.2a): invalidation on `*/list_changed`, `cache_ttl`, `SIGHUP`,
  unexpected version; debounced re-probing; stale entries kept on probe failure;
  `OnCatalog` / `OnBackendEvent`.
- Removal of the tasks extension from back-end capabilities (D46).

### WP5 — Proxy core, old protocol (sessions)

Package: `proxy`

- Session start per §4.1: `OnSessionOpen` (403/-31001 on rejection), inspection of
  `initialize`, back end started with the requested version, per-session `mcp.Server` with
  `SupportedProtocolVersions = [V′]`, back-end capabilities, `serverInfo`/`instructions`
  (D10, D21, D45), pre-allocated session ID.
- Forwarding middleware in all directions with inspection (§4.2–4.4), `Modify`/`Deny`/
  `Terminate` semantics, fail-closed on inspector errors.
- Mirroring of tools/prompts/resources on the per-session server, re-sync on
  `list_changed`, resource subscriptions (§4.6); claim-based filtering hooks (D40, D50 —
  pass-through in M1, but the data flow must be in place).
- Back-end-to-client requests for old clients (sampling, elicitation, roots) (§4.3).
- Lifecycle (§4.9): activity tracking, grace period (D27), DELETE, back-end exit ends the
  session (single route), connections stay open (D44), `OnSessionClose` exactly once.

### WP6 — Proxy core, new protocol (stateless)

Package: `proxy`

- Back ends per connection + client identity (D12, D27) via `ConnContext`/`ConnState`;
  started lazily by the first request that needs one; stopped when the connection closes.
- `server/discover` and list requests answered from the catalog cache (D26), filtered per
  response (D40).
- `subscriptions/listen` with graceful closure (D18), notifications from the back end.
- `OnCredentialUpdate` per `(connection, identity)` back end (§5).

### WP7 — HTTP front end

Package: `frontend/httpfront`

- Listener, TLS (default on), timeouts (D33), localhost-rebinding protection,
  `MaxRequestBodyBytes`.
- Dispatcher (§4.7.1): old/new routing by `MCP-Protocol-Version`, session-less old-protocol
  requests other than `initialize` → 400 (D19), body peek and restore.
- Token lifetime enforcement (§6.1): stream and session deadlines with `close_margin`, write
  guard on every `http.ResponseWriter`, pending requests cut with -31003 (D32), listen
  streams closed gracefully (D18), session deadline → 404 afterwards (D17).
- Version preference toward clients (D45) without insist detection.
- Per-route handlers: auth middleware (WP3), protected-resource metadata, SDK handlers.

### WP8 — Tests

Alongside each package:

- Unit tests per package; `mcp.NewInMemoryTransports` where transports are not under test.
- End-to-end: the go-sdk example server `everything` built as a stdio back end; SDK
  streamable client (old and new protocol); in-test JWT issuer and JWKS server
  (`httptest`); generated TLS certificates.
- Inspector contract tests: Allow/Modify/Deny/Terminate in all four directions,
  asynchronous `Terminate`, `OnSessionClose` exactly once, back-end crash.
- Token tests: expiry, `close_margin`, wrong audience/issuer/algorithm, key rotation and
  refresh.

### WP9 — Documentation

- `README.md`: build (`make vendor build`), configuration reference, start-up.
- Client requirement: `resource` parameter in all token requests, including refresh (D38).
- Deployment note on connection-bundling intermediaries (§7).
- Cache freshness for old back ends (`cache_ttl`, §4.8.4).
