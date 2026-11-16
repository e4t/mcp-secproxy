# MCP Security Proxy (`mcp-secproxy`) — Design Draft

Status: **design round 1 concluded (2026-10-30)** — no code yet. Outlook for round 2 in §11.
Module: `github.com/e4t/mcp-secproxy` (D36).
SDK baseline: `github.com/modelcontextprotocol/go-sdk`, analysed on `v1.8.0-45-g8dd5d6a` and
re-checked against `v1.8.0-87-g12e768b` and `v1.8.0-113-gc15e86b` (pinned, D35); protocol versions `2024-11-05` …
`2026-07-28`. Line references point into the `8dd5d6a` checkout and drift with SDK updates.

---

## 0. Terminology

| Term | Meaning |
|---|---|
| **Back end** | A configured MCP server: one file in `backends.d/`, identified by its `name`, with its namespace (D24, D25). |
| **Back-end instance** | A running process of a back end, bound to a session (old protocol) or to a connection + client identity (stateless clients), see §4.9. |
| **Member** | A back end listed in an aggregated route's `members` list. A back end can be a member of several aggregates and also have its own endpoint. |
| **Member instance** | The back-end instance of a member for one particular session or connection + client identity; at most one per member there. |
| **Old / new** | Protocol generation: *old* = ≤ `2025-11-25` (sessions, `initialize`), *new* = `2026-07-28` (stateless). For a member that supports both, old/new is the version used toward it (version preference, D45, §4.8.5). |
| **Principal** | The authenticated user or service: `(iss, sub)` from the token. |
| **Client identity** | Principal + `client_id`: `(iss, sub, client_id)`. The binding key for back-end instances (D27). Scopes and other claims are not part of it; they are input to the inspector. |

## 1. Goals and decisions so far

| # | Decision |
|---|----------|
| D1 | Proxy built on **typed SDK sessions**: front end is an `mcp.Server`, back end an `mcp.Client`, joined by forwarding middleware. |
| D2 | The **inspector API is SDK-independent** (neutral types), so plugins survive SDK changes or a later switch to a raw relay. |
| D3 | **One back-end stdio process per front-end session** — refined by D12/D27 (stateless clients: per connection + client identity) and D42 (aggregates: one member instance per member and session, started lazily). |
| D4 | Single back end now; **multiple back ends routed by HTTP path** must remain possible. A **namespaced aggregation** of several back ends behind one endpoint is kept as a **configurable route mode** (D23; defaults in D41). With path routing the proxy appears to clients as **independent MCP servers**, one MCP endpoint per path (own `initialize`/`server/discover`, serverInfo, capabilities, sessions, back-end processes; no name prefixing). Internally there is one listener, TLS configuration and inspector chain (`ConnInfo.Route`). |
| D5 | The inspector sees **all directions**: C→S requests, S→C responses, S→C requests, notifications in both directions. |
| D6 | HTTP front end: **TLS on** and **OAuth2 on** by default; each can be disabled for debugging. |
| D7 | Authorization: only **APIs** for token verification / key management now; implementation later — superseded for the first implementation by D53 (reference JWT/JWKS verifier). |
| D8 | Code lives in `./secproxy` as its own Go module, depending on the SDK via its normal module path. |
| D9 | ~~Deferred~~ → for single-back-end routes resolved by **end-to-end version negotiation** (D21); version *matching* is only kept for aggregated routes (D23). |
| D10 | **One `mcp.Server` instance per front session** — never shared between clients, to avoid leaking server-side state/resources. Its tool/prompt/resource set mirrors the session's back end (resolves G3, see §4.6). |
| D11 | Clients that negotiated **`2026-07-28` are served stateless/sessionless** (HTTP sessions are a transport artefact; stdio "sessions" are the process lifetime). Older versions are served stateful. Both on the same endpoint (resolves G8, see §4.7). |
| D12 | For stateless clients: **one back-end process per HTTP (TCP/TLS) connection** — as long as the client keeps the connection open it is treated as one *client-side* session. When the connection closes (client, network failure or idle timeout) the back end is terminated **immediately**, since stateless clients cannot reconnect/resume. Back-end processes are never shared between connections or client identities (D27); limitation: identical identities behind a bundling intermediary (§7). |
| D13 | Older-protocol clients: one back-end process per HTTP **session**; requests that resume an existing session (`Mcp-Session-Id`) reuse it, everything else gets a new process. |
| D14 | *(With D21 this case cannot arise on single-back-end routes; it remains relevant for aggregated routes, D23.)* Stateless front request + possibly stateful back end: **`roots`, `sampling`, `elicitation` are not advertised** to the back end. Exception: elicitation via opt-in cancel and replay for tools that are safe to repeat (D47, §4.7.4). |
| D15 | **Every token is validated individually**, and nothing is ever sent on a stream whose token has expired (§6.1). |
| D16 | Long-running requests and SSE/listen streams cannot be refreshed: they are **closed right before their own token expires**, final messages are sent while the token is still valid, and pending back-end calls are **cancelled**. |
| D17 | Older-protocol sessions: a request with a **refreshed token updates the session lifetime**; without refresh in time the session is terminated, the back end is closed, and further requests get **404**. |
| D18 | Listen streams are ended with the spec's **graceful closure** (`resultType: "complete"`) before the token expires. |
| D19 | Where the proxy **issues sessions to old clients** (single-back-end routes; aggregated routes with at least one old member, D42), a protocol ≤ `2025-11-25` request without an existing session: **only `initialize` is accepted**; any other request, notification, `ping` or GET is rejected at the HTTP level before a session or back-end process is created, with **HTTP 400** (§4.7.1, G12). |
| D20 | **Each route/path is a separate OAuth 2.0 protected resource**: own RFC 9728 metadata at `/.well-known/oauth-protected-resource/<path>`, own resource identifier (the route's canonical URI), and tokens must contain that resource in their audience (RFC 8707). A token for one path is rejected with 401 on another (§6). |
| D21 | **End-to-end protocol version negotiation** on single-back-end routes: the proxy is *not* in the version-matching business. Both legs always use the same version; the versions offered to the client are the intersection of (SDK-supported) ∩ (proxy-allowed, D22) ∩ (back-end-supported). If client and back end cannot agree, they cannot talk (§4.8). Within the offered set, the preference of D45 decides. |
| D22 | The proxy **filters out protocol versions it does not understand itself** (configured allow-list, also bounded by the SDK), independent of what client and back end support. |
| D23 | **Aggregated route mode** (namespaced tools/prompts/resources of several back ends behind one endpoint) is a configurable option; for this mode the concept of **version matching** between the client-facing version and differing back-end versions is kept alive. Defaults: see D41; version preference and mixing rules: D45 (§4.8.5). |
| D24 | **One YAML configuration file per back-end MCP server** (deployment unit), in a configuration directory; a separate main file holds global settings (listen, TLS, auth issuer/keys, inspector, aggregated routes). `SIGHUP` reloads the directory (§7). |
| D25 | Each back end has a **namespace** that is used both as its **path segment** (`/mcp/<namespace>`) and as its **tool/prompt prefix** in aggregated routes. Set in the back end's config file; **default: the MCP server name** (`serverInfo.name` from the probe). |
| D26 | **All back ends are probed at start-up** (versions *and* catalog: tools, prompts, resources, resource templates); results are cached per back end. Lazy probing for expensive back ends is a possible later per-back-end option (§4.8.2). The cache is **invalidated and the back end re-probed** when a `*/list_changed` notification from that back end is seen, and optionally when a configured **cache lifetime** expires. Stateless list requests and `server/discover` are **answered from the cache** (§4.8.2a). |
| D27 | **Back ends are bound to the client identity** of the token: key `(iss, sub, client_id)`. Scopes and other claims are *not* part of the key; changes to them are reported to the inspector, which decides whether the session must be closed (`OnCredentialUpdate`, §5). Each distinct key gets its own back-end process — per connection for stateless clients, per session for stateful ones. Lifecycle (§4.9): stateless → stopped when the connection closes; stateful → stopped **immediately on DELETE**, otherwise kept for a **grace period (default 5 min)** while the session or an SSE stream may still be resumed; a request carrying the session's `Mcp-Session-Id` cancels the timer. |
| D28 | **`serverInfo` and `instructions`**: on single-back-end (separate endpoint) routes they are **passed through** from the back end (subject to D50). On aggregated routes they are **aggregated from the catalog cache**, and tool names in the aggregated `instructions` are **prefixed with the member's namespace** where they appear as whole-word matches inside backquotes (§4.8.3). |
| D29 | **The inspector does payload filtering only.** It does not see HTTP headers or other transport details. It receives the authorization data the transport derives from the token (user identity, scopes, custom claims via `authz.Info`), the route, and the client's self-reported `clientInfo`. Transport-level filtering (e.g. on headers), if needed, is done in the transport layer (`frontend.TransportFilter`). This replaces the original requirement that the inspector sees HTTP headers ("what client is used" now comes from the token's `client_id` and `clientInfo`). |
| D30 | **Custom (non-standard) MCP methods are ignored for now**: not proxied, rejected by the SDK as unknown methods. They may be brought back later (G2). |
| D31 | **Proxy error codes** are application-defined JSON-RPC codes **outside the reserved range** -32768…-32000 (which JSON-RPC and MCP use, e.g. -32002, -32020…-32022, -32042): **-31001** denied by inspector, **-31002** session terminated, **-31003** authorization expired, **-31004** session closing (D43). Each comes with a descriptive message; the inspector supplies message and optional `data` (§5). |
| D32 | **Token deadline handling**: `close_margin` defaults to **5 s** and must be much smaller than the token lifetime. Pending requests cut at their token deadline **always** receive a final error response (-31003) with a descriptive message pointing to authorization expiry. Tokens with no more than `close_margin` remaining lifetime are rejected up front with 401; token lifetimes below 10× `close_margin` are logged as a warning (§6.1). |
| D33 | **Connection timeouts**: idle timeout **120 s** (above common client idle timeouts such as Go's 90 s, so clients close first and no POST is lost to a close race); read-header 10 s, read 30 s, **no write timeout** (it would cut SSE/listen streams), TCP keepalive 30 s/10 s/3 probes, SSE keep-alive 30 s. Reasoning in §7.1. |
| D34 | **Back-end process hardening is deferred** to a later design round, after the Unix-socket transport (§11). For now back ends are started with a **simple exec**. Candidate approach for later: transient systemd units via `systemd-run`, ephemeral users with group memberships, SELinux attributes. Process launching stays behind a `Launcher` abstraction so hardening can be added later (§3.2). |
| D35 | **go-sdk pinned to post-1.8.0 commit `c15e86b`** (`v1.8.1-0.20261028162945-c15e86b5ab7e`), because `v1.8.0`, the latest release, lacks features the design uses (e.g. `StreamKeepAlive`, `CommandTransport.MaxLineLength`). Switch to the next release (expected 1.9.0) once published (§8). |
| D36 | **Module path `github.com/e4t/mcp-secproxy`**; the project is renamed from `secproxy` to `mcp-secproxy`. The path may later move away from the personal account, which would require updating all import paths, including those of inspector plugins. |
| D37 | **Aggregation naming scheme**: separator `.` for tools, prompts and resources (`fs.read_file`). Namespaces must not contain `.`. Resources get only their `name` prefixed; **URIs stay unchanged** and must be unique across members (checked when caching, with a warning). URI rewriting via a resource map is a possible later extension (§4.8.3). |
| D38 | A missing `resource` parameter on token refresh (e.g. in go-sdk clients) is a **client-side issue** and needs no proxy change. The **user documentation must state** that every client must send `resource` (the route's canonical URI) in all token requests, including refreshes (§6). |
| D39 | **Conflicting resource URIs** on aggregated routes are routed to the **first match** in the merged list (built in `members` order). This is arbitrary but documented and warned about; a mitigation is provided only if it is reported as a problem (§4.8.3). |
| D40 | **Claim-based filtering by the inspector**: every message is inspected per back end with original names *before* aggregation (lists per member, indirect references resolved first); the cache holds unfiltered data and filtering is applied per response; **pagination happens after inspection**; accepted claim changes trigger `list_changed` if visibility changes (§5). |
| D41 | **Default exposure**: a back end gets its own endpoint at `/mcp/<namespace>` unless its config sets `expose.path: false`. **Aggregation is opt-in**: aggregated routes exist only where configured under `aggregates:`; there is no implicit aggregate of all back ends (conflicting resource URIs are resolved arbitrarily, D39). |
| D42 | **Sessions per version combination** (§4.8.4): single-back-end routes only see new→new (stateless) and old→old (**always a session**; every request that starts a back-end process creates one). On aggregated routes: old→new **never creates a session** (instance reused per connection + client identity); new→old is avoided where possible, otherwise the member instance is bound to **connection + client identity** like a new back end. On aggregated routes one client session is shared by all members; member instances are started lazily on first use and live until the session ends; back ends never share state or instances. No elicitation without a session. |
| D43 | **A member instance dying ends its session via a drain phase** (old clients, aggregated routes): pending requests of that member fail with -31004, lists become empty with `list_changed`, other pending requests finish, new requests get -31004, and the session closes once idle (404 afterwards). No restart of the member inside the session. Without a session (new clients) the instance just restarts on the next request. Connections are not closed (§4.8.4). |
| D44 | **A back end ending never closes the client connection.** Connections are not bound to routes and may carry other routes', aggregates' and (behind intermediaries) other identities' traffic. The proxy ends only the affected session(s) and their streams (404 afterwards); connections are closed only for connection-level reasons (idle timeout, protocol errors) (§4.9). |
| D45 | **Version preference**: allowed versions `2025-11-25` and `2026-07-28` (older rejected); preferred version configurable, **default `2025-11-25`**. Both sides are steered to the preferred version; the other is used only toward a side that insists. Back ends: known from probing. Clients: the non-preferred version is not offered; a client is considered insisting if it retries the rejected version within a window (remembered per client identity + `clientInfo.name`). Single-back-end routes: no mix (D21). Aggregated routes: a mix only where client and member insist on different versions (§4.8.5). |
| D46 | **Tasks extension not supported**: the pinned SDK does not implement `io.modelcontextprotocol/tasks`, and its methods are custom methods (D30). The capability is removed from back-end capabilities before they reach the client (§8). |
| D47 | **Elicitation from old back ends to stateless clients by cancel and replay** (aggregated new → old only; opt-in): the proxy cancels the back-end call, returns an input-required result with an encrypted, authenticated `requestState`, and on the client's repeat replays the call and answers the elicitation from the stored responses. Only for tools marked `readOnlyHint`/`idempotentHint` or explicitly enabled; otherwise elicitation stays unsupported (D14) (§4.7.4). |
| D48 | **Start-up safety net**: the proxy refuses to start if TLS or auth is disabled and the listen address is not a loopback address (§7). |
| D49 | **`requestState` keys** are random 256-bit keys held only in memory (no persistence, no replication). Each key signs for `L − E` and verifies until `L` old (`E` = max token validity, default 15 min; `L` = key lifetime, default 1 h; `L ≥ 2E`). Tokens are bound to client identity and a claims fingerprint; a different identity is rejected, anything else unverifiable (restart, expiry, changed claims) leads to a fresh round (§4.7.4). |
| D50 | **`serverInfo`, `instructions` and descriptions follow claim-based filtering.** `serverInfo.description` is inspectable (aggregates list only members with visible entries). `instructions`: per-back-end configuration (`passthrough` default, `replace`, `append`, `drop`), an opt-in mechanical filter removing paragraphs that name hidden tools/prompts in backquotes, and the inspector with the client's visible catalog as final say. Tool/prompt descriptions: same mechanical filter (opt-in) and inspector (§5). |
| D51 | **YAML library: `go.yaml.in/yaml/v3`** (maintained continuation of `gopkg.in/yaml.v3`). |
| D52 | **Repository/top-level directory `mcp-secproxy`; license MIT, copyright holder SUSE LLC** (`LICENSE`, SPDX headers). |
| D53 | **Reference token verifier**: real JWT access-token (RFC 9068) implementation of `authz.TokenVerifier` with a JWKS-backed `KeyProvider` (`go-jose/v4`), algorithm allow-list, `iss`/`aud`/time checks (§9a). |
| D54 | **Inspectors are compiled in**; M1 ships a **pass-through** inspector. A policy-driven inspector using the **Open Policy Agent** follows later (§9a). |
| D55 | **Milestones**: M1 single-back-end routes with full core (HTTP/TLS/auth, dispatcher, lifecycle, probing/cache, versions, token deadlines, pass-through inspector); M2 aggregated routes; M3 cancel and replay, insist detection, metrics (§9a). |
| D56 | **Token form**: access tokens must be signed JWTs (opaque tokens are not supported). The `typ` header may be `at+jwt`, `application/at+jwt`, `JWT` or absent; other types are rejected. Protection against token confusion (RFC 8725) relies on the exact audience check (route resource), issuer, `exp`/`sub` and the algorithm allow-list; accepting a missing `typ` adds no risk beyond the generic `JWT`. A `client_id`/`azp` claim is **not required**; without it the client identity is `(iss, sub)` only (§6). |
| D57 | **Stateless clients see the catalog, not per-instance state**: lists and listen-stream change notifications for 2026-07-28 clients follow the catalog cache (SEP-2567, D26). Changes a back end makes for one instance only (e.g. tools added by a call) are not visible to stateless clients; back ends whose lists change without `list_changed` need `cache_ttl` (§4.7.2). |
| D58 | **Lists in aggregated sessions** (old-protocol clients) come from the members' cached catalogs; once a running member instance reports `list_changed`, that member's list is taken live from the instance. Members that are not running are not started for a list. |
| D59 | **No request-ID mapping on aggregated routes**: the proxy terminates JSON-RPC on both sides, and the SDK assigns IDs per connection. **Progress tokens of member-to-client requests are mapped** to session-unique tokens and back, since two members could choose the same token. |
| D60 | **Aggregate `serverInfo`**: `name` = aggregate name, `version` = proxy version; `title` and `description` configurable per aggregate; default description = members with visible entries as `<namespace>: <name> <version>`. Old-only clients on an aggregate whose members all speak only 2026-07-28 cannot connect before M3 (insist detection). |
| D61 | **Visibility via synthetic inspection** (D50): to know what a client can see before it has requested any list (`VisibleCatalog`, `filter_hidden_mentions`, aggregate member list), the proxy runs the cached lists through the inspector as **synthetic list responses** (`Message.Synthetic = true`), memoized per back end, catalog and token. Each member's instructions section on aggregated routes is likewise inspected as a synthetic `initialize` (old clients) or `server/discover` (new clients) result of that member. Verdicts apply as for real messages; a denied list counts as empty, a denied section is dropped. |
| D62 | **Old-protocol clients are accepted directly** (refines D45): an `initialize` is served at once, also when 2026-07-28 is preferred, since it comes almost always from an old-only client or a dual client that already fell back; insist detection applies only to 2026-07-28 clients when 2025-11-25 is preferred. On aggregated routes without a 2025-11-25 member, old clients are served **without a session** (old → new, §4.8.4). The insist tracker is capped (`insist_detection.max_entries`, default 10000, oldest evicted). |
| D63 | **Metrics**: Prometheus text exposition, written by the proxy (no dependency), on a **separate optional listener** (`metrics.listen`, off by default). Optional TLS (certificate defaults to the main listener's) and authorization by **client certificate (mTLS) and/or JWT bearer token** (existing verifier, own resource and scopes); either one suffices. Off loopback, TLS and at least one method are required (as D48). No per-client labels. |
| D64 | **Elicitation modes in cancel and replay** (D47): form mode always; URL mode only if enabled per back end (`elicitation_replay.url_mode`). In URL mode the client's repeat counts as completion and the member's `notifications/elicitation/complete` is dropped. |
| D65 | **Claim changes reach listen streams on other connections** (§5 point 6): a stateless client's listen stream usually has a connection — and binding — of its own. When a binding accepts a newer token (later expiry), the other bindings of the same client identity with open listen streams are offered it; each decides with its own `OnCredentialUpdate` (Allow → adopt and re-sync, Deny → keep the old token, Terminate → close). Mirrors and listen streams hold the catalog visible to the client, so the SDK announces exactly the changes in visibility. |
| D66 | **Details of M3** (refining D45, D47): insist detection extends the remember period with every request of an insisting client. Cancel and replay applies only while a single call is in flight on the member instance (an old member does not say which call an elicitation belongs to; otherwise rejected as D14), only if the client announced elicitation, and only where some tool of the member is eligible (the member's instances then announce elicitation). Replayed elicitations are matched on the member's original parameters without the URL-mode `elicitationId`; stored answers are shown to the inspector at every use. |

Further terms (see also §0): *client* = the MCP client connecting to the proxy; *front session* =
`*mcp.ServerSession` facing the client; *back session* = `*mcp.ClientSession` facing a back-end
instance.

---

## 2. Feasibility: requirements vs. SDK mechanisms

| Requirement | SDK mechanism | Verdict |
|---|---|---|
| HTTP server transport | `mcp.NewStreamableHTTPHandler(getServer, opts)` (`mcp/streamable.go:286`) is an `http.Handler` | ✅ |
| TLS by default | Handler is mounted in our own `http.Server` → `ListenAndServeTLS` / `tls.Config` | ✅ (ours) |
| Custom server transport later | `mcp.Transport` / `mcp.Connection` are exported (`mcp/transport.go:52-96`); `Server.Connect(ctx, t, nil)` accepts any transport (see `examples/server/custom-transport`) | ✅ |
| Stdio client side | `mcp.CommandTransport{Command: exec.Cmd}` (`mcp/cmd.go:20`) | ✅ |
| Inspect / modify / deny payloads | `Server.AddReceivingMiddleware`, `Client.AddReceivingMiddleware` (`mcp/server.go:1922`, `mcp/client.go:1167`); `type Middleware func(MethodHandler) MethodHandler` (`mcp/shared.go:130`). Middleware sees `(method, Request)` with typed params, can rewrite params, inspect/rewrite the result returned by `next`, or return an error. | ✅ |
| OAuth2, own token verification | `auth.RequireBearerToken(verifier auth.TokenVerifier, opts)` (`auth/auth.go`); verifier is our function → we own verification and key management. Result `auth.TokenInfo{Scopes, Expiration, UserID, Extra map[string]any}`. RFC 9728 metadata via `auth.ProtectedResourceMetadataHandler`. | ✅ |
| Auth details visible to inspector | `RequestExtra.TokenInfo` on every server-side request (`mcp/shared.go:663`) | ✅ |
| Client/authorization details for the inspector | `RequestExtra.TokenInfo` on every server-side request; client identity from token claims (`client_id`) plus self-reported `clientInfo`. HTTP headers (`RequestExtra.Header`) stay at the transport level (D29) | ✅ |
| Inspector controls connection lifetime | `ServerSession.Close()` (`mcp/server.go:2210`), `ClientSession.Close()`, `ServerSession.Wait()`; idle handling by the proxy (§4.9; the SDK's `SessionTimeout` only counts POSTs) | ✅ |

### 2.1 Limitations / gaps found

| ID | Gap | Impact | Proposed handling |
|---|---|---|---|
| G1 | Typed param/result structs have no catch-all for unknown JSON fields (only `_meta` is preserved). | Vendor extensions outside `_meta` are silently dropped in transit. | Accept for now; document. Inspector gets `Raw` only as re-marshalled typed value. |
| G2 | Requests for unregistered methods are rejected **before** middleware (`checkRequest`, `mcp/shared.go`). Custom methods can be registered only for **C→S** (`AddReceivingCustomMethod`, `mcp/server.go:2360`; `AddSendingCustomMethod`/`CallCustomMethod`, `mcp/client.go:1725`). There is no S→C custom method or custom notification support. | Unknown/custom methods are not proxied unless explicitly configured. | **Decided (D30):** custom methods are ignored for now — they are not registered, so the SDK rejects them (`method not found`). May be brought back later (C→S via `AddReceivingCustomMethod` with a configured allow-list). |
| G3 | **No public generic "send notification" API** on `ServerSession`/`ClientSession`. Public senders exist only for some: `ServerSession.Log`, `NotifyProgress`, `NotifyElicitationComplete`, `Server.ResourceUpdated` (server-wide, subscription based); `ClientSession.NotifyProgress`; `Client.AddRoots/RemoveRoots` (emit `roots/list_changed`). `tools\|prompts\|resources/list_changed` are only emitted server-wide by `Server.AddTool/RemoveTools` etc. | Forwarding back-end `*/list_changed` to exactly one front session is not directly possible. | **Decided (D10):** per-session `mcp.Server` instance mirroring the back end; the SDK emits `list_changed` / `resources/updated` itself when the mirror is synced. `roots/list_changed` (C→S) via `Client.AddRoots/RemoveRoots` on the per-session back `mcp.Client`. |
| G4 | Front-end capabilities are computed by the proxy's `mcp.Server` (`Server.capabilities()`, `mcp/server.go:660`), not the back end's. | Client would see wrong capabilities. | Middleware rewrites `InitializeResult` (and `server/discover` result) after `next`, copying the back end's capabilities/serverInfo/instructions. |
| G5 | Back-end `mcp.Client` advertises client capabilities (sampling, elicitation, roots) based on its own options. | Back end would see wrong client capabilities. | Back session is created *after* the front `initialize` arrives; `ClientOptions.Capabilities` set from the front client's `InitializeParams.Capabilities`. |
| G6 | `getServer(*http.Request)` is invoked for every request that creates a session (stateful) and for every stateless request. (Up to `8dd5d6a` it was called on *every* request and twice for session-creating ones; since `75b83b6`, included in the pinned version, it is called once per such request, and requests to an existing session use that session's server.) | Must be cheap; must not spawn processes. | Back ends are started by the dispatcher/core before `getServer` (old protocol, §4.1) or on the first request needing one (stateless, §4.7.2), never inside `getServer`. |
| G7 | No public per-session close hook (`ServerSessionOptions.onClose` is unexported). | Need to notice front-session termination. | Goroutine per session: `ss.Wait()` → tear down back end, call `OnSessionClose`. |
| G8 | Protocol `2026-07-28` is **sessionless** (no `initialize`, per-request `_meta` protocol version, `server/discover`; `mcp/server.go:2004ff`). | "One process per session" (D3) has no natural session boundary for new-protocol clients, esp. with `Stateless: true`. | **Decided (D11–D13):** new-protocol traffic is stateless with one back end per HTTP connection. See §4.7. |
| G9 | `StreamableHTTPOptions.Stateless` is per handler, not per request. A new-protocol client hitting a *stateful* handler without `Mcp-Session-Id` creates a fresh retained session per request (`serveStatefulPOST`, `streamable.go:689ff`) that lives until `SessionTimeout`. (Newer SDKs, incl. the pinned one, reject 2026-07-28 requests on a non-stateless handler; the dispatcher is still needed to choose the handler.) | Resource exhaustion; wrong semantics. | Version dispatcher in front of two handlers per route (§4.7). |
| G10 | Stateless servers cannot send S→C requests. In `2026-07-28` these are replaced by multi-round-trip results (`inputRequests` + `requestState`, SEP-2322). The SDK bridges only *new handler → old client* (`serverMultiRoundTripMiddleware`, `mcp/mrtr.go:115`), not *old back end → new client*. | A pre-2026 stdio back end sending `elicitation/create`/`sampling/createMessage`/`roots/list` during a call cannot reach a stateless client. | **Decided (D14):** don't advertise these capabilities to the back end; elicitation via opt-in cancel and replay (D47, §4.7.4). |
| G11 | `Server.AddTool` **panics** on malformed input/output schemas (`mcp/server.go:318`). | A buggy or malicious back end could crash the proxy via `tools/list`. | Validate every mirrored tool before `AddTool`; reject/skip invalid ones (and report to the inspector). |
| G12 | Requests before `initialize` (protocol ≤ 2025-11-25, no `Mcp-Session-Id`). Verified behaviour: **GET** → 400 without session ID, 404 for unknown/closed session, 403 on user mismatch (`serveStatefulGET`, `streamable.go:647`; `lookupSession`, :627); stateless GET → 405. **POST** of a non-`initialize` call → a new session is created, the legacy init gate (`ServerSession.handle`, `mcp/server.go:~2063`) answers with a **JSON-RPC error inside HTTP 200** (code 0 up to `v1.8.0`; **-32600 Invalid Request** since `b5d319b`, included in the pinned version, slated for 1.9.0), then the uninitialized session is closed (#578). **`ping` is answered and notifications are accepted** (`checkInitialized`, `mcp/server.go:1650`, is a no-op TODO). Stateless mode **synthesizes** initialize state for old-protocol requests (`ephemeralConnectOpts`, :523). | A client could reach the proxy (and, with a naive design, spawn a back end) without initialization; rejection is not at the HTTP level. | Enforced by the proxy's dispatcher (D19, §4.7.1). |

Conclusion: **the SDK is usable and covers all requirements**. G3, G8, G10 and G12 are resolved by D10–D14 and D19;
G9–G11 are handled in the proxy; G1/G2 are accepted limitations of the typed approach.

---

## 3. Architecture

```
                   ┌──────────────────────────── secproxy ─────────────────────────────┐
 MCP client        │                                                                   │
  (HTTPS) ───────► │ httpfrontend                                                      │
                   │  TLS ─► rebinding/CORS ─► OAuth2 (authz) ─► path router           │
                   │                                         │                         │
                   │                                         ▼                         │
                   │                     mcp.StreamableHTTPHandler (per route)         │
 custom transport  │                                         │                         │
  (later) ───────► │ customfrontend ─► mcp.Transport ────────┤                         │
                   │                                         ▼                         │
                   │                 front mcp.Server  ──receiving middleware──┐       │
                   │                   ▲   (proxy core)                         │       │
                   │                   │ S→C requests/notifications             ▼       │
                   │             ┌─────┴────────── Inspector (pluggable) ──────────┐   │
                   │             │  OnSessionOpen / Inspect / OnSessionClose        │   │
                   │             └─────┬───────────────────────────────────────────┘   │
                   │                   │                                    │           │
                   │                   │ back mcp.Client ◄─receiving mw─────┘           │
                   │                   ▼    (per session / connection+identity)         │
                   │              backend.Stdio ─► mcp.CommandTransport                 │
                   └───────────────────────────────┬───────────────────────────────────┘
                                                   │ stdin/stdout
                                                   ▼
                                          MCP server process
```

### 3.1 Package layout (`./secproxy`)

| Package | Responsibility |
|---|---|
| `cmd/secproxy` | Configuration loading, flags, wiring, signal handling. |
| `frontend` | `Frontend` interface + `ConnInfo`; common session acceptor. |
| `frontend/httpfront` | Streamable HTTP, TLS, OAuth2 middleware, protected-resource metadata endpoint, path → route mapping. |
| `frontend/custom` | Placeholder for the later custom transport (produces `mcp.Transport` + `ConnInfo`). |
| `proxy` | Core: front `mcp.Server` per route, forwarding middleware (both directions), per-session state, capability mirroring, lifetime management. The only package that touches SDK request/result types besides the adapters. |
| `backend` | `Backend`, `BackendSession`, `Router` interfaces; `backend/stdio` implementation over `mcp.CommandTransport`. |
| `inspect` | Neutral inspector API; `PassThrough`, `Chain` (ordered composition), `Logging` (debug). |
| `authz` | Token verification and key-management APIs; adapter to `auth.TokenVerifier`. |

### 3.2 Key interfaces (sketch)

```go
// package frontend

// ConnInfo is transport-level information about a connecting client. It is
// used by the transport layer and the core (routing, lifecycle, logging); it
// is NOT exposed to the inspector (D29). For HTTP it is derived from the
// request; custom transports fill in what they have.
type ConnInfo struct {
    Transport  string            // "http", "custom:<name>"
    RemoteAddr string
    TLS        *tls.ConnectionState
    Headers    http.Header       // headers of the request that created the session
    Route      string            // backend route name (path-based routing)
    Attributes map[string]any    // transport-specific extras
}

// TransportFilter is an optional transport-level hook (D29), e.g. for header
// based policies. For HTTP it is applied as http.Handler middleware before the
// MCP handler; custom transports provide their own equivalent.
type TransportFilter func(http.Handler) http.Handler

type Frontend interface {
    // Serve runs until ctx is done. It hands every new logical connection to
    // the proxy core.
    Serve(ctx context.Context, acceptor SessionAcceptor) error
}

// SessionAcceptor is implemented by the proxy core. HTTP front ends instead
// obtain an http.Handler per route from the core (StreamableHTTPHandler);
// custom transports call Accept directly.
type SessionAcceptor interface {
    Accept(ctx context.Context, t mcp.Transport, ci ConnInfo) error
    HTTPHandler(route string) http.Handler
}
```

```go
// package backend

// SessionInfo is what the proxy core knows about the session or stateless
// client a back-end instance serves; the core keeps it with the instance and
// derives the OpenOptions from it.
type SessionInfo struct {
    SessionID       string           // stateful sessions; empty for stateless instances
    ConnID          string           // stateless instances: connection (with Identity, D27)
    Identity        authz.Identity   // (iss, sub, client_id), §0
    Route           string
    Member          string           // aggregated routes: member name
    ProtocolVersion string           // version to use toward the back end (D21/D45)
    Auth            *authz.Info
    ClientInfo      ClientInfo       // self-reported name/version
    ClientCaps      json.RawMessage  // client capabilities to mirror (G5), reduced per D14/D42
}

// Backend is a configured back end; Open starts one back-end instance
// (process + MCP client session). When and for whom is decided by the core
// (§4.9). Probe implements §4.8.2.
type Backend struct{ /* config, launcher, logger, event hook */ }

func (b *Backend) Open(ctx context.Context, opts OpenOptions) (*Instance, error)
func (b *Backend) Probe(ctx context.Context, allowed []string) (*ProbeResult, error)

type OpenOptions struct {
    ProtocolVersion     string              // D21/D45
    ClientInfo          *mcp.Implementation // reported to the back end
    ClientOptions       *mcp.ClientOptions  // handlers, announced capabilities (core)
    ReceivingMiddleware []mcp.Middleware    // forwarding of back-end-to-client traffic
    SendingMiddleware   []mcp.Middleware
}

// Instance: Session() *mcp.ClientSession, InitializeResult(), ProtocolVersion(),
// Done() <-chan struct{} (process exited), Close() (stdin closed, SIGTERM after
// terminate_after, then SIGKILL; waits for exit).

// Router maps a request path to a route (D4). A single-back-end route has one
// member; an aggregated route has several, and Resolve picks the member for a
// message (de-namespacing tool/prompt names, URI lookup, D37/D39/D40).
type Router interface {
    Route(r *http.Request) (*Route, bool)
}

type Route struct {
    Name    string
    Members []Backend
    Resolve func(method string, params json.RawMessage) (member Backend, original json.RawMessage, err error)
}
```

`backend/stdio` configuration: command, args, working directory (`workdir`), environment
(explicit allow-list, no inheritance by default), `terminate_after` (`TerminateDuration`),
`max_line_length` (`MaxLineLength`), optional stderr capture to the proxy log (`stderr`).

Process launching is behind a small `Launcher` abstraction (`func(ctx, spec) (*exec.Cmd, error)`)
so that hardening can be added without touching the proxy core: `mcp.CommandTransport` only needs
an `*exec.Cmd` with stdin/stdout, which may equally be a direct exec or a wrapper such as
`systemd-run`. The hardening design itself is deferred (D34).

---

## 4. Message flows

All inspector calls go through one function in `proxy` that converts SDK values to
`inspect.Message`, applies the `Verdict`, and converts back (§5).

### 4.1 Session establishment (protocol ≤ 2025-11-25)

1. HTTP request passes TLS, rebinding protection, OAuth2 (`RequireBearerToken` with our
   verifier) → `TokenInfo` in request context.
2. The dispatcher (§4.7.1) peeks at the session-less `initialize` (D19) and the core:
   1. allocates the session ID and builds the `SessionContext` (`authz.Info`, route, `clientInfo`,
      requested version `V`);
   2. calls `Inspector.OnSessionOpen` — a rejection is answered before any session or back end
      exists (HTTP 403 with a JSON-RPC error body, code -31001);
   3. calls `Inspector.Inspect` on the `initialize` request (C→S); a modified request is what the
      back end gets;
   4. `Backend.Open` with `ProtocolVersion = V` (after D45 preference) → spawn process, back
      `mcp.Client` with the client's (reduced, D14) capabilities (G5); `Client.Connect` performs the
      back-end `initialize`, which answers `V′`.
3. `getServer` creates the per-session `mcp.Server` with `SupportedProtocolVersions = [V′]`, the
   back end's capabilities, `serverInfo` and `instructions` (passed through subject to D50), and
   `GetSessionID` returning the pre-allocated ID (§4.8.1). On aggregated routes no back end is
   started here; member instances start lazily (D42).
4. The SDK answers the client's `initialize` with `V′`; `Inspector.Inspect` sees the result
   (S→C response).
5. Watcher: `select { ss.Wait(); backend.Done(); ctx.Done() }` → teardown (§4.5).
6. `notifications/initialized` is handled by the SDK on both legs independently.

### 4.2 C→S request (e.g. `tools/call`, `resources/read`, `prompts/get`, `completion/complete`)

```
front mw ─► Inspect(req, C→S) ─┬─ Deny      → return JSON-RPC error (code/message from verdict)
                               ├─ Terminate → return error, close session
                               └─ Allow/Modify
                                   ▼
                     back ClientSession.<TypedCall>(ctx, params)
                                   ▼
                     Inspect(result, S→C response) ─► Allow/Modify/Deny/Terminate ─► return
```

Methods handled by the front SDK itself rather than forwarded: `initialize`,
`notifications/initialized`, `ping` (answered locally; optional forward-ping for liveness).
`logging/setLevel`, `resources/subscribe|unsubscribe` and list methods are forwarded.
Client cancellation (`notifications/cancelled`) cancels the handler `ctx`, which the SDK
propagates to the back-end call automatically.

### 4.3 S→C request (`sampling/createMessage`, `elicitation/create`, `roots/list`)

Back `mcp.Client` receiving middleware intercepts these methods (rather than per-feature
`ClientOptions` handlers, so that one code path covers all of them):

```
back mw ─► Inspect(req, S→C) ─► front ServerSession.CreateMessage / Elicit / ListRoots
        ◄─ Inspect(result, C→S response) ◄─┘
```

The `SessionContext` used here carries the latest accepted credential of the session (no HTTP
request exists for S→C traffic).

### 4.4 Notifications

| Direction | Notification | Forwarding mechanism |
|---|---|---|
| S→C | `notifications/message` (logging) | `ServerSession.Log` |
| S→C | `notifications/progress` | `ServerSession.NotifyProgress` (progress token mapped 1:1) |
| S→C | `notifications/elicitation/complete` | `ServerSession.NotifyElicitationComplete` |
| S→C | `notifications/resources/updated` | `Server.ResourceUpdated` on the per-session server (D10) |
| S→C | `notifications/{tools,prompts,resources}/list_changed` | re-sync the per-session mirror; SDK emits the notification (§4.6) |
| C→S | `notifications/progress` | `ClientSession.NotifyProgress` |
| C→S | `notifications/roots/list_changed` | front `ListRoots`, then `Client.AddRoots/RemoveRoots` on the per-session back client |
| C→S / S→C | `notifications/cancelled` | implicit via context cancellation |

Each notification passes `Inspector.Inspect` (kind `Notification`); `Deny` drops it,
`Modify` rewrites it, `Terminate` closes the session.

### 4.5 Session termination

Triggers: HTTP DELETE / grace period expired (§4.9); back-end process exits (on aggregated routes a
member instance exiting first drains the session, D43); `Verdict.Terminate`;
`SessionContext.Terminate(reason)` called asynchronously by the inspector; proxy shutdown. In
every case the core closes **both** sessions (front `ServerSession.Close`,
`BackendSession.Close` → stdin closed, SIGTERM after `TerminateDuration`) and calls
`Inspector.OnSessionClose(reason)` exactly once.

### 4.6 Per-session server instance and mirroring (D10)

- With the pinned SDK (`75b83b6`), `getServer(r)` is called exactly once for a request without
  `Mcp-Session-Id` (which, after the D19 dispatcher, is always an `initialize`); requests to an
  existing session use that session's own server and do not call `getServer`. So `getServer`
  simply creates the new per-session `*mcp.Server` (populated as described in §4.8.1). No
  memoisation is needed. (On SDKs before `75b83b6`, `getServer` was called on every request and
  twice for session-creating ones; it would then have to look up existing sessions and memoise
  per request.)
- On `initialize` (after the back end is connected) the core lists the back end's tools, prompts,
  resources and resource templates (all pages) and registers them on the session's server with
  forwarding handlers (`Server.AddTool/AddPrompt/AddResource/AddResourceTemplate`). Tool schemas are
  validated first (G11). Each mirrored entry passes through the inspector (it may hide/rewrite
  entries — e.g. deny-listing a tool removes it from the mirror).
- The forwarding handlers call the back session; the receiving middleware still sees every request,
  so inspection is unchanged.
- Back-end `*/list_changed` → re-list → diff → `Add*/Remove*` on the session's server → the SDK sends
  `list_changed` to exactly this client. `resources/updated` → `Server.ResourceUpdated`, with
  `ServerOptions.SubscribeHandler/UnsubscribeHandler` forwarding (un)subscribe to the back end.
- Capabilities (G4) are set via `ServerOptions.Capabilities` when the per-session server is
  created — the back end is already connected at that point (§4.1); no rewrite of the
  `InitializeResult` is needed.
- The per-session server and its back end are discarded together on teardown (§4.5).

### 4.7 Stateless operation for `2026-07-28` clients (D11, D12)

#### 4.7.1 Dispatch

```
             ┌─ MCP-Protocol-Version >= 2026-07-28 ───────► StreamableHTTPHandler{Stateless: true}
             │                                                (getServer: fresh per-request server)
request ─► dispatcher
             ├─ absent / older, proxy issues sessions ───► StreamableHTTPHandler{Stateless: false}
             │   (single-back-end routes; aggregates      (per-session server, §4.6)
             │    with an old member, D42)
             └─ absent / older, aggregate with only ─────► StreamableHTTPHandler{Stateless: true}
                 new members (D42): no session             (initialize answered without
                                                            Mcp-Session-Id; GET → 405)
```

The dispatcher sits after TLS/auth and before the SDK handlers (G9). The front servers'
`SupportedProtocolVersions` are computed per session or request from D21/D45 (allowed versions,
back-end support, preference, insisting clients). The stateless handler never issues an
`Mcp-Session-Id`; the proxy never initiates a session towards new-protocol clients.

**Old-protocol requests without a session (D19, G12).** On routes where the proxy issues
sessions to old clients (D42), for requests whose
`MCP-Protocol-Version` is absent or ≤ `2025-11-25` and that carry no `Mcp-Session-Id`, the
dispatcher only lets a single-message POST whose method is `initialize` through to the stateful
handler. Everything else is rejected at the HTTP level **before** the SDK creates a session and
before any back-end process exists:

| Request without session | SDK behaviour (verified) | Proxy |
|---|---|---|
| POST `initialize` | creates session | pass |
| POST other request | new session, JSON-RPC error in HTTP 200, session discarded | **reject** with 400 |
| POST `ping` | answered | **reject** with 400 |
| POST notification / response | accepted (202) | **reject** with 400 |
| GET | 400 | reject with 400 (already safe in SDK; dispatcher rejects first for uniformity) |
| DELETE | 400 | reject with 400 (already safe in SDK) |

The dispatcher peeks at the body (bounded by `MaxRequestBodyBytes`) and restores it for the SDK,
the same way `ephemeralConnectOpts` does. Requests that carry an `Mcp-Session-Id` go to the SDK
unchanged (unknown/closed session → 404, D17).

#### 4.7.2 One back end per HTTP connection (D12)

A stateless client that keeps its HTTP connection open (HTTP/1.1 keep-alive or HTTP/2) is
treated as one client-side session:

1. The `http.Server`'s `ConnContext` hook attaches a per-connection record to every request on
   that connection; the `ConnState` hook (`StateClosed`, `StateHijacked`) signals its end.
2. Requests answerable from the catalog cache (`server/discover`, `tools/list`,
   `prompts/list`, `resources/list`, `resources/templates/list`) are served from the cache
   (§4.8.2a) and pass the inspector like any other response; they do not start a back end.
3. The first request of a `(connection, client identity)` opens the binding
   (`Inspector.OnSessionOpen`). The first request that needs a back end (`tools/call`,
   `resources/read`, `prompts/get`, `completion/complete`, a resource subscription of a listen
   stream) starts it: spawn → back client connect with the request's protocol version (D21).
   Later requests on the same connection reuse it; concurrent HTTP/2 streams share it (the back
   end handles concurrent requests).
4. `getServer` returns a fresh `mcp.Server` per request (stateless handler, called once per
   request, §4.6); its forwarding middleware routes to the connection's back end.
5. **Connection closed** (by the client, a network failure, or the server's idle timeout) →
   cancel all in-flight forwarded calls (`notifications/cancelled` to the back end), stop the
   back end immediately, `OnSessionClose`. There is nothing to resume for stateless clients.
6. Token rules (§6.1) apply per request/stream as before; the connection's back end is also
   stopped when the inspector terminates the session.
7. **Listen streams follow the catalog cache, not a back-end instance.** Under HTTP/1.1 a
   client's long-lived `subscriptions/listen` POST occupies its own connection, so its tool calls
   run on other connections and hence other back-end instances (D12). Per-instance changes (e.g.
   a tool added by a call) are per-connection state, which stateless clients cannot see anyway
   (SEP-2567: lists must not depend on prior calls; lists are served from the cache, D26).
   Therefore a listen stream's front server mirrors the **cached catalog**: a back end's
   `*/list_changed` (from any instance) invalidates the cache; when the re-probe changes the
   catalog, the mirrors of all listen streams of the route are updated and the SDK sends
   `*/list_changed` on them. A listen stream without resource subscriptions starts no back end;
   resource subscriptions are forwarded to the binding's back end, whose `resources/updated`
   reach the listen stream. The mirror is filled before the SDK attaches the request (the front
   end passes the method in `RequestInfo`), because the SDK's debounced list-change notification
   would otherwise announce the initial entries; after the SDK acknowledges the subscription,
   a catch-up sync applies changes that happened in between.

**Ordering of back-end notifications.** The SDK's JSON-RPC connection hands responses to the
waiting call directly from its read loop but queues incoming notifications for a handler
goroutine, so a response can overtake notifications sent before it (e.g. progress of the same
request). The back-end wrapper counts notifications as they are read and as their handling
finishes; before answering the client, the core waits until all notifications read so far have
been handled (`Instance.AwaitNotifications`, bounded by a short timeout). This applies to
stateful and stateless forwarding.

Inspector `SessionContext` for stateless traffic: `ID()` is a proxy-generated ID per
`(connection, client identity)` back end; `OnSessionOpen/OnSessionClose` bracket that back-end
process's lifetime.

**Binding to identity (D27).** A connection is not trusted to represent a single
client: each request carries its own token, and an intermediary may bundle requests of
different clients onto one connection. Back ends are therefore keyed by
`(connection, iss, sub, client_id)`. A request whose token yields a different key than
the existing back ends on that connection gets its own back end; it never reuses another key's
process. All back ends of a connection are stopped when the connection closes.

Limitation: two client instances with identical identity behind a bundling
intermediary are indistinguishable and would share a back end (see the deployment note in §7).

Cost: process start-up per connection instead of per request; requests on one connection share
back-end state.

#### 4.7.3 Client capabilities towards the back end

`roots` and `sampling` are deprecated in `2026-07-28`; `elicitation` remains but needs a
server-initiated request. For a new-protocol (stateless) front request served by a back end that
may expect the stateful protocol, the back `mcp.Client` advertises **no** `roots`, `sampling`, or
`elicitation` capabilities, so a well-behaved back end will not issue S→C requests. Any S→C
request that arrives anyway is rejected with a JSON-RPC error (and reported to the inspector).

If the back end itself negotiates `2026-07-28`, it may return multi-round-trip `inputRequests`
(elicitation). These are passed through (back client created with
`MultiRoundTripOptions{Disabled: true}`) and inspected in both directions. Caveat: the client's
retry reaches the same back-end process only if it arrives on the same HTTP connection (§4.7.2);
back ends should encode their continuation in `requestState` (as the stateless protocol intends).

#### 4.7.4 Elicitation from old back ends to stateless clients: cancel and replay (G10, D47)

Applies where a new (stateless) client is served by an old back end: by D21 only on aggregated
routes (new → old, D42). Not part of the first version's default behaviour; enabled per back end
or tool (opt-in).

**Problem.** An old back end that needs client input during a call (e.g. `elicitation/create`
during `tools/call`) waits for the answer *inside* that call. In `2026-07-28` the server cannot
send a request to the client and wait: it must finish the original request with an
input-required result, and the client repeats the request (new request ID, possibly over a
different connection, possibly concurrently with other calls) with `inputResponses`. Parking the
back-end call and matching the repeat to it is not reliable: the repeat may arrive on another
connection (where, under D12, a different back-end instance or none exists), may never arrive, and
cannot be attributed to a parked call by client identity alone (a client may issue several such
calls at once, or include input responses from the outset).

**Approach: emulate a multi-round-trip server by cancel and replay.** MRTR intends a repeated
request to be processed afresh with the answers; the proxy reproduces that over the old back end:

1. The back end sends `elicitation/create` during a forwarded `tools/call`. The proxy **cancels**
   the back-end call (`notifications/cancelled`) and answers the client with an input-required
   result: `inputRequests` = the elicitation, plus a `requestState` (below).
2. The client repeats `tools/call` with `inputResponses` and `requestState`, over any connection.
3. The proxy verifies `requestState` and sends a **fresh** `tools/call` to a back-end instance of
   that client (on the repeat's connection, D12). When the back end issues `elicitation/create`
   and it matches the recorded one, the proxy answers it from the stored and new responses, and
   delivers the result.
4. If the replay asks a different or an additional elicitation, the client gets another
   input-required result (round limit, e.g. 10 as in the SDK). If it asks none, the result is
   simply delivered.

Nothing is parked, so connections, concurrency and abandoned repeats need no special handling:
every repeat is self-contained.

**`requestState`** is an opaque token produced by the proxy:

- Contents: key ID; hash of tool name and arguments; for each elicitation answered so far, a hash
  of its parameters and the client's answer (needed when a call asks several elicitations in
  sequence); the client identity (§0); a **fingerprint of scopes and other claims** of the token
  under which the answers were given; route and member; expiry.
- Protection: **authenticated encryption (AEAD)**, AES-256-GCM from the Go standard library
  (`cipher.NewGCMWithRandomNonce`, Go ≥ 1.24) — encrypted because it carries user answers,
  authenticated so it cannot be forged or altered.
- Verification of a repeat:
  - different client identity → **rejected** (indicates misuse);
  - does not verify (e.g. after a proxy restart, or unknown key ID), expired, different claims
    fingerprint, or not matching tool name/arguments or route/member → **fresh round**:
    `requestState` and `inputResponses` are ignored and the call is replayed as a new one; the
    back end asks again and the client gets a new input-required result. No answer of
    unverifiable origin, or given under a different permission context, ever reaches the back end.

**Key management (D49).** Keys are 256-bit random keys from `crypto/rand`, held **only in memory**
— never persisted, never configured, not shared between processes (there is no need to replicate
proxies serving the same clients; goroutines of one process share the key set). With `E` = maximum
validity of a `requestState` and `L` = key lifetime:

- a key **signs** new tokens for `L − E` after creation; then a new key is generated;
- a key keeps **verifying** until it is `L` old (a token signed at the end of the signing window
  expires at `(L − E) + E = L`), then it is discarded;
- with `L ≥ 2E` (checked at configuration load) at most two keys are alive at a time: one signing,
  one verifying only;
- defaults: `E` = 15 min (elicitations are often answered by humans), `L` = 1 h, i.e. a new key
  every 45 min.

A proxy restart discards all keys; pending repeats then simply start a fresh round.

**Identity and permission safety.** A replay never runs under a different identity: tokens are
bound to the client identity, and replays go to the instance of the repeat's connection + client
identity (D27). Under the same identity with changed claims, the repeat is evaluated with its own
token (`OnCredentialUpdate` on the same connection, `OnSessionOpen` on a new one, then `Inspect`
on the replayed call, elicitation and result, D40), and stored answers are discarded because the
claims fingerprint differs. Two client instances with the same identity behind a bundling
intermediary cannot be told apart (deployment note §7) — same user and permissions, no leak to
others. Back-end state across scope changes is not specific to replay; see the recommended policy
in §5 (credential updates).

**Restrictions.**

- **Side effects:** cancelling does not undo work done before the elicitation; a replay repeats
  it. Cancel and replay is therefore applied only to tools that are safe to repeat — marked
  `readOnlyHint` or `idempotentHint` in their annotations (hints set by the back end, so subject to
  the operator's trust in it) — or explicitly enabled per back end/tool in its config file. For
  all other tools the elicitation is rejected as before (D14), and the back end is not told that
  the client supports elicitation.
- **State dependence:** the replay may run on a back-end instance with different state and may
  behave differently, or not ask at all. This is inherent to the mismatch between a stateful back
  end and a stateless client and cannot be solved in general. Restarting back ends per request
  would remove it but defeat the purpose; it is accepted and documented.
- `sampling/createMessage` and `roots/list` could be handled the same way but are deprecated in
  `2026-07-28`; they stay unsupported.
- The inspector sees the elicitation (S→C request), the client's answers (C→S response) and every
  replayed call like any other message (D40).

**Background: state outside the protocol.** SEP-2567 replaces sessions with server-minted handles
passed as ordinary tool parameters (`create_counter()` → `counter_id`, then
`increase_counter(counter_id)`), carried by the client and the model; list results must not depend
on prior calls (authorization-based filtering stays allowed). The proxy cannot turn an old back
end's implicit state into such handles without knowing its meaning, so binding back-end instances
to a session or to connection + client identity remains the general approximation, and cancel and
replay covers elicitation.

### 4.8 Protocol version negotiation (D21–D23)

#### 4.8.1 Single-back-end routes: end-to-end

Per route the proxy maintains `offered = SDK-supported ∩ allowed (D22) ∩ backendSupported`.

- **Front servers** of the route (per-session for older protocols, per-request for stateless) are
  created with `ServerOptions.SupportedProtocolVersions = offered`. The SDK then validates the
  `MCP-Protocol-Version` header (`streamable.go:412`), answers `server/discover` with the offered
  list, and rejects unsupported new-protocol versions with `CodeUnsupportedProtocolVersion`
  carrying the supported list; conforming clients fall back (e.g. to the `initialize` handshake if
  the back end lacks `2026-07-28`). The proxy itself never translates between versions.
- **Older protocols (`initialize`)**: the dispatcher already peeks at the session-less
  `initialize` (D19) and reads the client's requested version `V`. The back end is started and
  connected with `ClientSessionOptions{ProtocolVersion: V}` (`mcp/client.go:251`); it answers
  `V′`. The session's front server is then created with `SupportedProtocolVersions = [V′]` and
  the back end's capabilities, so the SDK answers the client's `initialize` with `V′`
  (`negotiatedVersion`). Both legs speak `V′`. This also replaces the capability rewrite of G4,
  and the back client's capabilities are taken directly from the peeked `initialize` (G5).
- **Stateless (`2026-07-28`)**: the per-connection back end is connected with the version of the
  request that starts it; since `offered` only contains versions the back end supports, both legs agree.
- **No agreement**: the SDK's standard rejection is returned to the client (HTTP 400 for an
  unsupported `MCP-Protocol-Version` header on older protocols; `CodeUnsupportedProtocolVersion`
  on the new one). No fallback, no emulation.

#### 4.8.2 Probing back-end versions

`backendSupported` is learned by probing, per back end:

| Trigger | Action |
|---|---|
| Proxy start-up | Probe every back end before accepting traffic for it. |
| Unexpected version | A back end answers with a version not in `backendSupported` (or rejects one that is): finish/reject the current request per D21, mark the back end for re-probing. |
| `SIGHUP` | Re-probe all back ends (and reload configuration). Existing sessions keep their negotiated version; new sessions/requests use the new result. |

Probe procedure (one short-lived back-end process per step, no client data involved):
1. Connect with the newest allowed version ≥ `2026-07-28`: the SDK client issues
   `server/discover`; if supported, the result lists all supported versions (also available
   explicitly via `ClientSession.Discover`, exported since `2afd3b6`).
2. Otherwise (or additionally for the legacy versions): one `initialize` per allowed legacy
   version, newest first; a version is supported if the back end echoes it.
3. For every allowed version the back end supports (at least the preferred one, D45): list the complete **catalog** (all pages of `tools/list`,
   `prompts/list`, `resources/list`, `resources/templates/list`) and record `serverInfo` and
   capabilities (D26).

For now all back ends are probed eagerly at start-up (D26). Should that prove too expensive for
some back ends, a per-back-end `probe: lazy` option (probe on first use) can be added later.

A back end whose probe fails (process does not start, no common version) is not served: its own
endpoint answers 503; on aggregated routes the member is **omitted** (its entries are not listed,
requests resolving to it fail with 503) while the other members stay available. It is re-probed on
the next trigger. Probe results and changes are logged and reported to the inspector
(`OnBackendEvent`, §5).

#### 4.8.2a Catalog cache (D26)

The probe result is cached per back end (and per negotiated version, since a catalog may differ
between versions).

**Invalidation and re-probing:**

| Trigger | Action |
|---|---|
| `notifications/{tools,prompts,resources}/list_changed` seen from any session/connection of that back end | Invalidate the cache entry and re-probe the catalog with a fresh probe process. Most relevant for stateful (older-protocol) sessions; possible in stateless mode too, since a back end can keep state outside the MCP protocol. Re-probes are debounced, so a burst of notifications from many sessions triggers one probe. |
| `cache_ttl` expired (optional, per back end) | Re-probe around the expiry time, for back ends whose lists are not stable. |
| Re-probe triggers of §4.8.2 (start-up, unexpected version, `SIGHUP`) | Full probe, versions and catalog. |

While a re-probe is running the old entry keeps being served; it is replaced atomically when the
probe completes. If the probe fails, the old entry is kept and marked stale (logged, reported
to the inspector).

Uses:

- **Validation at start-up**: tool schemas are checked once (G11); invalid tools are reported
  before any client connects.
- **Inspector**: the inspector gets the catalog as a baseline (new hook, e.g.
  `OnCatalog(backend, catalog)`), e.g. for claim-based filtering rules and to detect drift — a
  live `tools/list` whose tool definitions/descriptions differ from the probed catalog is a
  security signal (tool poisoning / "rug pull"), which the inspector may deny.
- **Aggregated routes**: the merged, namespaced list can be built from the caches without
  starting every member back end (§4.8.3).
- **Stateless requests**: `server/discover`, `tools/list`, `prompts/list`, `resources/list`
  and `resources/templates/list` are answered from the cache without starting a back end
  (§4.7.2); responses still pass the inspector.

Per-session mirrors of stateful sessions (§4.6) are still populated from that session's live
back end; the cache is the baseline, not the source of truth for a running session.

#### 4.8.3 Aggregated routes (D23)

Several back ends behind one endpoint with namespaced tools/prompts/resources. There is no
single back end to negotiate with, so the client-facing version may differ from the back-end
versions; version *matching* (and D14 / §4.7.4) applies here. Namespace collisions are a
configuration error detected at load time. Aggregation is opt-in (D41); version preference and
mixing rules are in §4.8.5 (D45).

**Naming scheme (D37).** The separator is `.`, used consistently for tools, prompts and
resources:

| Item | Exposed as | Routed back by |
|---|---|---|
| Tool | `<namespace>.<name>`, e.g. `fs.read_file` | Splitting at the **first** `.` |
| Prompt | `<namespace>.<name>`, e.g. `fs.summarize` | Splitting at the first `.` |
| Resource / resource template | `name` prefixed (`fs.config`); **URI / URI template unchanged** | Looking up the URI in the members' cached catalogs (exact URIs, then templates) |

- Tool names may only contain `A–Z a–z 0–9 _ - .` and at most 128 characters
  (`validToolNameRune`, `mcp/tool.go:194`). Namespaces therefore may only contain
  `A–Z a–z 0–9 _ -` (**no `.`**), so splitting at the first `.` is unambiguous even for tool
  names that contain dots (`fs.files.read`). An invalid namespace prevents loading the back end
  (D25). A tool whose prefixed name would exceed 128 characters is not offered on the aggregated
  route; this is logged and reported to the inspector.
- **Resource URIs are not altered.** A URI may be meaningful outside MCP (e.g. `https://…`,
  which a client may fetch directly), and a rewritten scheme such as `fs.https://` would be
  meaningless to clients. URIs inside tool results (`resource_link`, embedded resources) are
  passed through unchanged for the same reason.
- Consequently, **resource URIs must be unique across the members of an aggregated route.** For
  directly accessible resources this holds anyway. When building or refreshing the catalog cache
  (§4.8.2a), the proxy checks for duplicate URIs and for resource templates of different members
  that can match the same URI, and logs a **warning** (also reported to the inspector).
- **Conflicting URIs are routed to the first match** (D39): the merged resource list is built in
  the order of the aggregate's `members`, and a request for a URI that several members offer
  (exactly, or via templates) goes to the first matching entry. This is arbitrary; it is
  documented in the user documentation, and warned about as above. A mitigation (e.g. the
  resource map below) is only provided if this is reported as a problem.
- Possible later extension: configurable URI rewriting for selected members, with a **resource
  map** that converts exposed URIs back to the back end's original URIs before forwarding
  (`resources/read`, subscriptions) and forward again in results.

**`serverInfo` and `instructions` (D28).** Built from the members' cached probe results
(§4.8.2a), rebuilt whenever a member's cache entry changes:

- `serverInfo` is a single `Implementation` object (`name`, `title`, `description`, `version`,
  `websiteUrl`, `icons`), so the members' objects cannot be returned side by side. Therefore
  `name`/`title`/`version` identify the aggregated route (from its configuration, e.g. `all`),
  and `description` lists the members as `<namespace>: <name> <version>` (and, where present,
  their titles) — **only members that have visible entries for the requesting client** (D50).
- `instructions` is the concatenation of the members' instructions, one section per member
  introduced by its namespace and server name, e.g.

  ```
  ## fs (filesystem-server 1.2.0)
  Use `fs.read_file` to read files and `fs.list_dir` to list directories ...

  ## git (git-server 0.9.1)
  Call `git.status` before `git.commit` ...
  ```

- Inside a member's section, a tool name of that member (known from its cached catalog) is
  replaced with the prefixed name (`read_file` → `fs.read_file`) **only where it appears as a
  whole-word match inside backquotes** (inline code spans). Plain-text occurrences are left
  untouched, so ordinary words that happen to equal a tool name (e.g. a tool called `search`)
  are never rewritten. Prompt names are handled the same way.

#### 4.8.4 Version combinations and sessions (D42)

Sessions belong to the HTTP transport. stdio has no session concept, but an *old* back end
(protocol ≤ `2025-11-25`) must be assumed to treat its running client as a session, i.e. to be
stateful. A *new* back end (`2026-07-28`) expects no state and no relationship between requests.
Toward the client the proxy is the server, so it alone decides whether to issue an
`Mcp-Session-Id` (transport spec 2025-11-25, Session Management item 1: the server *MAY* assign
one).

| Client → back end | Single-back-end route | Aggregated route (per member) |
|---|---|---|
| new → new | Stateless; back end per connection + identity (D12/D27). | Same. |
| old → old | **Always a session**: every request that starts a back-end process creates one (D19 applies). This also sidesteps the ambiguity of the 2025-11-25 transport spec's "Multiple Connections" section (§2.3) about what identifies a client without a session. | Session, see below. |
| old → new | Cannot occur: no version conversion; client and back end either agree on a version (D21) or cannot talk. | **No session** (D19 does not apply). Served by the stateless handler: `initialize` answered without `Mcp-Session-Id`, later requests stand alone, GET → 405. The back-end instance is kept and reused for further requests on the **same connection with the same identity** (D27 key: connection + `iss`, `sub`, `client_id`). Should back ends turn out to leak information between requests, this may have to change to per request. |
| new → old | Cannot occur (D21). | **Avoid where possible** (version preference, D45, §4.8.5). Where unavoidable: no session toward the client. The member instance is bound to the **connection + client identity**, like a new back end (D12/D27); the client expects no state, and different clients or identities never share an instance. Every request gets an SSE response so the back end can send request-related notifications. |

Further rules for these combinations:

- **No elicitation (nor sampling or roots) without a session** — except elicitation in new → old
  via cancel and replay where enabled (§4.7.4, D47). In old → new (aggregated, no
  session) and new → old, server-initiated requests cannot otherwise be delivered: a stateless server cannot
  send requests to the client, because the answer would arrive as an unrelated POST. The proxy's
  back-end client therefore does not announce these capabilities (as D14), and a back-end request
  that arrives anyway is rejected and reported to the inspector.
- **No change notifications to sessionless old clients.** Without a session and without a GET
  stream, `list_changed` and `resources/updated` cannot reach an old client, so the front end does
  not announce `listChanged` or `subscribe` to them; they re-read lists, which come from the cache
  (D26). Request-related notifications (progress, logging) go on the request's SSE stream.
- **Per-request and per-result protocol fields** (2026-07-28, SEP-2575) belong to the hop they
  travel on. Old members never get the client's protocol fields in request `_meta`; member
  results lose `resultType` and the member's own `serverInfo` in `_meta`, which would reveal the
  member behind the aggregate. Toward 2026-07-28 clients the front server adds both again with
  the aggregate's identity.
- **new → old notifications and subscriptions:** the old member instance's `list_changed` and
  `resources/updated` are delivered into that client's open listen streams on the connection
  (if the filter matches; subscription ID in `_meta`) and invalidate the catalog cache (D26). A
  listen stream with resource subscriptions becomes `resources/subscribe` on the instance; when
  the stream ends (client, or token deadline with graceful closure, D18) the proxy sends
  `resources/unsubscribe`, and the instance keeps running.
- **new → old instance ends unexpectedly:** its pending requests get a final error response; the
  next request on the connection starts a fresh instance. There is no session, hence no 404 and
  no drain.
- **Restart frequency:** instances bound to connections restart whenever a client reopens its
  connection, which depends on the client's keep-alive timeout (Go: 90 s, Node/undici: about 4 s;
  proxy: 120 s, D33). List requests and `server/discover` never start an instance (D26). The proxy
  logs instance starts per back end as a metric, so the burden can be assessed in practice.
- **One client session per aggregated route, shared by all members.** In the old protocol there
  is exactly one `initialize` per session, and it is the client's choice which requests belong to
  it (and over which connections it sends them; a session is identified by `Mcp-Session-Id`, not
  by a connection). The server cannot issue a new session ID for a request it considers
  unrelated; it could only answer with an error, which risks confusing the client. Hence, on an
  aggregated route a client's session covers all members:
  - **Lazy start:** a member's back-end instance is started with the first request in the session
    that is routed to that member.
  - **Lifetime:** it lives until the session ends (DELETE, grace period expired, token deadline,
    inspector `Terminate`, D27/§4.9).
  - **Back ends do not share anything:** each member has its own instance per session, and there
    is no state exchange between members; only the client-facing session is shared. Instances are
    never shared between sessions.
  - **New members inside a session** are tied to the session as well (rather than to connection +
    identity), since a session may span several connections and is the best identifier of the
    client there. Without a session (old → new, new → new), connection + identity applies (D12/D27).
  - **A member instance ends unexpectedly → the session drains, then closes** (D43). Restarting
    the member inside the session is not done: its state would be lost unnoticed, and subscriptions,
    log levels and crash loops would need handling. Instead:
    1. The dead member's pending requests get a final error response (`CodeSessionClosing`,
       -31004); their streams end.
    2. The session enters **draining**: `tools/list`, `prompts/list`, `resources/list` and
       `resources/templates/list` return **empty lists**, and `list_changed` is sent to the client.
       A stateful client has to expect lists to change after any action, so an agent no longer
       sees anything to call.
    3. The other members' pending requests keep running; their responses are delivered normally.
    4. New requests during draining get a JSON-RPC error (-31004, e.g. *"a back end of this session
       terminated; finish pending work and re-initialize"*), not 404 — the session still exists.
       This also covers clients that ignore `list_changed` or have no GET stream open.
    5. When nothing is pending any more, the session closes; the next request gets 404 and the
       client starts a new session, in which all members are available again. An idle client is
       covered by the grace period (§4.9); long requests remain bounded by the token deadline (§6.1).
  - **Single-back-end routes need no drain:** when the only back end dies, all pending requests are
    lost anyway; they get error responses and the session ends (404 afterwards).
- **Connections are not closed** when a back-end or member instance ends, on any route type
  (D44, §4.9).

#### 4.8.5 Version preference (D45)

Allowed versions are `2025-11-25` and `2026-07-28`; **older versions are rejected** (D22
allow-list). One of the two is the **preferred** version — by default `2025-11-25`, configurable
(`preferred_protocol_version`); the default may change later. The proxy tries to get both sides
onto the preferred version and uses the other one only toward a side that *insists* on it.

**Back-end side.** Probing (§4.8.2) tells in advance which versions a back end supports. If it
supports the preferred version, the proxy's back-end client connects with it
(`ClientSessionOptions.ProtocolVersion`; for `2025-11-25` a plain `initialize` without
`server/discover`). If it supports only the other version, it insists, and that version is used.

**Client side.** The only lever is not offering the non-preferred version. With preference
`2025-11-25`, the front server's `SupportedProtocolVersions` omit `2026-07-28`: `server/discover`
and 2026-07-28 requests are answered with `UnsupportedProtocolVersion` listing `2025-11-25`, and a
dual-capable client falls back to `initialize` (the go-sdk client does, `Client.Connect`,
`mcp/client.go:320ff`). A client never states which versions it supports, so at first contact a
dual-capable client and one that only speaks `2026-07-28` look the same. **Insisting is therefore
inferred from retries:**

1. When the proxy rejects the non-preferred version, it records the client's key — client
   identity (`iss`, `sub`, `client_id`, §0) plus self-reported `clientInfo.name` — with a
   timestamp.
2. If, within `retry_window`, the same key comes back with the non-preferred version again
   (instead of falling back, e.g. with `initialize`), the client is considered **insisting**. The
   proxy remembers this for `remember` and from then on offers it the non-preferred version as
   well (the per-request/per-session front server is created with the corresponding
   `SupportedProtocolVersions`).
3. A fallback to the preferred version within the window clears the record.

This depends on clients retrying at all; a client that gives up after the first rejection cannot
be recognised. The dispatcher already peeks at request bodies (D19), so it can read the requested
version and `clientInfo` from `_meta`/`initialize` without extra cost. With auth disabled (debug
only) the key falls back to `clientInfo.name` plus the remote address.

**Single-back-end routes.** The preference only selects the version both sides use; there is still
no mix (D21). If the back end supports only one of the allowed versions, only that one is offered
to the client; a client insisting on the other gets no agreement.

**Aggregated routes.** The preference applies per member and toward the client independently.
Toward the client the preferred version is offered unless the client insists, or every member
supports only the other version. Each member is spoken to in the preferred version unless it
insists on the other. A mix (D42: old → new or new → old) arises only where the client and a member
insist on different versions.

### 4.9 Back-end process lifecycle (D27)

**Binding key:** `(iss, sub, client_id)` from the verified token (§6), plus the
connection (stateless) or the session ID (stateful). Each distinct key has its own process.

**Stateless clients (`2026-07-28`):** one process per key per connection (§4.7.2). The process
is stopped as soon as the connection closes, for whatever reason; in-flight calls are cancelled
towards the back end first. There is no grace period, because a stateless client cannot resume.

**Stateful sessions (≤ `2025-11-25`):** a session is *not* bound to a TCP connection; a client
may send the requests of one session over different connections. The process is bound to the
session ID and key, and its lifetime follows the session's **activity**, tracked by the proxy:

| Event | Action |
|---|---|
| DELETE with the session's `Mcp-Session-Id` | Close the session and stop the back end **immediately**. |
| Last activity ends (no request in flight, no GET stream, no listen stream), e.g. because the connection dropped or a stream was cut at token expiry (§6.1) | Start the **grace timer** (`grace_period`, default 5 min): the session or an SSE stream may still be resumed. |
| Request carrying the session's `Mcp-Session-Id` (valid token, same identity, POST or GET incl. `Last-Event-ID` resumption) | **Cancel the grace timer**; the session continues. |
| Grace timer expires | Close the session (subsequent requests get 404, as for D17) and stop the back end. |
| Session deadline from token expiry (D17), inspector `Terminate`, back-end exit (single-back-end routes; aggregated routes drain first, D43), failed initialization | Close immediately, regardless of the grace timer. |

The SDK's own `StreamableHTTPOptions.SessionTimeout` is not used: it only counts POST requests
as activity and keeps running while a GET stream is open (`sessionInfo.startPOST`, TODO in
`mcp/streamable.go:98ff`). The proxy tracks POSTs, GET streams and listen streams itself and
closes the session via `ServerSession.Close`.

**Back-end end vs. connection (D44).** A route is an HTTP path; a connection is a TCP/TLS
connection to the proxy's host and port and is not bound to a path. Clients pool connections per
host and port (e.g. Go's `http.Transport`), so one connection may carry, at the same time,
requests to other routes of the same client (its sessions there, or its stateless back ends bound
to connection + client identity, D12/D27), aggregated routes, and — behind bundling
intermediaries — other client identities. Therefore, when a back-end instance ends (on a
single-back-end route, or a member instance on an aggregate), the proxy ends **the affected
session(s) and their streams** (with error responses for pending requests, D43), and later
requests with that `Mcp-Session-Id` get 404; the **connection stays open** for everything else.
Closing it would abort or tear down unrelated traffic and gain nothing in security. The proxy
closes a connection only when the connection itself is concerned: idle timeout (D33), protocol
errors, or an authorization problem affecting the connection as a whole.

**Connection close reasons.** Whether a connection was closed by the client or died on the
network cannot be determined reliably. An orderly close (TLS `close_notify`, TCP FIN) only means
that the client's HTTP stack finished with that connection, which happens routinely (idle
keep-alive connections); abrupt closes (FIN without `close_notify`, RST) and silent failures
(detected only by timeouts or failed writes) can have many causes. The transport spec also says
disconnection SHOULD NOT be read as cancellation, and gives DELETE as the explicit way to end a
session. The lifecycle above therefore never depends on the close reason. The reason may still
be recorded (by wrapping `net.Listener`/`net.Conn` and classifying the read error) and passed to
`Inspector.OnSessionClose` for logging and policies.

---

## 5. Inspector API (`package inspect`)

SDK-independent by design (D2). Payloads are exposed as JSON; a typed view is offered as an
optional convenience whose concrete types plugins should not depend on.

```go
package inspect

type Direction int
const (
    ClientToServer Direction = iota
    ServerToClient
)

type Kind int
const (
    Request Kind = iota
    Response
    Notification
)

type Message struct {
    Direction Direction
    Kind      Kind
    Method    string          // for responses: method of the originating request
    ID        string          // JSON-RPC id if any (opaque string form)
    Payload   json.RawMessage // params (request/notification) or result (response)
    // Request is set on responses: the (possibly modified) request payload,
    // so response policies can correlate.
    Request   json.RawMessage
    // Backend is the back end (member) the message belongs to. On
    // single-back-end routes it equals the route's back end; on aggregated
    // routes it is the member resolved by the proxy (D40). Payload and Request
    // always use the back end's original, unprefixed names and URIs.
    Backend   string
    // Synthetic marks messages the proxy builds itself to have the inspector
    // evaluate the lists visible to the client and aggregate instructions
    // sections (D61); they never appear on the wire.
    Synthetic bool
}

// SessionContext is the inspector's view of the session.
type SessionContext interface {
    ID() string
    Route() string                 // which backend
    // Auth returns the claims of the token of the current HTTP request; for
    // traffic without a current request (S→C, timers) the latest token
    // accepted for this session/back end. nil if auth is disabled.
    Auth() *authz.Info
    ClientInfo() (name, version string) // self-reported by the client (untrusted)
    // VisibleCatalog returns the catalog of the given back end (member) as
    // visible to this client after the inspector's list filtering, e.g. to
    // adjust instructions and descriptions (D50).
    VisibleCatalog(backend string) *Catalog
    ProtocolVersion() string
    Values() *sync.Map             // per-session scratch space for the plugin

    // Terminate closes the session asynchronously (e.g. on token expiry or
    // an out-of-band revocation). Safe to call from any goroutine.
    Terminate(reason error)
}

type Action int
const (
    Allow Action = iota
    Modify    // replace Payload with Verdict.Payload
    Deny      // reject this message; session stays
    Terminate // reject and close the session
)

type Verdict struct {
    Action  Action
    Payload json.RawMessage // for Modify
    Error   *Error          // for Deny/Terminate: what the client sees
}

// Error is what the client sees for Deny/Terminate. The JSON-RPC code is set
// by the core according to the action (D31); the inspector supplies a
// descriptive message and optional structured data.
type Error struct {
    Message string
    Data    json.RawMessage
}

// Proxy error codes (D31): application-defined, outside the JSON-RPC
// reserved range -32768…-32000, so they cannot collide with JSON-RPC or MCP codes.
const (
    CodeDenied               = -31001 // message denied by the inspector; session continues
    CodeSessionTerminated    = -31002 // session terminated by the inspector
    CodeAuthorizationExpired = -31003 // request cut because its token is about to expire (§6.1)
    CodeSessionClosing       = -31004 // a member instance died; the session is draining (§4.8.4)
)

type Inspector interface {
    // OnSessionOpen is called before the backend is started. Returning an
    // error rejects the session.
    OnSessionOpen(ctx context.Context, s SessionContext) error
    // Inspect is called for every message in every direction (D5).
    Inspect(ctx context.Context, s SessionContext, m *Message) (Verdict, error)
    // OnCredentialUpdate is called before a request is processed whose token
    // differs from the one last accepted for this session/back end (refresh,
    // changed scopes or other claims). The identity key (iss, sub, client_id)
    // is the same by construction (D27). See "Credential updates" below.
    OnCredentialUpdate(ctx context.Context, s SessionContext, u CredentialUpdate) (Verdict, error)
    // OnCatalog delivers a back end's probed catalog (start-up and every
    // re-probe, §4.8.2a), e.g. as a baseline for filtering and drift checks.
    OnCatalog(ctx context.Context, backend string, c *Catalog)
    // OnBackendEvent reports operational events without a session context:
    // probe failures, version changes, invalid or oversized tools (G11, D37),
    // duplicate resource URIs (D39), instance starts/exits.
    OnBackendEvent(ctx context.Context, backend string, e BackendEvent)
    // OnSessionClose is called exactly once per opened session; reason
    // includes the connection close classification where available (§4.9).
    OnSessionClose(ctx context.Context, s SessionContext, reason error)
}

// CredentialUpdate describes a change of the token accepted for a session.
type CredentialUpdate struct {
    Old, New      *authz.Info
    ScopesAdded   []string
    ScopesRemoved []string
    ChangedClaims []string // names of claims whose values differ (excluding exp/iat/jti)
}
```

**Credential updates.** Scopes are not part of the back-end binding key (D27); whether a change
of scopes (or of other claims, e.g. groups or roles) is acceptable is a policy decision of the
inspector. Whenever a request presents a token that differs from the last one accepted for the
same session (stateful) or the same `(connection, identity)` back end (stateless), the core calls
`OnCredentialUpdate` *before* processing the request. A pure refresh (only `exp`/`iat`/`jti`
changed) is also reported, so the inspector always knows the current expiry. Verdicts:

| Verdict | Stateful session | Stateless back end |
|---|---|---|
| `Allow` | New claims become current (`SessionContext.Auth()`), the session deadline moves (D17), the request proceeds. | Same; the back end keeps running. |
| `Deny` | This request is rejected (HTTP 403 with `WWW-Authenticate: Bearer error="insufficient_scope"` if scopes are the reason); the session keeps its previous credential. | Same. |
| `Terminate` | The session is closed and its back end stopped; this and later requests with that `Mcp-Session-Id` get **404**, so the client must start a new session (re-`initialize`) with the new token. | The back end for this identity on the connection is stopped; the request is then served by a fresh back end started under the new credential (the stateless equivalent of a new session). |

The same updated `authz.Info` is visible to all subsequent `Inspect` calls of the session.

**Recommended policy on scope reduction.** A back-end instance survives claim changes within the
same client identity (scopes are not part of the key, D27). Data the back end fetched or cached
under broader scopes could then surface under reduced ones. Inspector implementations should
therefore answer `OnCredentialUpdate` with `Terminate` when scopes are **removed** (the back end is
restarted under the new credential, stateful clients start a new session); this is documented as
the recommended default.

**Claim-based filtering (D40).** The inspector filters MCP payloads based on the authorization
claims (`SessionContext.Auth()`). To make that reliable, the core guarantees:

1. **Per back end, before aggregation.** Every message is inspected on the back-end-facing side,
   with `Message.Backend` set and the back end's **original names** (`read_file`, not
   `fs.read_file`). Requests are de-namespaced and their target member resolved *before*
   inspection; responses are inspected *before* prefixing and merging. The same policy therefore
   applies whether a back end is exposed on its own path or inside an aggregate.
2. **Lists are inspected per member.** On aggregated routes, `tools/list`, `prompts/list`,
   `resources/list` and `resources/templates/list` are inspected once per member with that
   member's complete list; only the (possibly modified) results are prefixed and merged.
3. **Indirect references are resolved first.** For requests that only reference a target —
   `completion/complete` (prompt or resource template), `resources/read`/`subscribe` (URI;
   conflicting URIs → first match, D39) — the proxy resolves the member before inspection and
   reports it in `Message.Backend`.
4. **Cache unfiltered, filter per response.** The catalog cache (D26) holds unfiltered data.
   Filtering is applied to every response for the requesting client's claims, never before
   caching; this applies to single routes as well.
5. **Pagination after inspection.** Because the inspector may remove or alter entries, the proxy
   paginates **after** inspection (and, on aggregated routes, after merging), over the full list
   it has from the cache or the live back end, and issues its own opaque cursors. Back-end
   cursors are never passed to the client.
6. **Claim changes update visibility.** When `OnCredentialUpdate` accepts changed claims, the
   proxy re-evaluates the visible lists. If they differ, it emits `*/list_changed` to the client
   (stateful sessions; open listen streams for stateless clients). For stateful sessions this
   means re-syncing the per-session mirror (§4.6) through the inspector; the SDK then emits the
   notification and paginates over the already-filtered mirror, which satisfies point 5.
7. **Aggregated `instructions`.** Each member's section (D28) is passed to the inspector
   separately (as part of that member's `initialize`/`server/discover` result), so sections can
   be redacted or dropped before they are combined.
8. **`serverInfo`, `instructions` and descriptions follow the filtering** (D50), see below.

**`serverInfo`, `instructions` and descriptions (D50).** When the inspector hides tools, prompts
or resources, texts that describe them would confuse the model about its available tools and
reveal hidden names. They are adjusted per client:

- **`serverInfo`** has fixed fields; only `description` can describe capabilities. The inspector
  sees it in the `initialize`/`server/discover` result and may modify it. On aggregated routes the
  member list in `description` contains only members with visible entries (§4.8.3).
- **`instructions`** (free text) pass three layers, in this order:
  1. **Configuration (base text)**, per back end: `instructions.mode` = `passthrough` (default),
     `replace`, `append` or `drop`, with `instructions.text` for `replace`/`append`. For texts that
     are hard to filter, `replace` substitutes a curated text; on aggregated routes it replaces
     the member's section.
  2. **Mechanical filter (opt-in per back end, `filter_hidden_mentions`)**: paragraphs and list
     items that mention a *hidden* tool or prompt **in backquotes** (whole-word match, the rule of
     D37/D28) are removed. Unquoted mentions are not detected.
  3. **Inspector (final say)**: receives the text — per member section on aggregated routes —
     **together with the catalog visible to this client** (`SessionContext.VisibleCatalog`) and may rewrite or drop it (`Modify`).
- **Tool and prompt descriptions** pass the same layers except the configuration: the mechanical
  filter (if enabled) removes sentences and list items that name a hidden tool or prompt in
  backquotes, and the inspector sees each description together with the visible catalog.
- **Timing:** old clients receive `instructions` only once, with `initialize`; a claim change
  within a session cannot update them (no notification exists), but scope reductions end the
  session under the recommended policy (`Terminate`). New clients get freshly filtered texts with
  every `server/discover` and list response (point 4).

Aggregation-only bookkeeping (not claim-related): progress tokens and request IDs of different
members can collide, so the proxy maps them per member.

Implementation notes:
- The core marshals the typed SDK value to `Payload`; on `Modify`, it unmarshals `Verdict.Payload`
  into a fresh value of the same SDK type and continues with that. Invalid JSON → treated as `Deny`
  with an internal error (fail closed).
- An `error` return from `Inspect` (as opposed to a `Deny` verdict) means the inspector itself
  failed → fail closed (`Deny`), logged.
- Performance: marshalling happens only once per message; a future optimisation may let an
  inspector declare which methods it is interested in (`Filter() []string`) to skip others.
- `inspect.Chain(a, b, c)` runs inspectors in order; first non-`Allow` wins, `Modify` output feeds
  the next inspector.

---

## 6. Authorization API (`package authz`) — APIs (D7) and reference verifier (D53)

```go
package authz

// Info is the proxy's normalized view of a verified access token.
type Info struct {
    Subject   string
    ClientID  string
    Issuer    string
    Audience  []string
    Scopes    []string
    Expiry    time.Time
    IssuedAt  time.Time
    TokenID   string          // jti, for revocation checks
    Claims    map[string]any  // all claims, for inspector policies
}

// TokenVerifier verifies a bearer token. Errors must wrap auth.ErrInvalidToken
// (→ 401) or auth.ErrOAuth (→ 400); anything else → 500.
type TokenVerifier interface {
    Verify(ctx context.Context, token string, r *http.Request) (*Info, error)
}

// KeyProvider supplies verification keys (e.g. from a JWKS endpoint or local
// files) and owns their rotation.
type KeyProvider interface {
    Key(ctx context.Context, keyID string) (crypto.PublicKey, error)
    Refresh(ctx context.Context) error
}

// Revocation is optional: checked on session open and periodically.
type RevocationChecker interface {
    Revoked(ctx context.Context, info *Info) (bool, error)
}

// Middleware adapts a TokenVerifier to the SDK: it wraps
// auth.RequireBearerToken, storing *Info in auth.TokenInfo.Extra["secproxy.authz"]
// and mapping Scopes/Expiry to TokenInfo.Scopes/Expiration. TokenInfo.UserID is
// set to an encoding of the binding key (iss, sub, client_id) (D27), so the SDK's
// session-hijacking check enforces the full identity, not only sub.
func Middleware(v TokenVerifier, opts Options) func(http.Handler) http.Handler

// Options are per route (D20); Middleware is instantiated once per route so
// that WWW-Authenticate points to that route's metadata.
type Options struct {
    Resource            string        // canonical URI of the route, e.g. https://proxy.example/mcp/fs
    ResourceMetadataURL string        // advertised in WWW-Authenticate
    RequiredScopes      []string
    ClockSkew           time.Duration
    AllowMissingExpiry  bool
}

// FromContext / FromTokenInfo give the core access to *Info.
func FromTokenInfo(ti *auth.TokenInfo) *Info
```

The HTTP front end serves RFC 9728 protected-resource metadata per route at
`/.well-known/oauth-protected-resource/<route path>` via `auth.ProtectedResourceMetadataHandler`,
with `resource` set to the route's canonical URI.

**Audience check (D20).** After `TokenVerifier.Verify`, the middleware rejects (401) any token
whose `aud` does not contain the route's `Resource`. This is a MUST of the MCP authorization spec
("MCP servers MUST only accept tokens specifically intended for themselves"), and it keeps tokens
for one path from being used on another.

**Note on token refresh and `resource`.** The MCP authorization spec (2025-11-25, "Resource
Parameter Implementation") requires clients to send `resource` in *all* token requests,
refreshes included, "regardless of whether authorization servers support it". Plain OAuth 2.1 /
RFC 8707 make the parameter optional; without it the authorization server picks the audience by
policy (typically that of the original grant). `golang.org/x/oauth2` refreshes with only
`grant_type` and `refresh_token` (`vendor/golang.org/x/oauth2/oauth2.go:279`), and the go-sdk
client uses that refresher unchanged (`auth/authorization_code.go:677`; an application can work
around it via `NewTokenSource`). go-sdk based *clients* are therefore not MCP-compliant on
refresh. This is a client-side issue and does not affect the proxy directly; the proxy does
not relax its check: refreshed tokens without the route's audience get 401.

**Client requirement (user documentation, D38).** The user documentation must state that every
agent/client connecting to the proxy must send the RFC 8707 `resource` parameter — the route's
canonical URI — in **all** token requests, *including refresh-token requests*, as the MCP
authorization specification requires. Clients that omit it on refresh may receive tokens without
the route's audience and will then be rejected with 401 after their first refresh. go-sdk based
clients need a custom token source (`NewTokenSource`) until the SDK fixes this.

Every HTTP request (POST, GET, DELETE) is verified individually by the middleware; token
lifetime enforcement for long-lived streams and sessions is described in §6.1.

**Client identity — terminology.** Identity is derived **only from verified token claims**:
`iss`, `sub` (user), `client_id` (RFC 9068; `azp` for OIDC-style tokens) and the full claim set
in `Info.Claims`. The `clientInfo` name/version sent by the client (`initialize` or per-request
`_meta`) is **self-asserted** and exposed to the inspector as untrusted information only.
The client identity `(iss, sub, client_id)` is the **binding key for back-end instances** (D27).
It is also used for (a) inspector policies — including claim-based filtering, which is why claims
are evaluated per request — and (b) binding a resumed stateful session to the same identity
(`TokenInfo.UserID` carries the full key and is enforced by the SDK).

### 6.1 Token lifetime enforcement (D15–D18)

**Rule:** nothing — no response, notification, request, or SSE keep-alive — is ever sent on an
HTTP response stream after the token that authorized that stream has expired.

Definitions:
- *Stream* = the response of one HTTP request (POST response, possibly SSE; standalone GET SSE
  stream of older protocols; `subscriptions/listen` stream). With HTTP/2 several streams with
  different tokens may share one TCP connection; the unit of enforcement is the stream.
- *Stream deadline* = `exp` of the token presented with that HTTP request − `close_margin`
  (configurable, **default 5 s**). It never changes: a client cannot refresh the token of a
  running request.
- `close_margin` must be much smaller than the token lifetime. A token whose remaining lifetime
  at acceptance is not larger than `close_margin` would be cut immediately; such requests are
  rejected up front with 401 (`WWW-Authenticate: Bearer error="invalid_token"`, "token about to
  expire") so the client refreshes first. The proxy logs a warning when it sees token lifetimes
  that are not much larger than `close_margin` (e.g. < 10×).
- *Session deadline* (older protocols only) = `exp` of the **latest** valid token presented on
  any request carrying the session's `Mcp-Session-Id` − `close_margin`/2. Refreshed tokens move it
  forward (D17) once the inspector accepts them (`OnCredentialUpdate`, §5). Tokens must belong to
  the same identity (`TokenInfo.UserID` = binding key, checked by the SDK). Half the margin, so
  that the session's own streams — cut at `exp − close_margin` with -31003 — end before the
  session closes; the session still closes before `exp`.

**At a stream deadline** (any protocol version):

| Stream kind | Action before the deadline passes |
|---|---|
| `subscriptions/listen` | Send the graceful-closure result (`resultType: "complete"`, `_meta` subscription ID) as required by the 2026-07-28 subscriptions spec, then end the stream. The forwarding middleware produces this result itself (it does not rely on SDK cancellation behaviour). |
| Pending request (e.g. long `tools/call`) | Cancel the forwarded back-end call: cancelling its context makes the SDK send `notifications/cancelled` to the back end (`mcp/transport.go:306ff`), giving it the chance to stop CPU-intensive work. **Always** send a final JSON-RPC error response for the request, while the token is still valid: code `CodeAuthorizationExpired` (-31003, D31) with a descriptive message pointing to authorization expiry, e.g. *"request cancelled: the authorization token used for this request expires; refresh the token and retry"*. The client can thus tell this from a network drop. Then end the stream. |
| Standalone GET SSE stream (older protocols) | End the stream. The session itself is unaffected; the client reconnects with a fresh token (an `EventStore` is configured so queued messages are replayed on the new, validly authorized stream). |

For stateless (2026-07-28) traffic, ending a stream does not stop the connection's back end;
it is stopped when the HTTP connection closes (§4.7.2).

**At a session deadline** (older protocols): close the front `ServerSession` and the back-end
session (stdin closed, then SIGTERM after `TerminateDuration`), call
`Inspector.OnSessionClose(reason = token expired)`. Closing removes the session from the SDK
handler's table, so subsequent requests with that `Mcp-Session-Id` receive **404 Not Found**
(`lookupSession`, `streamable.go:627`), as required by the 2025-11-25 transport spec (Session
Management, item 3); the client then re-initializes. Requests carrying an expired token are
rejected with 401 by the auth middleware before session lookup.

**Enforcement layers:**
1. *Deadline timers* — one per stream, one per session, driving the actions above.
2. *Write guard (backstop)* — the HTTP middleware wraps each request's `http.ResponseWriter`
   before the SDK sees it. Every `Write`/`Flush` checks, under a lock, the stream's hard limit
   (`exp` itself, not `exp − margin`) using the monotonic clock; after it, writes fail and the
   stream is aborted. This guarantees the rule even if a timer loses a race or SDK internals
   write unexpectedly (e.g. keep-alive comments).
3. *Send-side check* — the front server's sending middleware drops S→C notifications/requests
   for a stream/session past its deadline before they are queued (efficiency, not security).

**Custom transport:** the `frontend` API carries the same concepts so a later custom transport
obeys the same rule: `Credential{Info *authz.Info; Expiry time.Time}`, `UpdateCredential()` for
refresh, and an immediate `Close()`; the core treats each logical stream/connection of the
custom transport like an HTTP stream above.

---

## 7. Configuration and security defaults

Layout (D24): one main file plus one file per back-end MCP server.

```
/etc/secproxy/secproxy.yaml          # global settings, aggregated routes
/etc/secproxy/backends.d/fs.yaml     # one file per back end (deployment unit)
/etc/secproxy/backends.d/git.yaml
```

`SIGHUP` re-reads all files and re-probes back ends: added files create routes, removed files
retire them (existing sessions run to completion or until token expiry), changed files replace
the route for new sessions/requests.

Main file:

```yaml
listen: ":8443"
tls:
  enabled: true            # --insecure-no-tls disables (debug only, loud warning)
  cert: /etc/secproxy/tls.crt
  key:  /etc/secproxy/tls.key
  min_version: "1.3"
auth:
  enabled: true            # --insecure-no-auth disables (debug only, loud warning)
  close_margin: 5s         # streams/sessions close this long before token exp (§6.1)
  issuer: https://auth.example/realm      # D53: expected iss
  jwks_uri: ""             # optional; default: from the issuer's RFC 8414 / OIDC metadata
  algorithms: [RS256, ES256, EdDSA]       # accepted JWS algorithms ("none" and HS* never)
  jwks_refresh: 1h         # periodic key refresh; also on unknown kid (rate-limited)
  clock_skew: 0s           # tolerance for exp/nbf/iat checks
  # issuer / key provider settings are global; resource settings are per route (D20)
request_state:             # cancel and replay (D47/D49)
  max_age: 15m             # E: validity of a requestState
  key_lifetime: 1h         # L: key lifetime, must be >= 2 × max_age; new key every L − E
http:
  grace_period: 5m         # stateful sessions: keep back end while resumable (D27, §4.9)
  idle_timeout: 120s       # idle keep-alive connections; bounds stateless back ends (D33, §7.1)
  read_header_timeout: 10s
  read_timeout: 30s
  # write_timeout is deliberately not configurable (always 0), see §7.1
  tcp_keepalive: { idle: 30s, interval: 10s, count: 3 }
  max_request_body: 4MiB
  localhost_rebinding_protection: true
  # D22: versions the proxy understands; intersected with SDK and probed back-end versions
  supported_protocol_versions: ["2026-07-28", "2025-11-25"]   # older versions rejected (D45)
  preferred_protocol_version: "2025-11-25"   # D45; default may change later
  insist_detection:        # D45: recognise clients that insist on the non-preferred version
    retry_window: 60s      # repeat of the rejected version within this window = insisting
    remember: 24h          # how long an insisting client identity is remembered
backends_dir: /etc/secproxy/backends.d
aggregates:                # optional, opt-in only: no implicit aggregate of all back ends (D41)
  - name: all
    path: /mcp/all
    members: [fs, git]     # back-end names; tools/prompts exposed as <namespace>.<name> (D37)
    auth:
      resource: https://proxy.example/mcp/all
      required_scopes: [mcp]
inspector:
  type: passthrough        # compiled-in inspector, selected by name (D54)
  settings: {}             # passed to the inspector unchanged (e.g. OPA policy paths later)
```

Per-back-end file (`backends.d/fs.yaml`):

```yaml
name: fs                   # unique back-end name (config identity)
namespace: fs              # D25: path segment + tool prefix; default = serverInfo.name from probe
expose:
  path: true               # own endpoint at /mcp/<namespace> (single mode, D21); default true (D41)
probe: eager               # eager (now) | lazy (possible later, D26)
cache_ttl: 0               # 0 = no expiry; e.g. 15m re-probes the catalog periodically (D26)
instructions:              # D50: base text of the back end's instructions
  mode: passthrough        # passthrough | replace | append | drop
  # text: |                # for replace / append
  #   Curated instructions for this back end ...
filter_hidden_mentions: false   # D50: drop paragraphs/sentences naming hidden tools in backquotes
elicitation_replay:        # D47: cancel and replay for stateless clients (aggregated new → old)
  enabled: false           # opt-in
  tools: []                # additionally allowed tools; tools marked readOnlyHint/idempotentHint
                           # qualify automatically when enabled
auth:
  resource: https://proxy.example/mcp/fs   # canonical URI, required in token aud (D20)
  resource_metadata_url: https://proxy.example/.well-known/oauth-protected-resource/mcp/fs
  required_scopes: [mcp]
backend:
  type: stdio
  command: /usr/bin/some-mcp-server
  args: []
  env: { LANG: C.UTF-8 }   # explicit allow-list; nothing inherited by default
  workdir: /var/lib/mcp-secproxy/fs
  terminate_after: 5s      # TerminateDuration: SIGTERM this long after closing stdin
  max_line_length: 16MiB   # MaxLineLength for JSON-RPC frames from the back end
  stderr: log              # log | discard
```

**Start-up safety net (D48):** the proxy refuses to start when TLS or auth is disabled *and* the
listen address is not a loopback address. Disabling TLS or auth is a debugging aid for local use
only; besides the loud warnings, this prevents exposing an unprotected proxy by mistake.

**Deployment note: connection-bundling intermediaries.** Reverse proxies, load balancers, TLS
terminators or API gateways in front of secproxy may multiplex requests of several clients onto
one upstream connection (connection pooling, HTTP/2 coalescing). secproxy binds stateless back
ends to the connection *and* the token's identity (D27), so different identities never
share a back end. However, two client instances with identical identity become
indistinguishable and would share one back end, and the connection-close signal no longer
corresponds to a client going away (back ends may live as long as the pooled connection). Where
per-client-instance isolation matters, clients should connect directly, or the intermediary must
not pool or multiplex upstream connections across clients.

---

### 7.1 Connection timeouts (D33)

| Setting | Default | Purpose |
|---|---|---|
| `idle_timeout` (`http.Server.IdleTimeout`) | **120 s** | Closes keep-alive connections without a request in flight; for stateless clients this also ends the connection's back ends (§4.7.2). |
| `read_header_timeout` | 10 s | Protection against slow-header attacks ("Slowloris"). |
| `read_timeout` | 30 s | Bounds reading a request body (at most `max_request_body`, 4 MiB). Applied per request while the front end reads the body (`http.ResponseController.SetReadDeadline`), not as `http.Server.ReadTimeout`, which would also affect long-lived SSE responses. |
| `WriteTimeout` | **0** (off, not configurable) | A write timeout would cut SSE and `subscriptions/listen` streams. Stream lifetime is bounded by the token rules instead (§6.1). |
| TCP keepalive | idle 30 s, interval 10 s, 3 probes | Detects silently dead peers within about 60 s, also during long streams (`net.KeepAliveConfig`, Go ≥ 1.23). |
| SSE keep-alive | SDK default 30 s (`StreamKeepAlive`) | Keeps intermediaries from timing out quiet streams; a failed write also reveals a dead client. |

**Why 120 s for the idle timeout:**

- **Avoiding the close race.** If the server closes an idle connection at the moment a client
  sends a new request on it, that request fails. HTTP clients only retry idempotent requests
  automatically, and MCP uses POST, so such a request would be lost. The race largely
  disappears if clients close idle connections *before* the server does, so the server's idle
  timeout should be somewhat longer than common client idle timeouts:
  Go's `http.Transport` (used by the go-sdk client) closes idle connections after 90 s
  (`IdleConnTimeout`), Node/undici after about 4 s, browsers after about 60–300 s; nginx as a
  common reverse proxy uses 75 s. 120 s is above the most relevant of these (Go's 90 s) without
  keeping idle back ends around for long.
- **Long-running work is not affected.** "Idle" means no request in flight on the connection.
  A long `tools/call` or an open listen stream keeps the connection busy, so the idle timeout
  never cuts it. For HTTP/2, Go's server counts a connection as idle only when it has no open
  streams.
- **Cost.** A stateless back end lives at most 120 s after a client's last request if the client
  keeps the connection open. An agent that pauses longer between tool calls (e.g. while the LLM
  is thinking) gets a fresh back end on its next request, which matches the stateless model.

## 8. Module and dependencies

- `go.mod`: `module github.com/e4t/mcp-secproxy` (D36), `go 1.25`.
- Requires `github.com/modelcontextprotocol/go-sdk` **pinned to the post-1.8.0 commit
  `c15e86b`** (D35): pseudo-version `v1.8.1-0.20261028162945-c15e86b5ab7e`
  (`go get github.com/modelcontextprotocol/go-sdk@c15e86b`). `v1.8.0` is the latest release,
  but lacks features the design uses; the next release is expected soon (the SDK's
  `docs/mcpgodebug.md` already lists changes under **1.9.0**). Switch to that release once it is
  published and contains `c15e86b`. (Previous pin: `12e768b`; the 26 commits since add nothing
  the design depends on, but `985722d` exposes the JSON-RPC request ID to receiving middleware,
  useful for `inspect.Message.ID`.)
- Checked at `12e768b`/`c15e86b`: everything the design relies on is present, including what
  `v1.8.0` lacks:

  | Commit after `v1.8.0` | Relevance |
  |---|---|
  | `68b082e` `StreamableHTTPOptions.StreamKeepAlive` | SSE keep-alive (D33, §7.1). |
  | `ae855ca` `CommandTransport.MaxLineLength` | Configurable back-end line length (§3.2). |
  | `8dd5d6a` expiry checked before scopes | Expired tokens get 401 even when scopes are missing. |
  | `826e653`, `b5d319b` stricter pre-`initialize` gate, -32600 | G12 (the D19 dispatcher rejects earlier anyway). |
  | `75b83b6` one `getServer` call per request | Simplifies §4.6 (no memoisation). |
  | `2afd3b6` `ClientSession.Discover` exported | Probing (§4.8.2). |
  | `4608cda`, `6737e73`, `218aedd` listen-subscription fixes; `897e909` negotiated-version recording | Correctness of listen streams and version negotiation (D21). |

- **2026-07-28 coverage** (checked at `c15e86b` against the spec changelog): the core is fully
  implemented — no sessions (2026-07-28 accepted only with `Stateless = true`), no `initialize`
  with version/capabilities/client info in `_meta`, `server/discover` (server and client),
  `subscriptions/listen`, removed `ping`/`logging/setLevel`/`roots/list_changed` with per-request
  `logLevel`, multi-round-trip requests incl. the legacy bridge, `resultType`, no SSE resumption,
  and all minor changes (extensions field, `Mcp-Method`/`Mcp-Name`/`x-mcp-header`,
  `ttlMs`/`cacheScope`, resource-not-found -32602, RFC 9207 `iss`, `application_type`, error-code
  renumbering). Not implemented: the **tasks extension** (`io.modelcontextprotocol/tasks`,
  listed as experimental in the SDK's `ROADMAP.md`) and dedicated OpenTelemetry trace-context
  support (`traceparent` etc. pass through in `_meta` unchanged). The conformance baseline lists
  known failures only on the client side (DPoP, workload identity federation, client-credentials
  JWT, enterprise-managed authorization); the server side passes.
- Consequence: **tasks cannot be proxied** (`tasks/get`, `tasks/update` are custom methods to the
  SDK, D30). A back end announcing the tasks extension in its capabilities has that capability
  **removed** before the client sees it (D46).
- Further dependencies:
  - `go.yaml.in/yaml/v3` for the YAML configuration (D24, D51); `gopkg.in/yaml.v3` is no longer
    maintained, `go.yaml.in/yaml/v3` is its maintained continuation.
  - `github.com/go-jose/go-jose/v4` for the reference JWT/JWKS verifier (D53).
  - Later (not in M1): `github.com/open-policy-agent/opa` for the policy-driven inspector (D54).
- License: **MIT** (D52), copyright holder **SUSE LLC**; `LICENSE` file at the repository root,
  and in source files the header `// Copyright SUSE LLC` + `// SPDX-License-Identifier: MIT`.

---

## 9. Testing strategy (for the implementation phase)

- Unit tests per package with `mcp.NewInMemoryTransports` replacing stdio and HTTP.
- End-to-end: proxy in front of an SDK example server (`examples/server/everything` built as a
  binary) via `CommandTransport`; client = SDK `StreamableClientTransport` with a test verifier
  and self-signed TLS cert (`httptest.NewTLSServer`).
- Inspector contract tests: Allow / Modify / Deny / Terminate in each of the four directions,
  async `Terminate`, `OnSessionClose` exactly once, back-end crash handling.
- Token tests: an in-test issuer signs JWTs and serves a JWKS document (`httptest`), covering
  expiry, `close_margin`, wrong audience/issuer/algorithm, key rotation and refresh.

## 9a. Implementation plan (D51–D55)

**Repository.** Top-level directory and repository named `mcp-secproxy` (D52, D36), module
`github.com/e4t/mcp-secproxy`, MIT license, copyright SUSE LLC.

**Inspector (D54).** Compiled in: `inspect.Inspector` implementations are registered in
`cmd/mcp-secproxy` and selected by `inspector.type` in the configuration. M1 ships only the
pass-through inspector. Later a policy-driven inspector based on the Open Policy Agent
(`github.com/open-policy-agent/opa`, embedded via its Go API / Rego) follows; the SDK-independent
JSON `Message.Payload`, `authz.Info` and `SessionContext.VisibleCatalog` (§5) map directly to an
OPA `input` document, and `Verdict` to the policy decision.

**Token verifier (D53, D56).** A real reference implementation of `authz.TokenVerifier` for JWT access
tokens (RFC 9068): signature check against a JWKS-backed `KeyProvider` (keys from `jwks_uri`, or
discovered via the issuer's RFC 8414 / OIDC metadata; periodic refresh and rate-limited refresh on
unknown `kid`), allow-list of algorithms (never `none` or symmetric `HS*`), `iss`, `aud` = route
resource (D20), `exp`/`nbf`/`iat` with `ClockSkew`, expired tokens rejected before the scope check
(401, §8), mapping of `sub`, `client_id`/`azp`, `scope`/`scp` and all claims to `authz.Info`.

**Milestones (D55):**

| Milestone | Scope |
|---|---|
| **M1** | Single-back-end routes only: HTTP front end with TLS and auth (D53 verifier), dispatcher old/new (D19, D42 single-route cases), back-end lifecycle (session for old clients, connection + client identity for new clients; grace period, D27/D43 single-route rules, D44), probing and catalog cache (D26), end-to-end versions with preference (D21, D45 without insist detection), token deadlines (§6.1, D32), pass-through inspector with the full `inspect` API, configuration (D24, YAML), timeouts (D33), start-up safety net (D48). |
| **M2** | Aggregated routes: namespacing (D37), merged lists and per-member inspection (D40), duplicate URIs (D39), aggregated `serverInfo`/`instructions` (D28), drain on member death (D43), D50 filters, per-member sessions/instances (D42). |
| **M3** | Cancel and replay (D47/D49), insist detection (D45), metrics endpoint, `list_changed` after accepted claim changes (§5 point 6). |

---

## 10. Open questions

1. ~~G3 – targeted notifications~~ → decided: D10.
2. ~~G8 – sessionless protocol~~ → decided: D11/D12.
3. ~~Back-end sharing between clients~~ → decided: never shared (D12, D13).
4. ~~Custom methods (G2)~~ → decided: ignored for now, may be brought back later (D30).
5. ~~Headers for the inspector~~ → decided: none; the inspector works on payloads plus
   authorization data from the transport (token claims). Header filtering, if needed, is a
   transport-level concern (D29).
6. ~~`serverInfo` / `instructions`~~ → decided: passed through on separate endpoints,
   aggregated with namespaced tool names on aggregated routes (D28), both subject to D50.
7. **Back-end process hardening** — *deferred to a later design round* (D34, §11); simple exec
   for now. Notes for
   that discussion: transient systemd units (`systemd-run`, e.g. `--pipe`/`--wait`/`--collect`)
   to isolate each back-end process; running it as an ephemeral user (e.g. `DynamicUser=`) with
   the required group memberships (`SupplementaryGroups=`) and SELinux attributes
   (`SELinuxContext=`); interaction with the proxy's termination semantics (closing stdin,
   SIGTERM after `TerminateDuration`) and with probing (§4.8.2).
8. ~~Module path and SDK pin~~ → decided: `github.com/e4t/mcp-secproxy` (D36, may move away from
   the personal account later); go-sdk pinned to post-1.8.0 commit `c15e86b`, moving to the next
   release when available (D35).
9. ~~Error codes~~ → decided: application-defined codes outside the reserved range: -31001
   denied, -31002 session terminated, -31003 authorization expired, -31004 session closing, with
   descriptive messages (D31, D43).
10. ~~Token refresh with changed claims~~ → decided: reported via
    `Inspector.OnCredentialUpdate`; the inspector decides (Allow/Deny/Terminate, §5).
11. ~~Key for `requestState`~~ → decided: random in-memory keys with rotation (D49, §4.7.4).
12. ~~Pending request cut at its token deadline~~ → decided: always send a final -31003 error
    with a descriptive message about authorization expiry; `close_margin` default 5 s, much
    smaller than the token lifetime (§6.1, D32).
13. ~~Status code for pre-`initialize` requests~~ → decided: **400 Bad Request** (D19, §4.7.1).
14. ~~Refresh without `resource`~~ → decided: client-side issue, no proxy change; documented as a
    requirement for all clients (D38, §6).
15. ~~Aggregated route mode~~ → decided: namespace source (D25), naming scheme (D37), duplicate
    resource URIs (D39), claim-based filtering (D40), default mode (D41), version preference and
    mixing rules (D45).
16. ~~Probing side effects~~ → decided: probe all back ends at start-up; `probe: lazy` later if
    needed (D26).
17. ~~Serving list requests from the cache~~ → decided: yes, with invalidation on
    `*/list_changed` and optional `cache_ttl` (D26, §4.8.2a).
18. ~~Namespace default~~ → decided: if the default `serverInfo.name` is invalid as a path segment
    or tool prefix, or collides with another namespace, the back end is not loaded until
    `namespace` is set explicitly in its config file (D25).
19. ~~Per-connection back ends and client identity~~ → decided: key
    `(iss, sub, client_id)`, each key its own back end (D27, §4.9).
20. ~~Idle timeout for stateless connections~~ → decided: 120 s plus related timeouts (D33, §7.1).
21. ~~Scope changes on token refresh~~ → decided: scopes are not part of the binding key;
    the inspector decides via `OnCredentialUpdate` (D27, §5).
22. ~~Aggregated `serverInfo`/`instructions` details~~ → decided: aggregate identity with members
    in `description`; tool names rewritten only as whole-word matches inside backquotes (D28).
23. ~~Client connection when a back end ends~~ → decided: the session and its streams end, the
    connection stays open (D44, §4.9).
24. ~~Refuse to start with TLS or auth disabled on a non-loopback address~~ → decided: yes (D48, §7).

## 11. Outlook: next design round

Planned topics, in this order:

1. **Local custom transport over Unix domain sockets.** A protocol very close to stdio
   (newline-delimited JSON-RPC over a stream socket), plugged in through the `frontend` /
   `mcp.Transport` abstraction (§3.2). The peer's credentials (`SO_PEERCRED`: uid, gid, pid)
   identify the connecting local user and **replace the user from the authorization token**; the
   principal (§0) is derived from the uid. **Scopes are mapped from the user's membership in
   auxiliary (supplementary) groups.** The inspector keeps receiving the same `authz.Info`
   abstraction, so claim-based filtering (D40) works unchanged. Open in that round: socket
   location and permissions, session/lifecycle semantics for a stream transport (likely like
   stdio: the connection is the session), and how group → scope mapping is configured.
2. **Back-end process hardening** (open question 7, D34), building on the local-user model:
   transient systemd units (`systemd-run`), ephemeral users with group memberships, SELinux
   attributes, and the interaction with termination and probing.

No open questions remain from this round (apart from the deferred back-end hardening).

