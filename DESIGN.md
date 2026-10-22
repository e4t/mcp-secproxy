# MCP Security Proxy (`secproxy`) — Design Draft

Status: **draft for discussion** — no code yet.
SDK baseline: `github.com/modelcontextprotocol/go-sdk` as checked out in `../go-sdk`
(`v1.8.0-45-g8dd5d6a`, protocol versions `2024-11-05` … `2026-07-28`).
Line references below point into that checkout and will drift with SDK updates.

---

## 1. Goals and decisions so far

| # | Decision |
|---|----------|
| D1 | Proxy built on **typed SDK sessions**: front end is an `mcp.Server`, back end an `mcp.Client`, joined by forwarding middleware. |
| D2 | The **inspector API is SDK-independent** (neutral types), so plugins survive SDK changes or a later switch to a raw relay. |
| D3 | **One back-end stdio process per front-end session.** |
| D4 | Single back end now; **multiple back ends routed by HTTP path** must remain possible. A **namespaced aggregation** of several back ends behind one endpoint is kept as a **configurable route mode** (D23; default to be decided later). With path routing the proxy appears to clients as **independent MCP servers**, one MCP endpoint per path (own `initialize`/`server/discover`, serverInfo, capabilities, sessions, back-end processes; no name prefixing). Internally there is one listener, TLS configuration and inspector chain (`ConnInfo.Route`). |
| D5 | The inspector sees **all directions**: C→S requests, S→C responses, S→C requests, notifications in both directions. |
| D6 | HTTP front end: **TLS on** and **OAuth2 on** by default; each can be disabled for debugging. |
| D7 | Authorization: only **APIs** for token verification / key management now; implementation later. |
| D8 | Code lives in `./secproxy` as its own Go module, depending on the SDK via its normal module path. |
| D9 | ~~Deferred~~ → for single-back-end routes resolved by **end-to-end version negotiation** (D21); version *matching* is only kept for aggregated routes (D23). |
| D10 | **One `mcp.Server` instance per front session** — never shared between clients, to avoid leaking server-side state/resources. Its tool/prompt/resource set mirrors the session's back end (resolves G3, see §4.6). |
| D11 | Clients that negotiated **`2026-07-28` are served stateless/sessionless** (HTTP sessions are a transport artefact; stdio "sessions" are the process lifetime). Older versions are served stateful. Both on the same endpoint (resolves G8, see §4.7). |
| D12 | For stateless clients: **one back-end process per HTTP (TCP/TLS) connection** — as long as the client keeps the connection open it is treated as one *client-side* session. When the connection closes (client, network failure or idle timeout) the back end is terminated **immediately**, since stateless clients cannot reconnect/resume. Back-end processes are never shared between connections/clients — not even between client instances of the same user (claims may differ per client instance). |
| D13 | Older-protocol clients: one back-end process per HTTP **session**; requests that resume an existing session (`Mcp-Session-Id`) reuse it, everything else gets a new process. |
| D14 | *(With D21 this case cannot arise on single-back-end routes; it remains relevant for aggregated routes, D23.)* Stateless front request + possibly stateful back end: **`roots`, `sampling`, `elicitation` are not advertised** to the back end. Emulating stateful S→C exchanges is future work (§4.7.4). |
| D15 | **Every token is validated individually**, and nothing is ever sent on a stream whose token has expired (§6.1). |
| D16 | Long-running requests and SSE/listen streams cannot be refreshed: they are **closed right before their own token expires**, final messages are sent while the token is still valid, and pending back-end calls are **cancelled**. |
| D17 | Older-protocol sessions: a request with a **refreshed token updates the session lifetime**; without refresh in time the session is terminated, the back end is closed, and further requests get **404**. |
| D18 | Listen streams are ended with the spec's **graceful closure** (`resultType: "complete"`) before the token expires. |
| D19 | Protocol ≤ `2025-11-25` without an existing session: **only `initialize` is accepted**; any other request, notification, `ping` or GET is rejected at the HTTP level before a session or back-end process is created (§4.7.1, G12). |
| D20 | **Each route/path is a separate OAuth 2.0 protected resource**: own RFC 9728 metadata at `/.well-known/oauth-protected-resource/<path>`, own resource identifier (the route's canonical URI), and tokens must contain that resource in their audience (RFC 8707). A token for one path is rejected with 401 on another (§6). |
| D21 | **End-to-end protocol version negotiation** on single-back-end routes: the proxy is *not* in the version-matching business. Both legs always use the same version; the versions offered to the client are the intersection of (SDK-supported) ∩ (proxy-allowed, D22) ∩ (back-end-supported). If client and back end cannot agree, they cannot talk (§4.8). |
| D22 | The proxy **filters out protocol versions it does not understand itself** (configured allow-list, also bounded by the SDK), independent of what client and back end support. |
| D23 | **Aggregated route mode** (namespaced tools/prompts/resources of several back ends behind one endpoint) is a configurable option; for this mode the concept of **version matching** between the client-facing version and differing back-end versions is kept alive. Default and details to be decided later. |
| D24 | **One YAML configuration file per back-end MCP server** (deployment unit), in a configuration directory; a separate main file holds global settings (listen, TLS, auth issuer/keys, inspector, aggregated routes). `SIGHUP` reloads the directory (§7). |
| D25 | Each back end has a **namespace** that is used both as its **path segment** (`/mcp/<namespace>`) and as its **tool/prompt prefix** in aggregated routes. Set in the back end's config file; **default: the MCP server name** (`serverInfo.name` from the probe). |
| D26 | **All back ends are probed at start-up** (versions *and* catalog: tools, prompts, resources, resource templates); results are cached per back end. Lazy probing for expensive back ends is a possible later per-back-end option (§4.8.2). The cache is **invalidated and the back end re-probed** when a `*/list_changed` notification from that back end is seen, and optionally when a configured **cache lifetime** expires. Stateless list requests and `server/discover` are **answered from the cache** (§4.8.2a). |

Terminology: *client* = the MCP client connecting to the proxy; *back end* = the MCP server
process the proxy spawns; *front session* = `*mcp.ServerSession` facing the client; *back session* =
`*mcp.ClientSession` facing the back end.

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
| HTTP headers visible to inspector | `RequestExtra.Header` on every server-side request | ✅ |
| Inspector controls connection lifetime | `ServerSession.Close()` (`mcp/server.go:2210`), `ClientSession.Close()`, `ServerSession.Wait()`; `StreamableHTTPOptions.SessionTimeout` | ✅ |

### 2.1 Limitations / gaps found

| ID | Gap | Impact | Proposed handling |
|---|---|---|---|
| G1 | Typed param/result structs have no catch-all for unknown JSON fields (only `_meta` is preserved). | Vendor extensions outside `_meta` are silently dropped in transit. | Accept for now; document. Inspector gets `Raw` only as re-marshalled typed value. |
| G2 | Requests for unregistered methods are rejected **before** middleware (`checkRequest`, `mcp/shared.go`). Custom methods can be registered only for **C→S** (`AddReceivingCustomMethod`, `mcp/server.go:2360`; `AddSendingCustomMethod`/`CallCustomMethod`, `mcp/client.go:1725`). There is no S→C custom method or custom notification support. | Unknown/custom methods are not proxied unless explicitly configured. | Configurable allow-list of custom C→S methods (registered with `json.RawMessage`-based params/results). S→C custom traffic: unsupported (see G3). |
| G3 | **No public generic "send notification" API** on `ServerSession`/`ClientSession`. Public senders exist only for some: `ServerSession.Log`, `NotifyProgress`, `NotifyElicitationComplete`, `Server.ResourceUpdated` (server-wide, subscription based); `ClientSession.NotifyProgress`; `Client.AddRoots/RemoveRoots` (emit `roots/list_changed`). `tools\|prompts\|resources/list_changed` are only emitted server-wide by `Server.AddTool/RemoveTools` etc. | Forwarding back-end `*/list_changed` to exactly one front session is not directly possible. | **Decided (D10):** per-session `mcp.Server` instance mirroring the back end; the SDK emits `list_changed` / `resources/updated` itself when the mirror is synced. `roots/list_changed` (C→S) via `Client.AddRoots/RemoveRoots` on the per-session back `mcp.Client`. |
| G4 | Front-end capabilities are computed by the proxy's `mcp.Server` (`Server.capabilities()`, `mcp/server.go:660`), not the back end's. | Client would see wrong capabilities. | Middleware rewrites `InitializeResult` (and `server/discover` result) after `next`, copying the back end's capabilities/serverInfo/instructions. |
| G5 | Back-end `mcp.Client` advertises client capabilities (sampling, elicitation, roots) based on its own options. | Back end would see wrong client capabilities. | Back session is created *after* the front `initialize` arrives; `ClientOptions.Capabilities` set from the front client's `InitializeParams.Capabilities`. |
| G6 | `getServer(*http.Request)` is invoked on **every** HTTP request (`streamable.go:407`, `:716`), not only on session creation. | Must be cheap; must not spawn processes. | Back ends are spawned lazily from middleware on `initialize`, never in `getServer`. |
| G7 | No public per-session close hook (`ServerSessionOptions.onClose` is unexported). | Need to notice front-session termination. | Goroutine per session: `ss.Wait()` → tear down back end, call `OnSessionClose`. |
| G8 | Protocol `2026-07-28` is **sessionless** (no `initialize`, per-request `_meta` protocol version, `server/discover`; `mcp/server.go:2004ff`). | "One process per session" (D3) has no natural session boundary for new-protocol clients, esp. with `Stateless: true`. | **Decided (D11–D13):** new-protocol traffic is stateless with one back end per HTTP connection. See §4.7. |
| G9 | `StreamableHTTPOptions.Stateless` is per handler, not per request. A new-protocol client hitting a *stateful* handler without `Mcp-Session-Id` creates a fresh retained session per request (`serveStatefulPOST`, `streamable.go:689ff`) that lives until `SessionTimeout`. | Resource exhaustion; wrong semantics. | Version dispatcher in front of two handlers per route (§4.7). |
| G10 | Stateless servers cannot send S→C requests. In `2026-07-28` these are replaced by multi-round-trip results (`inputRequests` + `requestState`, SEP-2322). The SDK bridges only *new handler → old client* (`serverMultiRoundTripMiddleware`, `mcp/mrtr.go:115`), not *old back end → new client*. | A pre-2026 stdio back end sending `elicitation/create`/`sampling/createMessage`/`roots/list` during a call cannot reach a stateless client. | **Decided (D14):** don't advertise these capabilities to the back end; reverse bridge is future work (§4.7.4). |
| G11 | `Server.AddTool` **panics** on malformed input/output schemas (`mcp/server.go:318`). | A buggy or malicious back end could crash the proxy via `tools/list`. | Validate every mirrored tool before `AddTool`; reject/skip invalid ones (and report to the inspector). |
| G12 | Requests before `initialize` (protocol ≤ 2025-11-25, no `Mcp-Session-Id`). Verified behaviour: **GET** → 400 without session ID, 404 for unknown/closed session, 403 on user mismatch (`serveStatefulGET`, `streamable.go:647`; `lookupSession`, :627); stateless GET → 405. **POST** of a non-`initialize` call → a new session is created, the legacy init gate (`ServerSession.handle`, `mcp/server.go:~2063`) answers with a **JSON-RPC error inside HTTP 200**, then the uninitialized session is closed (#578). **`ping` is answered and notifications are accepted** (`checkInitialized`, `mcp/server.go:1650`, is a no-op TODO). Stateless mode **synthesizes** initialize state for old-protocol requests (`ephemeralConnectOpts`, :523). | A client could reach the proxy (and, with a naive design, spawn a back end) without initialization; rejection is not at the HTTP level. | Enforced by the proxy's dispatcher (D19, §4.7.1). |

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
                   │                   ▼    (one per front session)                     │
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

// ConnInfo is transport-level information about a connecting client that the
// inspector may use. For HTTP it is derived from the request; custom
// transports fill in what they have.
type ConnInfo struct {
    Transport  string            // "http", "custom:<name>"
    RemoteAddr string
    TLS        *tls.ConnectionState
    Headers    http.Header       // headers of the request that created the session
    Route      string            // backend route name (path-based routing)
    Attributes map[string]any    // transport-specific extras
}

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

type SessionInfo struct {
    SessionID   string
    Route       string
    Auth        *authz.Info
    ClientInfo  ClientInfo           // name/version from client initialize
    ClientCaps  json.RawMessage      // client capabilities to mirror (G5)
}

// Backend creates back-end sessions. The stdio implementation spawns one
// process per call to Open (D3).
type Backend interface {
    Name() string
    Open(ctx context.Context, si SessionInfo, h Handlers) (BackendSession, error)
}

// Handlers receives S→C traffic from the back end; implemented by the core.
type Handlers interface { /* CreateMessage, Elicit, ListRoots, Notify ... */ }

type BackendSession interface {
    Session() *mcp.ClientSession          // used only inside package proxy
    InitializeResult() *mcp.InitializeResult
    Close() error
    Done() <-chan struct{}                // closed when the process exits
}

// Router selects the backend for a request; single-backend and path-based
// implementations (D4).
type Router interface {
    Route(r *http.Request) (route string, b Backend, ok bool)
}
```

`backend/stdio` configuration: command, args, working directory, environment
(explicit allow-list, no inheritance by default), `TerminateDuration`, `MaxLineLength`,
optional stderr capture to the proxy log.

---

## 4. Message flows

All inspector calls go through one function in `proxy` that converts SDK values to
`inspect.Message`, applies the `Verdict`, and converts back (§5).

### 4.1 Session establishment (protocol ≤ 2025-11-25)

1. HTTP request passes TLS, rebinding protection, OAuth2 (`RequireBearerToken` with our
   verifier) → `TokenInfo` in request context.
2. `StreamableHTTPHandler` creates a front session on the route's `mcp.Server`.
3. Front receiving middleware sees `initialize`:
   1. Build `SessionContext` (headers, `authz.Info` from `Extra.TokenInfo.Extra`, `ConnInfo`).
   2. `Inspector.OnSessionOpen` — may reject (→ JSON-RPC error, session closed).
   3. `Inspector.Inspect` on the `initialize` request (C→S).
   4. `Backend.Open` → spawn process, back `mcp.Client` with mirrored client capabilities (G5),
      `Client.Connect` performs back-end initialize.
   5. Call `next` (lets the SDK complete front-session state), then replace capabilities,
      `serverInfo` (policy: back end's or proxy's), `instructions` with the back end's (G4).
   6. `Inspector.Inspect` on the result (response, S→C).
   7. Start watcher: `select { ss.Wait(); backend.Done(); ctx.Done() }` → teardown (§4.5).
4. `notifications/initialized` is handled by the SDK on both legs independently.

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

The `SessionContext` used here carries the headers captured at session creation and the most
recent C→S request's headers (no HTTP request exists for S→C traffic).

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

Triggers: client closes / HTTP DELETE / `SessionTimeout`; back-end process exits;
`Verdict.Terminate`; `SessionContext.Terminate(reason)` called asynchronously by the inspector;
proxy shutdown. In every case the core closes **both** sessions (front `ServerSession.Close`,
`BackendSession.Close` → stdin closed, SIGTERM after `TerminateDuration`) and calls
`Inspector.OnSessionClose(reason)` exactly once.

### 4.6 Per-session server instance and mirroring (D10)

- `getServer(r)` is called on **every** HTTP request, and **twice** for the request that creates a
  session (version check at `streamable.go:407`, creation at `:716`). Therefore:
  - request carries `Mcp-Session-Id` → return the session's existing `*mcp.Server` from the session table;
  - no session ID → create a new, empty `*mcp.Server`, memoised in the request context (an outer
    `http.Handler` installs a holder), so both calls get the same instance. Creation is cheap; no
    back end is started here (G6).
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
- Capabilities (G4) are set via `ServerOptions.Capabilities` when the per-session server is created
  lazily for the first time the back-end result is known; the `InitializeResult` rewrite in
  middleware remains as a fallback.
- The per-session server and its back end are discarded together on teardown (§4.5).

### 4.7 Stateless operation for `2026-07-28` clients (D11, D12)

#### 4.7.1 Dispatch

```
             ┌─ MCP-Protocol-Version >= 2026-07-28 ─► StreamableHTTPHandler{Stateless: true}
request ─► dispatcher                                   (getServer: fresh per-request server)
             └─ absent / older ───────────────────────► StreamableHTTPHandler{Stateless: false}
                                                        (per-session server, §4.6)
```

The dispatcher sits after TLS/auth and before the SDK handlers (G9). The front-end
`SupportedProtocolVersions` is the same for both. The stateless handler never issues an
`Mcp-Session-Id`; the proxy never initiates a session towards new-protocol clients.

**Old-protocol requests without a session (D19, G12).** For requests whose
`MCP-Protocol-Version` is absent or ≤ `2025-11-25` and that carry no `Mcp-Session-Id`, the
dispatcher only lets a single-message POST whose method is `initialize` through to the stateful
handler. Everything else is rejected at the HTTP level **before** the SDK creates a session and
before any back-end process exists:

| Request without session | SDK behaviour (verified) | Proxy |
|---|---|---|
| POST `initialize` | creates session | pass |
| POST other request | new session, JSON-RPC error in HTTP 200, session discarded | **reject** (proposed 400) |
| POST `ping` | answered | **reject** |
| POST notification / response | accepted (202) | **reject** |
| GET | 400 | reject (already safe in SDK; dispatcher rejects first for uniformity) |
| DELETE | 400 | reject (already safe in SDK) |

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
3. The first request that needs a back end (e.g. `tools/call`, `resources/read`, `prompts/get`,
   `subscriptions/listen`) starts it: `Inspector.OnSessionOpen` → spawn → back client connect
   with the request's protocol version (D21). Later requests on the same connection reuse it;
   concurrent HTTP/2 streams share it (the back end handles concurrent requests).
4. `getServer` still returns a fresh `mcp.Server` per request (stateless handler, memoised per
   request, §4.6); its forwarding middleware routes to the connection's back end.
5. **Connection closed** (by the client, a network failure, or the server's idle timeout) →
   cancel all in-flight forwarded calls (`notifications/cancelled` to the back end), stop the
   back end immediately, `OnSessionClose`. There is nothing to resume for stateless clients.
6. Token rules (§6.1) apply per request/stream as before; the connection's back end is also
   stopped when the inspector terminates the session.

Inspector `SessionContext` for stateless traffic: `ID()` is a proxy-generated connection ID;
`OnSessionOpen/OnSessionClose` bracket the back-end process lifetime.

**Connection = client is an assumption with caveats:**
- An intermediary (reverse proxy, load balancer, TLS terminator) may pool connections, so
  requests of *different* clients can arrive on one TCP connection.
- Even for direct connections, each request carries its own token.

Proposed mitigation (open question 19): bind the connection's back end to the client identity of
the first request that started it (`iss`, `sub`, `client_id`, §6). A request on the same
connection with a different identity does not reuse that back end. Two client instances of the
same user behind a pooling intermediary would still share a back end; deployments with such
intermediaries should be documented (or configured) accordingly.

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

#### 4.7.4 Future work: emulating a stateful back end for stateless clients (G10)

Kept open, not part of the first version. Idea: when a pre-2026 back end issues an S→C request
(e.g. elicitation) during a forwarded call, the proxy returns an input-required result to the
client with a `requestState` that is a signature/MAC over the previous request, the client
instance identity and authorization-derived data, plus an expiry. The client's retry with
`inputResponses` is matched to the parked back-end call by verifying that signature, then the
answer is delivered to the back end. This requires the back end to outlive the HTTP request while a call is parked; with
per-connection back ends (§4.7.2) that holds only if the retry uses the same connection, so this
must be designed together with §4.7.2.
The SDK only bridges the opposite direction (`serverMultiRoundTripMiddleware`, `mcp/mrtr.go:115`).
With D21 this is only relevant for aggregated routes (D23).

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

`backendSupported` is learned by probing, per route:

| Trigger | Action |
|---|---|
| Proxy start-up | Probe every route before accepting traffic on it. |
| Unexpected version | A back end answers with a version not in `backendSupported` (or rejects one that is): finish/reject the current request per D21, mark the route for re-probing. |
| `SIGHUP` | Re-probe all routes (and reload configuration). Existing sessions keep their negotiated version; new sessions/requests use the new result. |

Probe procedure (one short-lived back-end process per step, no client data involved):
1. Connect with the newest allowed version ≥ `2026-07-28`: the SDK client issues
   `server/discover`; if supported, the result lists all supported versions.
2. Otherwise (or additionally for the legacy versions): one `initialize` per allowed legacy
   version, newest first; a version is supported if the back end echoes it.
3. On the newest common version: list the complete **catalog** (all pages of `tools/list`,
   `prompts/list`, `resources/list`, `resources/templates/list`) and record `serverInfo` and
   capabilities (D26).

For now all back ends are probed eagerly at start-up (D26). Should that prove too expensive for
some back ends, a per-back-end `probe: lazy` option (probe on first use) can be added later.

A route whose probe fails (process does not start, no common version) is not served (requests
fail with 503) and is re-probed on the next trigger. Probe results and changes are logged and
reported to the inspector (optional hook).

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
versions; version *matching* (and D14 / §4.7.4) applies here. Names are prefixed with each
member's namespace (D25), e.g. `fs__read_file` (separator to be fixed; the result must satisfy
the SDK's tool-name rules, `validateToolName`). Namespace collisions are a configuration error
detected at load time. Design details and the default route mode are to be decided later.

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
}

// SessionContext is the inspector's view of the session.
type SessionContext interface {
    ID() string
    Route() string                 // which backend
    Conn() frontend.ConnInfo       // transport info, initial headers
    Headers() http.Header          // headers of the current HTTP request, if any
    Auth() *authz.Info             // nil if auth disabled
    ClientInfo() (name, version string)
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

type Error struct {
    Code    int64  // JSON-RPC error code; default -32600-range proxy code
    Message string
    Data    json.RawMessage
}

type Inspector interface {
    // OnSessionOpen is called before the backend is started. Returning an
    // error rejects the session.
    OnSessionOpen(ctx context.Context, s SessionContext) error
    // Inspect is called for every message in every direction (D5).
    Inspect(ctx context.Context, s SessionContext, m *Message) (Verdict, error)
    // OnSessionClose is called exactly once per opened session.
    OnSessionClose(ctx context.Context, s SessionContext, reason error)
}
```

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

## 6. Authorization API (`package authz`) — APIs only (D7)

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
// and mapping Scopes/Expiry/Subject to TokenInfo.Scopes/Expiration/UserID
// (UserID enables the SDK's session-hijacking protection).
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
refresh. The proxy does not relax its check: refreshed tokens without the route's audience get 401.

Every HTTP request (POST, GET, DELETE) is verified individually by the middleware; token
lifetime enforcement for long-lived streams and sessions is described in §6.1.

**Client identity — terminology.** Identity is derived **only from verified token claims**:
`iss`, `sub` (user), `client_id` (RFC 9068; `azp` for OIDC-style tokens) and the full claim set
in `Info.Claims`. The `clientInfo` name/version sent by the client (`initialize` or per-request
`_meta`) is **self-asserted** and exposed to the inspector as untrusted information only.
Identity is *not* used to select or share back-end processes (D12, D13); it is used for
(a) inspector policies — including the planned claim-based filtering, which is why claims are
evaluated per request — and (b) binding a resumed stateful session to the same `sub`
(`TokenInfo.UserID`, enforced by the SDK).

### 6.1 Token lifetime enforcement (D15–D18)

**Rule:** nothing — no response, notification, request, or SSE keep-alive — is ever sent on an
HTTP response stream after the token that authorized that stream has expired.

Definitions:
- *Stream* = the response of one HTTP request (POST response, possibly SSE; standalone GET SSE
  stream of older protocols; `subscriptions/listen` stream). With HTTP/2 several streams with
  different tokens may share one TCP connection; the unit of enforcement is the stream.
- *Stream deadline* = `exp` of the token presented with that HTTP request − `close_margin`
  (configurable, e.g. 5 s). It never changes: a client cannot refresh the token of a running
  request.
- *Session deadline* (older protocols only) = `exp` of the **latest** valid token presented on
  any request carrying the session's `Mcp-Session-Id` − `close_margin`. Refreshed tokens move it
  forward (D17). Tokens must belong to the same user (`TokenInfo.UserID`, checked by the SDK).

**At a stream deadline** (any protocol version):

| Stream kind | Action before the deadline passes |
|---|---|
| `subscriptions/listen` | Send the graceful-closure result (`resultType: "complete"`, `_meta` subscription ID) as required by the 2026-07-28 subscriptions spec, then end the stream. The forwarding middleware produces this result itself (it does not rely on SDK cancellation behaviour). |
| Pending request (e.g. long `tools/call`) | Cancel the forwarded back-end call: cancelling its context makes the SDK send `notifications/cancelled` to the back end (`mcp/transport.go:306ff`), giving it the chance to stop CPU-intensive work. Send a final JSON-RPC error response for the request (proposed code: proxy-specific "authorization expired"), so the client can tell this from a network drop, then end the stream. |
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
  # issuer / key provider settings are global; resource settings are per route (D20)
http:
  session_timeout: 30m
  max_request_body: 4MiB
  localhost_rebinding_protection: true
  # D22: versions the proxy understands; intersected with SDK and probed back-end versions
  supported_protocol_versions: ["2026-07-28", "2025-11-25", "2025-06-18"]
backends_dir: /etc/secproxy/backends.d
aggregates:                # optional, D23 (details later)
  - name: all
    path: /mcp/all
    members: [fs, git]     # back-end names; tools exposed as <namespace>__<tool>
    auth:
      resource: https://proxy.example/mcp/all
      required_scopes: [mcp]
inspector:
  type: passthrough        # concrete inspector supplied later
```

Per-back-end file (`backends.d/fs.yaml`):

```yaml
name: fs                   # unique back-end name (config identity)
namespace: fs              # D25: path segment + tool prefix; default = serverInfo.name from probe
expose:
  path: true               # own endpoint at /mcp/<namespace> (single mode, D21)
probe: eager               # eager (now) | lazy (possible later, D26)
cache_ttl: 0               # 0 = no expiry; e.g. 15m re-probes the catalog periodically (D26)
auth:
  resource: https://proxy.example/mcp/fs   # canonical URI, required in token aud (D20)
  resource_metadata_url: https://proxy.example/.well-known/oauth-protected-resource/mcp/fs
  required_scopes: [mcp]
backend:
  type: stdio
  command: /usr/bin/some-mcp-server
  args: []
  env: { LANG: C.UTF-8 }
  terminate_after: 5s
```

Refusing to start when TLS or auth is disabled *and* the listen address is non-loopback is
proposed as an additional safety net.

---

## 8. Module and dependencies

- `secproxy/go.mod`: `module <TBD>` (see §10), `go 1.25`, requires
  `github.com/modelcontextprotocol/go-sdk` from its canonical module path.
  The latest tag is `v1.8.0`; the local checkout is 45 commits newer. Choose either `v1.8.0`
  or a pseudo-version of commit `8dd5d6a` (the 2026-07-28 protocol support and
  `SupportedProtocolVersions` used above should be verified against the chosen version).
- No other dependencies planned for the skeleton (YAML config would add one, e.g.
  `gopkg.in/yaml.v3`; flags-only avoids it).

---

## 9. Testing strategy (for the implementation phase)

- Unit tests per package with `mcp.NewInMemoryTransports` replacing stdio and HTTP.
- End-to-end: proxy in front of an SDK example server (`examples/server/everything` built as a
  binary) via `CommandTransport`; client = SDK `StreamableClientTransport` with a test verifier
  and self-signed TLS cert (`httptest.NewTLSServer`).
- Inspector contract tests: Allow / Modify / Deny / Terminate in each of the four directions,
  async `Terminate`, `OnSessionClose` exactly once, back-end crash handling.

---

## 10. Open questions

1. ~~G3 – targeted notifications~~ → decided: D10.
2. ~~G8 – sessionless protocol~~ → decided: D11/D12.
3. ~~Back-end sharing between clients~~ → decided: never shared (D12, D13).
4. **Custom methods (G2)**: needed at all? If so, configured allow-list of C→S method names.
5. **Headers**: which are authoritative for the inspector — those at session creation, the current
   request's, or both (current design exposes both)?
6. **`serverInfo` / `instructions` exposed to the client**: pass back end's through, or present the proxy?
7. **Back-end process hardening**: environment allow-list, working dir, user/namespace/sandbox —
   in scope for the proxy or delegated to deployment?
8. **Module path** for `secproxy/go.mod`, and SDK version pin (tag vs. pseudo-version).
9. **Error codes** returned to clients on `Deny`/`Terminate` (reserve a proxy-specific range?).
10. **Token refresh within a stateful session**: a client may present a refreshed token with
    different claims/scopes on a resumed session. Same `sub`/`client_id` required (SDK `UserID`
    check); should changed claims re-run `OnSessionOpen`-style admission, or only be visible to
    per-message `Inspect`?
11. **Key management for the future `requestState` signature** (§4.7.4) — to be decided together
    with that feature.
12. **Pending request cut at its token deadline** (§6.1): confirm that a final JSON-RPC error
    response (sent while the token is still valid) is wanted, rather than silently ending the
    stream; and choose `close_margin` default and error code.
13. **Status code for pre-`initialize` requests** (D19): 400 Bad Request (transport spec, Session
    Management item 2: requests without a session ID other than initialization) is proposed;
    alternatively 404 to push clients into re-initialization. Optional JSON-RPC error body
    without `id`?
14. **Refresh without `resource`** (§6): report the go-sdk client's non-compliant refresh
    (no `resource` parameter) upstream, and/or document it as a known client interoperability
    issue?
15. **Aggregated route mode** (D23): namespace source decided (D25: config, default server
    name). Still open: default route mode, prefix separator, version matching rules, how
    claim-based filtering applies across back ends.
16. ~~Probing side effects~~ → decided: probe all back ends at start-up; `probe: lazy` later if
    needed (D26).
17. ~~Serving list requests from the cache~~ → decided: yes, with invalidation on
    `*/list_changed` and optional `cache_ttl` (D26, §4.8.2a).
18. ~~Namespace default~~ → decided: if the default `serverInfo.name` is invalid as a path segment
    or tool prefix, or collides with another namespace, the back end is not loaded until
    `namespace` is set explicitly in its config file (D25).
19. **Per-connection back ends and client identity** (D12, §4.7.2): bind a connection's back end
    to the identity (`iss`, `sub`, `client_id`) of the request that started it, so that a request
    with a different identity on the same connection (e.g. via a pooling intermediary) does not
    reuse it? What should happen then: a separate back end for that identity on the connection,
    or rejecting the request?
20. **Idle timeout for stateless connections**: `http.Server.IdleTimeout` now also bounds
    back-end lifetime. Default value?
