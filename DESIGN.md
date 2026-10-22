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
| D4 | Single back end now; **multiple back ends routed by HTTP path** must remain possible. Aggregation is not planned. |
| D5 | The inspector sees **all directions**: C→S requests, S→C responses, S→C requests, notifications in both directions. |
| D6 | HTTP front end: **TLS on** and **OAuth2 on** by default; each can be disabled for debugging. |
| D7 | Authorization: only **APIs** for token verification / key management now; implementation later. |
| D8 | Code lives in `./secproxy` as its own Go module, depending on the SDK via its normal module path. |
| D9 | Handling of differing protocol versions between client and back end is **deferred**. |
| D10 | **One `mcp.Server` instance per front session** — never shared between clients, to avoid leaking server-side state/resources. Its tool/prompt/resource set mirrors the session's back end (resolves G3, see §4.6). |
| D11 | Clients that negotiated **`2026-07-28` are served stateless/sessionless** (HTTP sessions are a transport artefact; stdio "sessions" are the process lifetime). Older versions are served stateful. Both on the same endpoint (resolves G8, see §4.7). |
| D12 | For stateless clients: **one back-end process per HTTP request**. Back-end processes are never shared between connections/clients — not even between client instances of the same user (claims, and hence future claim-based filtering, may differ per client instance). |
| D13 | Older-protocol clients: one back-end process per HTTP **session**; requests that resume an existing session (`Mcp-Session-Id`) reuse it, everything else gets a new process. |
| D14 | Stateless front request + possibly stateful back end: **`roots`, `sampling`, `elicitation` are not advertised** to the back end. Emulating stateful S→C exchanges is future work (§4.7.4). |
| D15 | **Every token is validated individually**, and nothing is ever sent on a stream whose token has expired (§6.1). |
| D16 | Long-running requests and SSE/listen streams cannot be refreshed: they are **closed right before their own token expires**, final messages are sent while the token is still valid, and pending back-end calls are **cancelled**. |
| D17 | Older-protocol sessions: a request with a **refreshed token updates the session lifetime**; without refresh in time the session is terminated, the back end is closed, and further requests get **404**. |
| D18 | Listen streams are ended with the spec's **graceful closure** (`resultType: "complete"`) before the token expires. |
| D19 | Protocol ≤ `2025-11-25` without an existing session: **only `initialize` is accepted**; any other request, notification, `ping` or GET is rejected at the HTTP level before a session or back-end process is created (§4.7.1, G12). |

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
| G8 | Protocol `2026-07-28` is **sessionless** (no `initialize`, per-request `_meta` protocol version, `server/discover`; `mcp/server.go:2004ff`). | "One process per session" (D3) has no natural session boundary for new-protocol clients, esp. with `Stateless: true`. | **Decided (D11–D13):** new-protocol traffic is stateless with one back end per HTTP request. See §4.7. |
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

#### 4.7.2 One back end per HTTP request (D12)

For every new-protocol HTTP request:

1. `getServer` returns a fresh, empty `mcp.Server` (memoised per request, see §4.6).
2. Front middleware: `Inspector.OnSessionOpen` → spawn back-end process → back client initialize
   (with reduced client capabilities, §4.7.3) → `Inspect` request → forward → `Inspect` result.
   No mirroring is needed: the forwarding middleware answers the single request directly, and
   capabilities come from the back end's `InitializeResult` via `ServerOptions.Capabilities`.
3. When the response is complete the back end is stopped and `OnSessionClose` is called.
   Exception: a `subscriptions/listen` stream keeps its own back end for the stream's duration;
   there the mirror of §4.6 is used so that back-end `list_changed` becomes a listen-stream event.

Inspector `SessionContext` for stateless traffic: `ID()` is a proxy-generated request ID;
`OnSessionOpen/OnSessionClose` bracket the back-end process lifetime, so the inspector controls
lifetime the same way in both modes. `Terminate` stops the back end and fails the request.

Cost: process start-up + initialize per request. Accepted for now (strongest isolation, no state
reuse between requests, claims may differ per request — see §6).

#### 4.7.3 Client capabilities towards the back end

`roots` and `sampling` are deprecated in `2026-07-28`; `elicitation` remains but needs a
server-initiated request. For a new-protocol (stateless) front request served by a back end that
may expect the stateful protocol, the back `mcp.Client` advertises **no** `roots`, `sampling`, or
`elicitation` capabilities, so a well-behaved back end will not issue S→C requests. Any S→C
request that arrives anyway is rejected with a JSON-RPC error (and reported to the inspector).

If the back end itself negotiates `2026-07-28`, it may return multi-round-trip `inputRequests`
(elicitation). These are passed through (back client created with
`MultiRoundTripOptions{Disabled: true}`) and inspected in both directions. Caveat: the client's
retry is a new HTTP request and hence reaches a *new* back-end process; this works only for back
ends that encode their continuation in `requestState` (as the stateless protocol intends).

#### 4.7.4 Future work: emulating a stateful back end for stateless clients (G10)

Kept open, not part of the first version. Idea: when a pre-2026 back end issues an S→C request
(e.g. elicitation) during a forwarded call, the proxy returns an input-required result to the
client with a `requestState` that is a signature/MAC over the previous request, the client
instance identity and authorization-derived data, plus an expiry. The client's retry with
`inputResponses` is matched to the parked back-end call by verifying that signature, then the
answer is delivered to the back end. This requires the back end to outlive a single HTTP request
while a call is parked, which conflicts with §4.7.2 and must be designed together with it.
The SDK only bridges the opposite direction (`serverMultiRoundTripMiddleware`, `mcp/mrtr.go:115`).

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

type Options struct {
    ResourceMetadataURL string        // advertised in WWW-Authenticate
    RequiredScopes      []string
    ClockSkew           time.Duration
    AllowMissingExpiry  bool
}

// FromContext / FromTokenInfo give the core access to *Info.
func FromTokenInfo(ti *auth.TokenInfo) *Info
```

The HTTP front end additionally serves RFC 9728 protected-resource metadata at
`/.well-known/oauth-protected-resource[/<route>]` via `auth.ProtectedResourceMetadataHandler`.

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

For stateless (2026-07-28) requests the back-end process belonging to the request is stopped
afterwards (§4.7.2).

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

```yaml
listen: ":8443"
tls:
  enabled: true            # --insecure-no-tls disables (debug only, loud warning)
  cert: /etc/secproxy/tls.crt
  key:  /etc/secproxy/tls.key
  min_version: "1.3"
auth:
  enabled: true            # --insecure-no-auth disables (debug only, loud warning)
  resource_metadata_url: https://proxy.example/.well-known/oauth-protected-resource
  required_scopes: [mcp]
  close_margin: 5s         # streams/sessions close this long before token exp (§6.1)
http:
  session_timeout: 30m
  max_request_body: 4MiB
  localhost_rebinding_protection: true
  supported_protocol_versions: ["2026-07-28", "2025-11-25", "2025-06-18"]
routes:                    # one entry = single-backend mode
  - name: default
    path: /mcp
    backend:
      type: stdio
      command: /usr/bin/some-mcp-server
      args: []
      env: { LANG: C.UTF-8 }
      terminate_after: 5s
inspector:
  type: passthrough        # concrete inspector supplied later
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
