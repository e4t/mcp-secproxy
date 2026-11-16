# Notes on the MCP Go SDK

mcp-secproxy is built on the MCP Go SDK, pinned to commit `c15e86b` (D35). This file lists the
SDK behaviour the proxy works around or relies on. Each entry is marked in the code with
`SDK workaround Sn` (or `SDK assumption Sn`) and the SDK commit it was found with, so that
`grep -rn "SDK workaround\|SDK assumption" --include=*.go .` finds all sites.

**When the SDK pin moves**, check every entry against the new version: remove workarounds that
are no longer needed, adjust those whose cause changed, and update the commit in the markers.

**Upstream status** is one of: *not reported*, *reported* (with link), *fixed in* (version),
*by design* (intended SDK behaviour, nothing to report).

## Workarounds

### S1 — A response can overtake the notifications sent before it

The SDK's JSON-RPC connection hands a response directly from its read loop to the waiting call,
but queues incoming notifications for a handler goroutine. A back end's progress notifications
for a request can therefore reach the proxy *after* that request's response, and would be lost
or arrive late at the client.
**Workaround:** a notification barrier counts notifications as they are read and as their
handling finishes; after each forwarded request the proxy waits until all notifications read so
far are handled (`Instance.AwaitNotifications`).
**Sites:** `backend/barrier.go`, `backend/backend.go`.
**Upstream:** not reported — a good candidate (ordering guarantee for notifications preceding a
response).

### S2 — `Add*` methods panic on invalid definitions

`Server.AddTool` (and the other `Add*` methods) panic instead of returning an error when a
definition is invalid, e.g. a tool's input schema is not an object schema.
**Workaround:** tools are validated on a throw-away server with `recover` during probing
(`ValidateTool`, G11); the mirror wraps every `Add*` call in `guard`.
**Sites:** `backend/probe.go`, `proxy/mirror.go`.
**Upstream:** not reported — candidate (an error-returning variant).

### S3 — Typed-nil params reach handlers

Requests without params (e.g. `tools/list`, `roots/list`) reach middleware with params that are
a typed nil pointer, on which `GetMeta`/`GetProgressToken` panic.
**Workaround:** `meta()` checks for typed nil via reflection; callers use it before calling
methods on params.
**Sites:** `proxy/inspection.go`, `proxy/aggforward.go`.
**Upstream:** not reported — candidate (nil-safe accessors, or non-nil empty params).

### S4 — The client sends `roots/list_changed` only for its own roots

The SDK client sends `notifications/roots/list_changed` only when roots are added to or removed
from the `Client` itself; there is no way to send it on behalf of someone else.
**Workaround:** toggling a placeholder root on the back-end client produces exactly one
notification; the back end's `roots/list` is answered by forwarding, so it never sees the
placeholder.
**Sites:** `proxy/backside.go` (single routes), `proxy/aggforward.go` (`notifyRootsChanged`).
**Upstream:** not reported — candidate (an explicit `NotifyRootsListChanged`).

### S5 — Spurious `list_changed` at the start of a listen stream

Entries added to a server while a session is attached are announced, debounced, as
`*/list_changed`. Filling a listen stream's mirror after the SDK attached the request would
announce the initial entries as a change.
**Workaround:** the mirror is filled before the SDK attaches the request (the front end tells
the proxy the method in advance).
**Sites:** `proxy/stateless.go` (`prepareListen`).
**Upstream:** by design, arguably — the proxy uses the mirror for a purpose the SDK does not
anticipate.

### S6 — Listen subscriptions are registered late

The SDK registers a `subscriptions/listen` subscription only when its listen handler runs, after
the proxy has prepared the mirror; a catalog change in between would not be notified.
**Workaround:** after the SDK's acknowledgment the mirror is synced once more; only real
differences cause notifications.
**Sites:** `proxy/stateless.go` (`sendingMiddleware`).
**Upstream:** not reported.

### S7 — `resultType` cannot be cleared

`ResultType` is promoted from an unexported embedded struct and cannot be set through
reflection; there is no exported setter.
**Workaround:** results that carry it are rebuilt through JSON without the field.
**Sites:** `proxy/aggforward.go` (`memberResult`).
**Upstream:** not reported — minor.

### S8 — Per-request and per-result protocol fields are filled only where absent

For 2026-07-28 (SEP-2575) the SDK client adds `protocolVersion`, `clientInfo` and
`clientCapabilities` to a request's `_meta` only if they are not already present, and the SDK
server adds its `serverInfo` to a result's `_meta` only if none is present. A proxy that
forwards `_meta` therefore passes on the other side's values: an old member would see a
2026-07-28 request, and a member's identity would reach the client behind an aggregate.
**Workaround:** on aggregates the fields are removed from requests to old members (`forMember`)
and from member results (`memberResult`).
**Sites:** `proxy/aggstateless.go`, `proxy/aggforward.go`.
**Upstream:** by design — the behaviour suits ordinary clients and servers.

## Assumptions

### S9 — Each SSE event is written with a single `Write`

The token-lifetime guard checks every write under a lock; it relies on the SDK writing each SSE
event with one `Write` call, so that cutting a stream never tears an event.
**Sites:** `frontend/httpfront/guard.go`.
**Recheck** when the SDK's SSE writer changes.

## Client-side issues (not worked around)

### S10 — Token refresh without `resource`

The SDK's OAuth client refreshes tokens through `golang.org/x/oauth2`, which does not send the
`resource` parameter (RFC 8707) on refresh, as the MCP authorization specification requires. The
proxy stays strict: tokens without its resource in `aud` are rejected (D38). Clients built on
the SDK need a custom token source (`NewTokenSource`). Documented as a client requirement in the
README.
**Upstream:** not reported — candidate (go-sdk client).
