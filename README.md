# mcp-secproxy

An MCP security proxy. It exposes MCP servers that speak stdio to clients over
**Streamable HTTP** with **TLS** and **OAuth 2.0**, and passes every message — in both
directions — through a pluggable **inspector** that can allow, modify or deny it, or end the
session.

```
MCP client ──HTTPS + bearer token──▶ mcp-secproxy ──stdio──▶ MCP server (one process per client)
                                        │
                                    inspector
```

- One endpoint per back end (`/mcp/<namespace>`), and optional **aggregated endpoints** that
  offer several back ends under one URL with namespaced tool names (`fs.read_file`); each
  endpoint is its own OAuth protected resource.
- Both MCP generations: **2025-11-25** (sessions) and **2026-07-28** (stateless). On a back
  end's own endpoint, client and back end always use the same version; the proxy does not
  translate messages between versions.
- Back ends are never shared between clients: one process per session (2025-11-25) or per
  connection and client identity (2026-07-28).
- Nothing is sent to a client after its token has expired.

Status: **milestone M3**: single-back-end and aggregated endpoints with the complete core, the
filters for instructions and descriptions, version steering with insist detection, change
notifications when a client's permissions change, elicitation for 2026-07-28 clients of
2025-11-25 back ends (cancel and replay), a metrics endpoint, and a pass-through inspector. Not
yet included: a policy inspector based on the Open Policy Agent, a Unix-socket transport and
back-end sandboxing (later). The design is described in [DESIGN.md](DESIGN.md).

## Building

Requires Go 1.25 or later.

```sh
make vendor    # fetch dependencies into ./vendor (once, and after dependency changes)
make build     # builds bin/mcp-secproxy
make test      # unit and end-to-end tests
make race      # tests with the race detector
```

The Makefile keeps the Go module and build caches inside the repository (`.gomodcache`,
`.gocache`); like `vendor/` and `bin/` they are not checked in.

The proxy is built on the MCP Go SDK at a pinned commit; SDK behaviour it works around or relies
on is listed in [docs/sdk-notes.md](docs/sdk-notes.md) — to be checked whenever the pin moves.

## Running

```sh
mcp-secproxy -config /etc/mcp-secproxy/secproxy.yaml
```

| Flag | Description |
|---|---|
| `-config <file>` | Main configuration file (default `/etc/mcp-secproxy/secproxy.yaml`). |
| `-check` | Validate the configuration and exit. |
| `-log-level` | `debug`, `info` (default), `warn`, `error`. |
| `-log-format` | `text` (default) or `json`; logs go to stderr. |
| `-insecure-no-tls` | Disable TLS — for debugging, on loopback addresses only. |
| `-insecure-no-auth` | Disable authorization — for debugging, on loopback addresses only. |

Signals: `SIGHUP` reloads the configuration and re-reads the TLS certificates and keys (back
ends are re-probed; running sessions continue; other listener, TLS and authorization settings
need a restart); `SIGINT`/`SIGTERM` shut down, closing all sessions and back-end processes.

The proxy needs no root privileges: run it as an unprivileged system user that can read its
configuration and TLS key (e.g. key owned by `root:mcp-secproxy`, mode `0640`). After a
certificate renewal, send `SIGHUP` (`systemctl reload`) — new connections get the new
certificate, open sessions are kept. Back ends run as the proxy's user.

### Minimal configuration

`/etc/mcp-secproxy/secproxy.yaml`:

```yaml
tls:
  cert: /etc/mcp-secproxy/tls.crt
  key: /etc/mcp-secproxy/tls.key
auth:
  issuer: https://auth.example.com/realms/mcp
```

`/etc/mcp-secproxy/backends.d/fs.yaml`:

```yaml
namespace: fs
auth:
  resource: https://mcp.example.com/mcp/fs
  required_scopes: [mcp]
backend:
  command: /usr/bin/mcp-server-filesystem
  args: [/srv/data]
```

Clients then use `https://mcp.example.com/mcp/fs` as the MCP server URL. To offer several back
ends under one URL, add an aggregate to the main file:

```yaml
aggregates:
  - name: all
    path: /mcp/all
    members: [fs, git]
    auth:
      resource: https://mcp.example.com/mcp/all
      required_scopes: [mcp]
```

All settings are described in the [configuration reference](docs/configuration.md); a commented
example is in [`examples/`](examples). The [testing guide](docs/testing-guide.md) walks through
a first setup with an existing MCP server — directly on localhost without TLS and OAuth, then
with TLS and Keycloak.

## How it works

- **Start-up.** Every back end is started briefly to learn which protocol versions it supports
  and what it offers (tools, prompts, resources). The result is cached and refreshed when the
  back end reports a change (`list_changed`), when `cache_ttl` expires, or on `SIGHUP`.
- **2025-11-25 clients** get a session: the proxy starts a back-end process for it and keeps it
  for the session's lifetime. A session ends on `DELETE`, when its back end exits, when its
  token expires without refresh, or after `grace_period` without any activity; later requests
  get 404, and the client starts a new session. Without a session only `initialize` is accepted.
- **2026-07-28 clients** are served statelessly. Discovery and lists are answered from the
  cache; the first request that needs the back end starts a process for the client's connection
  and identity, which ends with the connection.
- **Protocol versions.** Where a back end speaks both versions, 2026-07-28 clients are steered
  to the preferred version (default 2025-11-25); a client that insists — it comes back with
  2026-07-28 instead of falling back — is then served with it (`insist_detection`). 2025-11-25
  clients are always accepted.
- **Changing permissions.** When a refreshed token changes what the inspector lets a client see,
  the client gets `list_changed` (in its session, or on its `subscriptions/listen` streams).
- **Elicitation for 2026-07-28 clients of 2025-11-25 back ends** (aggregated endpoints, opt-in
  per back end with `elicitation_replay`): the back end's call is cancelled, the client gets the
  question as an input request, and when it repeats the call with the answer, the call is
  replayed and the question answered from the stored answers. Only for tools that are safe to
  repeat. The answers travel in an encrypted, authenticated `requestState`.
- **Aggregated endpoints** route each request to the member it names (`fs.read_file` →
  `read_file` on `fs`; resources by URI). A member's process is started for a client only when
  a request needs it. Members may speak different protocol versions; the
  [configuration reference](docs/configuration.md#aggregates) describes how versions, sessions
  and a member that ends are handled.
- **Inspector.** Every request, response, error and notification is shown to the inspector, in
  both directions, before it is passed on — on aggregated endpoints per member and with the
  member's original names. Denied messages get a JSON-RPC error; see
  [Error codes](#error-codes). To know which tools a client may see (for its instructions and
  descriptions, and `SessionContext.VisibleCatalog`), the proxy also has the inspector evaluate
  the cached lists itself (messages marked `Synthetic`). The inspector API is in package
  [`inspect`](inspect); so far the `passthrough` inspector is shipped.
- **Metrics** in the Prometheus text format, on a separate optional listener with optional TLS
  and client-certificate or bearer-token authorization (see the
  [configuration reference](docs/configuration.md#metrics)).

### Token lifetime

Every HTTP request is authorized with its own token. A response stream (a long-running call, a
standalone SSE stream, or a 2026-07-28 `subscriptions/listen` stream) cannot be refreshed, so it
is closed `close_margin` (default 5 s) before its token expires:

- a pending request receives a final JSON-RPC error **-31003** ("request cancelled: the
  authorization token used for this request expires; refresh the token and retry"), and the
  back end is told to cancel the work;
- a `subscriptions/listen` stream is ended gracefully;
- a standalone SSE stream is ended; the client reopens it with a fresh token.

A 2025-11-25 session lives as long as its client keeps presenting valid tokens: each request
with a refreshed token extends it. Requests with a token that has less than `close_margin`
left are rejected with 401. After a token has expired, nothing more is written to a stream it
authorized.

### Error codes

| Code | Meaning |
|---|---|
| -31001 | Denied by the inspector; the session continues. |
| -31002 | Session terminated by the inspector. |
| -31003 | Request cancelled because its authorization token expires. |
| -31004 | Session closing: a member of an aggregated endpoint ended; finish pending work and start a new session. |

HTTP status codes: 400 for requests without a session that are not `initialize`, 401 for
missing or invalid tokens (with a `WWW-Authenticate` header pointing to the protected-resource
metadata), 403 for insufficient scopes, a token change the inspector denies, or a new session
the inspector rejects (with error -31001 in the body), 404 for unknown or ended sessions, 503 if
the back end is not available.

## Requirements for clients

- **The `resource` parameter in every token request, including refreshes.** Each endpoint is a
  separate OAuth protected resource, and tokens must carry its URI in their audience, as the MCP
  authorization specification requires (RFC 8707). Clients that omit `resource` when refreshing
  a token may get a token without that audience; it is then rejected with 401. Clients built on
  the Go MCP SDK need a custom token source for this (`NewTokenSource`), because
  `golang.org/x/oauth2` does not send `resource` on refresh.
- **Access tokens as JWTs** (RFC 9068) signed by the configured issuer, with `sub`, `exp`, the
  endpoint in `aud`, and preferably `client_id`.
- Clients should refresh tokens well before they expire; a running call or stream ends
  `close_margin` before its token's expiry.

## Deployment notes

- **Intermediaries.** For 2026-07-28 clients a back-end process belongs to one connection and
  client identity. Reverse proxies, load balancers or gateways that pool or multiplex
  connections of several clients make client instances with the same identity
  indistinguishable — they then share a back end — and the end of a connection no longer means
  that a client went away. Where isolation between client instances matters, let clients
  connect directly, or configure the intermediary not to share upstream connections between
  clients.
- **Changing tool lists.** 2026-07-28 clients see the cached catalog. Back ends whose tools
  change without sending `list_changed` should get a `cache_ttl`. Changes a back end makes for
  one client only (e.g. tools added by a call) are not visible to stateless clients.
- **Back ends.** Back ends are started with a plain exec, with exactly the configured
  environment. Run the proxy as an unprivileged user; sandboxing of back ends is planned.
- **Protocol versions.** On a back end's own endpoint, a client and a back end that have no
  protocol version in common cannot talk; the client gets the SDK's standard rejection. On
  aggregated endpoints members that speak only 2026-07-28 do not get sampling, elicitation and
  roots, nor do 2025-11-25-only members serving 2026-07-28 clients — except elicitation through
  cancel and replay where enabled. Versions older than 2025-11-25 are not supported.
- **Cancel and replay** repeats the work a tool did before its question; it is therefore limited
  to tools annotated `readOnlyHint`/`idempotentHint` (hints set by the back end) or explicitly
  listed. A replay may run on a back-end process with different state and need not ask the same
  question again. After a proxy restart, pending questions are simply asked again.

## License

MIT — Copyright SUSE LLC. See [LICENSE](LICENSE).
