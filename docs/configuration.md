# Configuration reference

mcp-secproxy reads a **main file** with global settings and **one file per back end** in a
directory (`backends_dir`). All files are YAML; unknown keys are errors, so typos are caught at
start-up. `mcp-secproxy -check -config <file>` validates a configuration without starting the
proxy. A complete example is in [`examples/`](../examples).

Durations are written as Go durations (`500ms`, `30s`, `5m`, `1h`); sizes as a number of bytes
or with a unit (`512KiB`, `4MiB`, `1GiB`, or decimal `KB`, `MB`, `GB`).

`SIGHUP` re-reads all files: back ends are re-probed, added back ends and aggregates get
endpoints, removed or changed ones are retired (running sessions continue). TLS certificates and
keys (`tls.cert`/`tls.key`, `metrics.tls.cert`/`metrics.tls.key`) are read again, so a renewed
certificate is used for new connections without a restart; if the files cannot be read (e.g. a
renewal is only half done), the error is logged and the current certificate stays in use. Other
listener, TLS and authorization settings take effect after a restart.

## Main file

### Top level

| Key | Default | Description |
|---|---|---|
| `listen` | `:8443` | Listen address `host:port`. |
| `backends_dir` | `backends.d` | Directory with the back-end files; relative to the main file. |
| `aggregates` | `[]` | Aggregated endpoints, see [below](#aggregates). |
| `metrics` | disabled | Metrics endpoint, see [below](#metrics). |

### `tls`

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | TLS on the listener. `--insecure-no-tls` disables it. |
| `cert`, `key` | — | PEM certificate (chain) and private key. Required when TLS is enabled. |
| `min_version` | `"1.3"` | `"1.2"` or `"1.3"`. |

### `auth`

OAuth 2.0 bearer-token authorization with JWT access tokens (RFC 9068).

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | `--insecure-no-auth` disables authorization. |
| `issuer` | — | Issuer identifier (exact `iss`), an `https` URL. Required when enabled. |
| `jwks_uri` | discovered | URL of the key set. By default taken from the issuer's metadata (RFC 8414 or OpenID Connect discovery, tried in the order the MCP specification prescribes). |
| `algorithms` | `[RS256, ES256, EdDSA]` | Accepted signature algorithms; any of `RS/PS/ES 256/384/512` and `EdDSA`. `none` and symmetric `HS*` are never accepted. |
| `jwks_refresh` | `1h` | Keys are reloaded when older than this, and on an unknown key ID (at most once per minute). |
| `clock_skew` | `0s` | Tolerance for `exp`, `nbf` and `iat`. |
| `close_margin` | `5s` | Streams are closed this long before their token expires, stateful sessions half as long before (see [Token lifetime](../README.md#token-lifetime)). Must be much smaller than the token lifetime; shorter lifetimes than 10× this value are logged. Tokens with less remaining lifetime are rejected with 401. |

**Start-up safety net:** if TLS or authorization is disabled, `listen` must be a loopback
address (`127.0.0.1`, `::1`, `localhost`); otherwise the proxy refuses to start.

### `http`

| Key | Default | Description |
|---|---|---|
| `grace_period` | `5m` | A stateful session without any active request or stream is kept this long so the client can resume it; then it is closed (later requests get 404). |
| `idle_timeout` | `120s` | Idle keep-alive connections are closed after this time. For stateless (2026-07-28) clients this also ends the connection's back-end process. |
| `read_header_timeout` | `10s` | Time to read request headers. |
| `read_timeout` | `30s` | Time to read a request body. |
| `max_request_body` | `4MiB` | Maximum request body; larger requests get 413. |
| `tcp_keepalive` | `{idle: 30s, interval: 10s, count: 3}` | TCP keepalive probes; dead peers are detected after about a minute. |
| `localhost_rebinding_protection` | `true` | Reject requests to a loopback listener whose `Host` header is not a loopback name (DNS rebinding). |
| `supported_protocol_versions` | `["2026-07-28", "2025-11-25"]` | MCP versions offered to clients; only these two are allowed. |
| `preferred_protocol_version` | `"2025-11-25"` | If a back end supports both versions, 2026-07-28 clients are steered to this one (unless they insist, see below). 2025-11-25 clients are always accepted directly. |
| `insist_detection` | `{retry_window: 60s, remember: 24h, max_entries: 10000}` | Recognising 2026-07-28 clients that insist on that version while 2025-11-25 is preferred: such a client is rejected at first; if it comes back with 2026-07-28 within `retry_window` (instead of falling back), it is served with that version, and remembered for `remember` after its last request. Clients are told apart by token identity plus their self-reported name. At most `max_entries` clients are tracked; when full, the oldest record is dropped. |

### `request_state`

Keys for the `requestState` tokens of cancel and replay (`elicitation_replay`). The keys are
random and held only in memory; after a restart, outstanding tokens no longer verify and the
client is simply asked again.

| Key | Default | Description |
|---|---|---|
| `max_age` | `15m` | Validity of a `requestState` token: how long a client may take to answer. |
| `key_lifetime` | `1h` | Key lifetime: a key signs for `key_lifetime − max_age`, then a new one is made; it verifies until it is `key_lifetime` old. Must be at least twice `max_age`. |

### `inspector`

| Key | Default | Description |
|---|---|---|
| `type` | `passthrough` | Name of the compiled-in inspector; `passthrough` is the only one shipped so far. Changing it requires a restart. |
| `settings` | `{}` | Passed to the inspector unchanged. |

### `metrics`

Metrics in the Prometheus text format at `/metrics`, on a listener of its own. Labels name
routes, back ends, methods and outcomes — never clients.

```yaml
metrics:
  listen: 127.0.0.1:9464
  tls:
    enabled: true                # cert/key default to the main listener's
  auth:
    client_ca: /etc/mcp-secproxy/scraper-ca.pem
    bearer:
      resource: https://mcp.example.com/metrics
      required_scopes: [metrics]
```

| Key | Default | Description |
|---|---|---|
| `listen` | — | Address of the metrics listener; empty disables the endpoint. Must differ from `listen`. |
| `tls.enabled` | `false` | TLS on the metrics listener; `--insecure-no-tls` disables it. |
| `tls.cert`, `tls.key` | main listener's | Certificate and key. |
| `auth.client_ca` | — | PEM file of CA certificates: a client certificate issued by one of them grants access (requires TLS). |
| `auth.bearer.resource` | — | JWT bearer tokens from the configured issuer grant access if they carry this value in `aud` (requires `auth` to be enabled). For Prometheus use an `oauth2` client-credentials scrape configuration. |
| `auth.bearer.required_scopes` | `[]` | All of these scopes are required; otherwise 403. |

Either a client certificate or a token suffices. On a non-loopback address TLS and at least one
method are required, as for the main listener; `--insecure-no-auth` removes metrics
authorization (loopback only).

Metrics (all prefixed `mcp_secproxy_`): `build_info`, `sessions` (open sessions and stateless
client bindings), `sessions_opened_total`, `sessions_rejected_total`, `sessions_closed_total` (by
reason: `client-closed`, `connection-closed`, `grace-expired`, `token-expired`,
`backend-exited`, `member-exited`, `terminated`, …), `requests_total`,
`inspector_verdicts_total` (modify, deny, terminate, error), `error_responses_total`,
`synthetic_inspections_total`, `credential_updates_total`, `backend_events_total`
(`instance-started`, `instance-exited`, `probe-failed`, …), `catalog_probes_total`,
`token_deadline_cuts_total`, `insist_detections_total`, `insist_tracked_clients`.

### `aggregates`

An aggregated endpoint offers several back ends ("members") under one URL. Their tools and
prompts are named `<namespace>.<name>` (e.g. `fs.read_file`); resource names get the same
prefix, resource URIs stay unchanged. Each aggregate is its own OAuth protected resource.

```yaml
aggregates:
  - name: all
    path: /mcp/all
    members: [fs, git]
    title: All tools
    auth:
      resource: https://mcp.example.com/mcp/all
      required_scopes: [mcp]
```

| Key | Default | Description |
|---|---|---|
| `name` | — | Unique name; `A–Z a–z 0–9 _ -`. Reported as `serverInfo.name`. |
| `path` | — | Absolute endpoint path, e.g. `/mcp/all`; must not collide with another aggregate or a back end's own endpoint. |
| `members` | — | Back-end names. Their order decides which member serves a resource URI that several offer (the first; the others' entries are hidden and reported to the inspector). |
| `title` | — | Reported as `serverInfo.title`. |
| `description` | member list | Reported as `serverInfo.description`. By default `Members: <namespace>: <name> <version>, …`, listing only members with entries the client may see. |
| `auth` | — | As for back ends, see [`auth` (per back end)](#auth-per-back-end). |

How aggregates behave:

- **Members** are started per client and only when a request is routed to them; lists come from
  the catalog cache. Members that are not available are left out. `serverInfo.version` is the
  proxy's version.
- **Instructions** are combined into one section per member (`## <namespace> (<name>
  <version>)`), each after the member's `instructions` mode and `filter_hidden_mentions`; tool
  names in backquotes are prefixed.
- **Protocol versions:** each member is spoken to in the client's version if it supports it,
  otherwise in the other one. A 2025-11-25 client gets a session if at least one member speaks
  2025-11-25; members that speak only 2026-07-28 then run inside the session without sampling,
  elicitation and roots. 2026-07-28 is offered to clients if it is preferred or no member speaks
  2025-11-25; otherwise such clients fall back to 2025-11-25 unless they insist. If no member
  speaks 2025-11-25, 2025-11-25 clients are served **without a session**: each request stands
  alone, there is no GET stream, and no change notifications are announced.
- **A member that ends** during a 2025-11-25 session drains the session: lists become empty,
  new requests get error -31004, and the session closes when its pending requests have finished;
  the client then starts a new session. For 2026-07-28 clients the member is restarted with the
  next request.
- `list_changed` from a running member makes the session take that member's lists from the
  member itself from then on.

## Back-end files

One file per back-end MCP server in `backends_dir` (`*.yaml` or `*.yml`; hidden files and editor
backups are ignored).

| Key | Default | Description |
|---|---|---|
| `name` | file name | Unique name; `A–Z a–z 0–9 _ -`. |
| `namespace` | server name | Path segment of the endpoint `/mcp/<namespace>`; same character set (no `.`). By default the name the server reports when probed; if that is invalid or collides with another back end, the back end is not served until `namespace` is set. |
| `expose.path` | `true` | Offer the back end on its own endpoint. With `false` it is only reachable as a member of an aggregate (warning if it is none). |
| `probe` | `eager` | Back ends are probed at start-up; `lazy` is not supported yet. |
| `cache_ttl` | `0s` | Re-probe the catalog periodically (0: only on `list_changed`, an unexpected version, or `SIGHUP`). Set it for back ends whose tool lists can change without notifying. |
| `instructions.mode` | `passthrough` | The server's instructions as reported to clients: `passthrough`, `replace` (with `text`), `append` (`text` after the server's), `drop`. On aggregates this applies to the back end's section. |
| `instructions.text` | — | Text for `replace` and `append`. |
| `filter_hidden_mentions` | `false` | When the inspector hides tools or prompts from a client, remove the paragraphs and list items of the instructions, and the sentences and list items of tool and prompt descriptions, that name a hidden tool or prompt in backquotes (`` `delete_file` ``). Unquoted mentions are not detected; for texts that are hard to filter use `instructions.mode: replace`. |
| `elicitation_replay.enabled` | `false` | Cancel and replay: as a member of an aggregate, the back end's elicitations reach 2026-07-28 clients (see the README). Requires the back end to be spoken to in 2025-11-25. |
| `elicitation_replay.tools` | `[]` | Tools replayed in addition to those annotated `readOnlyHint` or `idempotentHint`. Only list tools that are safe to repeat: work done before the question is done again. |
| `elicitation_replay.url_mode` | `false` | Also replay URL-mode elicitations (form mode is always replayed); the client's repeat counts as completion. |

### `auth` (per back end)

Each endpoint is its own OAuth protected resource.

| Key | Default | Description |
|---|---|---|
| `resource` | — | The endpoint's canonical URI as clients address it (e.g. `https://mcp.example.com/mcp/fs`). Tokens must contain it in `aud`. Required when authorization is enabled; `https` (or `http` with TLS disabled), no fragment. |
| `resource_metadata_url` | derived | Advertised in `WWW-Authenticate` and served by the proxy (RFC 9728): `<scheme>://<host>/.well-known/oauth-protected-resource<path of resource>`. |
| `required_scopes` | `[]` | All of these scopes are required; otherwise 403. |

### `backend`

| Key | Default | Description |
|---|---|---|
| `type` | `stdio` | Only `stdio`. |
| `command`, `args` | — | Program and arguments. `command` is required. |
| `env` | `{}` | The complete environment of the process; nothing is inherited from the proxy. |
| `workdir` | proxy's | Working directory. |
| `terminate_after` | `5s` | On shutdown the proxy closes the process's stdin, sends SIGTERM after this time and SIGKILL after as long again. |
| `max_line_length` | `16MiB` | Maximum size of a JSON-RPC message from the back end. |
| `stderr` | `log` | `log`: each line goes to the proxy's log; `discard`. |
