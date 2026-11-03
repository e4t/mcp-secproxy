# Configuration reference

mcp-secproxy reads a **main file** with global settings and **one file per back end** in a
directory (`backends_dir`). All files are YAML; unknown keys are errors, so typos are caught at
start-up. `mcp-secproxy -check -config <file>` validates a configuration without starting the
proxy. A complete example is in [`examples/`](../examples).

Durations are written as Go durations (`500ms`, `30s`, `5m`, `1h`); sizes as a number of bytes
or with a unit (`512KiB`, `4MiB`, `1GiB`, or decimal `KB`, `MB`, `GB`).

`SIGHUP` re-reads all files: back ends are re-probed, added back ends get endpoints, removed
ones are retired (running sessions continue). Listener, TLS and authorization settings take
effect after a restart.

## Main file

### Top level

| Key | Default | Description |
|---|---|---|
| `listen` | `:8443` | Listen address `host:port`. |
| `backends_dir` | `backends.d` | Directory with the back-end files; relative to the main file. |
| `aggregates` | — | Aggregated routes. **Not supported yet** (milestone M2); configuring any is an error. |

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
| `preferred_protocol_version` | `"2025-11-25"` | If a back end supports both versions, clients are steered to this one. |
| `insist_detection` | `{retry_window: 60s, remember: 24h}` | Recognising clients that insist on the non-preferred version. **Not used yet** (milestone M3). |

### `request_state`

Keys of the cancel-and-replay feature (milestone M3); accepted and validated, not used yet.

| Key | Default | Description |
|---|---|---|
| `max_age` | `15m` | Validity of a `requestState` token. |
| `key_lifetime` | `1h` | Signing-key lifetime; must be at least twice `max_age`. |

### `inspector`

| Key | Default | Description |
|---|---|---|
| `type` | `passthrough` | Name of the compiled-in inspector. Milestone M1 ships `passthrough`. Changing it requires a restart. |
| `settings` | `{}` | Passed to the inspector unchanged. |

## Back-end files

One file per back-end MCP server in `backends_dir` (`*.yaml` or `*.yml`; hidden files and editor
backups are ignored).

| Key | Default | Description |
|---|---|---|
| `name` | file name | Unique name; `A–Z a–z 0–9 _ -`. |
| `namespace` | server name | Path segment of the endpoint `/mcp/<namespace>`; same character set (no `.`). By default the name the server reports when probed; if that is invalid or collides with another back end, the back end is not served until `namespace` is set. |
| `expose.path` | `true` | Offer the back end on its own endpoint. Without aggregates (M2), `false` makes it unreachable (warning). |
| `probe` | `eager` | Back ends are probed at start-up; `lazy` is not supported yet. |
| `cache_ttl` | `0s` | Re-probe the catalog periodically (0: only on `list_changed`, an unexpected version, or `SIGHUP`). Set it for back ends whose tool lists can change without notifying. |
| `instructions.mode` | `passthrough` | The server's instructions as reported to clients: `passthrough`, `replace` (with `text`), `append` (`text` after the server's), `drop`. |
| `instructions.text` | — | Text for `replace` and `append`. |
| `filter_hidden_mentions` | `false` | Milestone M2; ignored with a warning. |
| `elicitation_replay` | disabled | Milestone M3; ignored with a warning. |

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
