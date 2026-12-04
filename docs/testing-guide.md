# Testing mcp-secproxy with real MCP servers

This guide sets up mcp-secproxy in front of an existing stdio MCP server — called `acme` here —
in two steps:

1. **Direct local mode** — no TLS, no OAuth, only on `127.0.0.1`. Quickest way to see the proxy
   work with a server and a client.
2. **Full mode** — TLS and OAuth 2.0 with Keycloak as the authorization server.

Any MCP client that speaks Streamable HTTP can be used; it only needs the **endpoint URI**, which
is given in each step. All settings are described in the
[configuration reference](configuration.md).

Replace `/usr/local/bin/acme-mcp-server --stdio` with the command that starts your MCP server
over stdio (e.g. `npx -y @modelcontextprotocol/server-filesystem /srv/data`).

## 1. Direct local mode (no TLS, no OAuth)

For trying things out on one machine. The proxy refuses to start like this on any address other
than a loopback address (`127.0.0.1`, `::1`, `localhost`).

### Configuration

`~/secproxy/secproxy.yaml`:

```yaml
listen: 127.0.0.1:8080
tls:
  enabled: false        # debugging only, loopback addresses only
auth:
  enabled: false        # debugging only, loopback addresses only
```

`~/secproxy/backends.d/acme.yaml` — one file per MCP server:

```yaml
namespace: acme                    # the endpoint becomes /mcp/acme
backend:
  command: /usr/local/bin/acme-mcp-server
  args: [--stdio]
  env:                             # the complete environment; nothing is inherited
    PATH: /usr/local/bin:/usr/bin:/bin
    HOME: /home/me                 # if the server needs it
```

The server gets exactly the environment listed under `env`. Servers started through `npx` or
similar need at least `PATH` (and often `HOME`).

Instead of `enabled: false` in the file, a full configuration (as in step 2) can also be started
with `-insecure-no-tls -insecure-no-auth`; the loopback rule applies the same way.

### Start

```sh
mcp-secproxy -config ~/secproxy/secproxy.yaml -check   # validate
mcp-secproxy -config ~/secproxy/secproxy.yaml
```

The log shows two warnings that TLS and authorization are disabled, then
`back end probed … backend=acme namespace=acme versions=[…]` and
`listening addr=127.0.0.1:8080`. If the probe fails, the server's own messages are in the log
(`stderr: log` is the default), and the endpoint answers 503.

### Endpoint

```
http://127.0.0.1:8080/mcp/acme
```

Add it to your MCP client as a Streamable HTTP server without authentication.

### Check without a client

A session with `curl` (protocol 2025-11-25):

```sh
H=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
URL=http://127.0.0.1:8080/mcp/acme

# initialize: the response carries the session ID in the Mcp-Session-Id header
curl -s -D headers.txt "${H[@]}" $URL -d '{"jsonrpc":"2.0","id":1,"method":"initialize",
  "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
SID=$(grep -i '^mcp-session-id' headers.txt | tr -d '\r' | cut -d' ' -f2)
S=(-H "Mcp-Session-Id: $SID" -H 'MCP-Protocol-Version: 2025-11-25')

curl -s "${H[@]}" "${S[@]}" $URL -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s "${H[@]}" "${S[@]}" $URL -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
curl -s "${H[@]}" "${S[@]}" $URL -d '{"jsonrpc":"2.0","id":3,"method":"tools/call",
  "params":{"name":"<a tool from the list>","arguments":{}}}'
curl -s -X DELETE "${S[@]}" $URL       # ends the session (204) and the server process
```

Responses come as server-sent events (`data: {…}` lines).

### Several servers under one endpoint (optional)

Add more files to `backends.d` (each with its own `namespace`) and an aggregate to the main
file:

```yaml
aggregates:
  - name: all
    path: /mcp/all
    members: [acme, other]
```

Endpoint: `http://127.0.0.1:8080/mcp/all`. Tools are then named `acme.<tool>` and
`other.<tool>`. To offer a server only through the aggregate, set `expose: {path: false}` in its
file.

## 2. Full mode (TLS and OAuth with Keycloak)

The proxy only verifies tokens; it does not issue them. The authorization server must sign
**JWT access tokens** whose audience (`aud`) contains the endpoint's URI, with `sub`, `exp` and
the scopes. Below with Keycloak; other servers work the same way if they can put the endpoint
URI into `aud`.

In the examples the proxy runs as `https://mcp.example.com:8443` and Keycloak as
`https://kc.example.com` with a realm `mcp`.

### TLS certificate for the proxy

Use a certificate from your CA, or for a test a self-signed one:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -keyout tls.key -out tls.crt -subj "/CN=mcp.example.com" \
  -addext "subjectAltName=DNS:mcp.example.com"
```

Clients must trust it (e.g. `curl --cacert tls.crt`, or add it to the system's trust store).

The proxy runs as an unprivileged user; it only needs to read the key, e.g.:

```sh
chown root:mcp-secproxy tls.key && chmod 0640 tls.key
```

After a renewal (e.g. in a certbot deploy hook, which must keep owner and mode), run
`systemctl reload mcp-secproxy` or send `SIGHUP`: new connections get the new certificate, and
open sessions continue.

### Keycloak

Keycloak must be reachable over **https** (the proxy accepts only `https` issuers). If its
certificate is self-signed, the proxy must trust it: add it to the system trust store, or start
the proxy with `SSL_CERT_FILE=/path/to/kc-ca.pem`.

Keycloak does not derive the audience from the RFC 8707 `resource` parameter; an **audience
mapper** adds it instead. One client scope per endpoint:

1. **Realm `mcp`** → *Client scopes* → *Create client scope*: name `mcp-acme`, protocol
   OpenID Connect, *Include in token scope* on.
2. In the new scope → *Mappers* → *Configure a new mapper* → **Audience**: name `aud-acme`,
   *Included Custom Audience* = `https://mcp.example.com:8443/mcp/acme` (exactly the endpoint
   URI, including the port if it is not 443), *Add to access token* on.
3. Assign the scope to the clients that may use the endpoint: *Clients* → client → *Client
   scopes* → *Add client scope* → `mcp-acme` as **Default** (then every token of that client
   carries the audience and the scope).

Clients that register themselves (dynamic client registration) need the realm's
client-registration policies to allow it; otherwise register them by hand. Interactive clients
use the authorization code flow with PKCE and a redirect URI of the client.

Keycloak's access tokens are JWTs; `client_id`/`azp`, `sub` and `scope` are taken from them.

### Configuration

`/etc/mcp-secproxy/secproxy.yaml`:

```yaml
listen: ":8443"
tls:
  cert: /etc/mcp-secproxy/tls.crt
  key: /etc/mcp-secproxy/tls.key
auth:
  issuer: https://kc.example.com/realms/mcp     # exactly the iss of the tokens
```

`/etc/mcp-secproxy/backends.d/acme.yaml`:

```yaml
namespace: acme
auth:
  resource: https://mcp.example.com:8443/mcp/acme   # = Included Custom Audience
  required_scopes: [mcp-acme]
backend:
  command: /usr/local/bin/acme-mcp-server
  args: [--stdio]
  env:
    PATH: /usr/local/bin:/usr/bin:/bin
```

The proxy fetches Keycloak's keys from the issuer's discovery document
(`/.well-known/openid-configuration`) at start-up.

### Endpoint

```
https://mcp.example.com:8443/mcp/acme
```

A client that receives 401 finds the authorization server through the protected-resource
metadata the proxy serves at
`https://mcp.example.com:8443/.well-known/oauth-protected-resource/mcp/acme` (also named in the
`WWW-Authenticate` header).

**Token refresh:** clients must send the `resource` parameter in every token request, including
refreshes (see the README, *Requirements for clients*). With Keycloak the audience comes from
the client scope, so this matters less — but a token without the endpoint in `aud` is rejected
with 401 in any case.

### Check without a client

Create a confidential client `proxy-check` in Keycloak (*Client authentication* on, *Service
accounts roles* on) with the default client scope `mcp-acme`, and fetch a token with the client
credentials grant:

```sh
TOKEN=$(curl -s https://kc.example.com/realms/mcp/protocol/openid-connect/token \
  -d grant_type=client_credentials -d client_id=proxy-check -d client_secret='<secret>' \
  | jq -r .access_token)

# Without a token: 401 with WWW-Authenticate pointing to the metadata
curl -si --cacert tls.crt https://mcp.example.com:8443/mcp/acme -X POST | head -5

# The metadata document names Keycloak as authorization server
curl -s --cacert tls.crt https://mcp.example.com:8443/.well-known/oauth-protected-resource/mcp/acme
```

Then run the `curl` session from step 1 with `URL=https://mcp.example.com:8443/mcp/acme`,
`--cacert tls.crt`, and `-H "Authorization: Bearer $TOKEN"` added to every request. Inspect a
token's claims with `cut -d. -f2 <<<"$TOKEN" | base64 -d 2>/dev/null | jq` to check `aud` and
`scope` if the proxy answers 401 or 403:

- **401** — no token, wrong issuer or signature, expired, or the endpoint URI is not in `aud`.
- **403** — a scope in `required_scopes` is missing.

### Aggregates and metrics

An aggregate is its own protected resource: give it its own client scope with an audience
mapper for its URI (e.g. `https://mcp.example.com:8443/mcp/all`) and set `auth.resource` and
`auth.required_scopes` in the aggregate's configuration.

For metrics, add `metrics: {listen: 127.0.0.1:9464}` and scrape
`http://127.0.0.1:9464/metrics` (see the configuration reference for TLS and authorization of
the metrics endpoint).
