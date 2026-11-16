# Milestone M3 — Implementation Plan

**Status: completed (2026-11-16).** All work packages are implemented. Deviations and details,
recorded in `DESIGN.md` (D65, D66):

- Claim changes reach listen streams on other connections: a newer token accepted on one binding
  is offered to the other bindings of the same identity (D65).
- Concurrent computations of the visible catalog wait for each other; only the inspector-facing
  `VisibleCatalog` never waits (it may be called from within the computation).
- Insist detection: the remember period is extended by every request of an insisting client.
- Cancel and replay: elicitations are rejected while several calls are in flight on the member
  instance; replay requires the client to announce elicitation; elicitations are matched on the
  member's original parameters without the URL-mode elicitation ID; stored answers are shown to
  the inspector at every use; a member's instances announce elicitation only if one of its tools
  is eligible (D66).
- Close reasons became classifiable sentinel errors (`proxy.CloseReason`) for the metrics.

Scope (D55, `DESIGN.md` §9a): **insist detection** (D45), **`list_changed` after accepted claim
changes** (§5 point 6), a **metrics endpoint**, and **cancel and replay** of elicitations from
old members to stateless clients (D47, D49).

Not in M3: Unix-socket transport and back-end hardening (design round 2), a policy inspector,
`probe: lazy`.

References `Dnn` / `§n` point into `DESIGN.md`. Conventions as in M1 and M2.

## Relevant decisions

| Topic | Decision |
|---|---|
| Version preference | Preferred version (default 2025-11-25) toward both sides; the other only toward a side that insists (D45, §4.8.5). |
| Insisting | A client rejected with the non-preferred version that comes back with it within `retry_window` is insisting; remembered for `remember` per client identity + `clientInfo.name` (auth disabled: `clientInfo.name` + remote address). A fallback to the preferred version clears the record. Only 2026-07-28 clients are subject to it: old-protocol clients are accepted directly (D62). Tracker capped by `insist_detection.max_entries` (default 10000), oldest evicted. |
| old → new | Aggregated routes without a 2025-11-25 member: no session, stateless handler, `initialize` without `Mcp-Session-Id`, GET → 405, instance per connection + identity (§4.8.4, D62). |
| Metrics | Prometheus text exposition written by the proxy, on a separate optional listener (`metrics.listen`, off by default); optional TLS (default: the main certificate) and authorization by client certificate (mTLS) and/or JWT bearer token — either one suffices; both required off loopback (D63). No per-client labels. |
| Claim changes | An accepted credential update re-evaluates the visible lists; differences cause `*/list_changed` (stateful: mirror re-sync through the inspector; stateless: open listen streams) (§5 point 6). |
| Cancel and replay | Aggregated new → old only, opt-in; tools with `readOnlyHint`/`idempotentHint` or listed in the config; AEAD-protected `requestState` bound to identity, claims fingerprint, tool and arguments, route and member; fresh round on anything unverifiable; round limit 10 (D47, §4.7.4). Form mode always; URL mode only with `elicitation_replay.url_mode` (D64). |
| Keys | Random 256-bit, memory only; sign for `L − E`, verify until `L`; `E` = `request_state.max_age` (15 min), `L` = `key_lifetime` (1 h) (D49). |

## Work packages

### WP1 — Insist detection (D45)

- Tracker in memory: rejected-at records and insisting marks per key, with `retry_window`,
  `remember` and `max_entries` (new, default 10000; oldest evicted) in `http.insist_detection`.
- Dispatcher: the client key from the token identity and the self-reported `clientInfo`
  (`initialize` params, or `_meta` of 2026-07-28 requests); recording rejections and fallbacks.
- Single routes and aggregates: front servers offer the non-preferred version to insisting
  clients (`statelessVersions`, session set-up).
- Old-protocol clients are accepted directly (D62). On aggregates without a 2025-11-25 member
  they are served without a session: the dispatcher sends their requests to the stateless
  handler, `initialize` is answered without `Mcp-Session-Id`, GET gets 405, member instances are
  bound to connection + identity, and no `listChanged`/`subscribe` is announced (§4.8.4).

### WP2 — Visibility updates after claim changes (§5 point 6)

- Stateful sessions (single and aggregated): the per-session mirror holds the catalog *visible*
  to the client (synthetic inspection, D61) instead of the full one; after an accepted
  credential update with changed claims, and after catalog changes, it is re-synced — the SDK
  then sends `list_changed` exactly when visibility changed.
- Stateless bindings: listen streams likewise mirror the visible catalog of their binding and are
  re-synced on credential updates of that binding and on catalog changes.
- Listen streams usually run on a connection (binding) of their own: a newer token accepted on
  one binding is offered to the other bindings of the same identity with open listen streams
  (D65).

### WP3 — Metrics endpoint

- Counters and gauges per route/back end: instance starts and exits, open sessions and
  bindings, requests by method and outcome, inspector denials and terminations, token-deadline
  cuts (-31003), drains, probe results, insist detections, replays.
- Prometheus text exposition (no new dependency) at `/metrics` on `metrics.listen`.
- `metrics.tls`: optional; certificate and key default to the main listener's.
- `metrics.auth`: client certificates against `client_ca`, and/or JWT bearer tokens through the
  existing verifier with the endpoint's own `resource` and `required_scopes` (Prometheus:
  `oauth2` client credentials). Either method suffices. Off loopback, TLS and at least one
  method are required (as D48).

### WP4 — `requestState` tokens and keys (D49)

New package `internal/reqstate`, pure and independently testable:

- Key ring: signing key rotated after `L − E`, verifying keys kept until `L`, at most two alive.
- Token: AES-256-GCM (`cipher.NewGCMWithRandomNonce`) over key ID, expiry, client identity,
  claims fingerprint, route, member, hash of tool name and arguments, and per answered
  elicitation the hash of its parameters plus the client's answer.
- Verification results: valid, *rejected* (different identity), *fresh round* (anything else).

### WP5 — Cancel and replay (D47, §4.7.4)

- Eligibility per member: `elicitation_replay.enabled`; tool eligible if annotated
  `readOnlyHint` or `idempotentHint`, or listed in `elicitation_replay.tools`. If any tool of a
  member is eligible, the member's instances announce elicitation to the member (capabilities
  are per instance, not per tool); elicitations during non-eligible tools are rejected as before.
- First round: the member's `elicitation/create` during a forwarded `tools/call` is inspected,
  the back-end call is cancelled, the client gets an input-required result (`inputRequests` +
  `requestState`).
- Repeat: verify `requestState`; replay a fresh `tools/call` on the repeat's binding; answer
  matching elicitations from the stored and new responses (all inspected as C→S responses);
  another input-required result for a new or different elicitation; round limit 10.
- Form-mode elicitations always; URL mode only with `elicitation_replay.url_mode: true` — the
  input-required result carries the URL request, the client's repeat counts as completion, and
  the member's `notifications/elicitation/complete` is dropped (D64).

### WP6 — Tests and documentation

- Unit tests per package; end-to-end: insisting clients on single routes and aggregates,
  claim-change notifications, metrics scrape, multi-round elicitation through an aggregate
  with an old interactive member, restart/expiry/claim-change fresh rounds.
- README, configuration reference (`insist_detection`, `request_state`, `elicitation_replay`
  no longer "not used yet"; metrics), `DESIGN.md` updates.

Suggested order: WP1, WP2, WP3, WP4, WP5, WP6 (tests also with each package).

## Decisions on the open questions

1. Old-protocol clients are accepted directly, also when 2026-07-28 is preferred; on aggregates
   without a 2025-11-25 member they are served without a session (D62). An `initialize` comes
   almost always from an old-only client or a dual client that already fell back, so rejecting
   it would steer nobody.
2. The insist-detection tracker is capped by `http.insist_detection.max_entries` (default 10000);
   when full, the oldest record is evicted.
3. Metrics: Prometheus text format on a separate optional listener with optional TLS and
   authorization by client certificate and/or JWT — either suffices; required off loopback (D63).
4. Cancel and replay supports form mode always and URL mode only when enabled per back end
   (D64); URL mode is of little use for the proxy's purpose but may find other uses.
