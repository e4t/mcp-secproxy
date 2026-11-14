# Milestone M2 — Implementation Plan

**Status: completed (2026-11-04).** All work packages are implemented. Deviations and
additions, reflected in `DESIGN.md` and the documentation:

- Visibility for the D50 filters and `VisibleCatalog` is determined by synthetic list
  inspection (`Message.Synthetic`, D61); aggregate instructions sections are inspected as
  synthetic `initialize`/`server/discover` results of the member.
- A member is spoken to in the client's version if it supports it, otherwise in the other one
  (reading of §4.8.5: a mix only where a member insists).
- A list request or response the inspector denies for one member leaves that member out of the
  merged list; `initialize` and `logging/setLevel` on aggregates are inspected once, without a
  member.
- Old members serving 2026-07-28 clients do not get the client's per-request protocol fields in
  `_meta` (SEP-2575); member results lose `resultType` and the member's `serverInfo` in `_meta`
  (added after WP6, §4.8.4).
- Moved to M3: claim changes do not yet trigger `list_changed` (§5 point 6); the visible catalog
  is recomputed on the next use.

Scope (D55, `DESIGN.md` §9a): **aggregated routes** — several back ends ("members") behind one
endpoint with namespaced tools, prompts and resources (D23), plus the D50 filters for
instructions and descriptions on all routes.

Not in M2: insist detection, cancel and replay, metrics (M3); Unix-socket transport and
back-end hardening (design round 2).

References `Dnn` / `§n` point into `DESIGN.md`. Conventions as in M1.

## Relevant decisions

| Topic | Decision |
|---|---|
| Configuration | Aggregates in the main file: `name`, `path`, `members`, `auth` (D23, D41); opt-in, no implicit aggregate. |
| Naming | `<namespace>.<name>` for tools and prompts, resource names prefixed, **URIs unchanged** (D37); tool names ≤ 128 characters, longer ones skipped. |
| Duplicate URIs | First match in `members` order, warned about (D39). |
| Inspection | Per member, original names, before aggregation; lists per member; pagination after inspection (D40). |
| serverInfo, instructions | Aggregated from the cache; members in `description`; instructions in sections, backquoted tool names prefixed (D28); filters (D50). |
| Sessions | One client session shared by all members; member instances started lazily (D42). |
| Member death | Session drains, then closes (D43, -31004). |
| Versions | Client-facing: the preferred version, unless every member supports only the other; per member: preferred if supported, else the other; a mix only where they differ (D45). |

## Work packages

### WP1 — Configuration and routing

- Accept `aggregates` (currently rejected): unique names and paths, paths not colliding with
  back-end endpoints, members must exist, per-aggregate `auth.resource` (required when auth is
  enabled), derived metadata URL.
- Routing table: aggregate paths with their own auth middleware and RFC 9728 metadata.
- Version selection per D45: client-facing version per aggregate, version per member.

### WP2 — Catalog aggregation

Package `proxy` (new `aggregate*.go`), pure functions where possible:

- Namespacing of tools, prompts, resource names, resource templates (D37); length check with
  `BackendEvent` (`InvalidTool`).
- Resolution of requests to members: names by the first `.`; URIs by lookup in the members'
  catalogs (exact URIs, then templates), first match (D39); duplicate detection with warning and
  `DuplicateURI` event when the cache changes.
- Capability merge (union of the members', without tasks, D46).
- Aggregated `serverInfo` (aggregate identity, members with visible entries in `description`)
  and `instructions` (sections per member, backquoted names rewritten, D28).

### WP3 — Aggregated sessions (old-protocol clients)

- Session with lazily started member instances, each with its version (D45) and the client's
  capabilities (G5, reduced per D14 for new members).
- Forwarding with de-namespacing: requests resolved to a member, inspected with
  `Message.Backend` = member and original names, prefixed again on the way back (D40).
- Lists: per member from the cache, or live from a running instance after its `list_changed`,
  inspected per member, then prefixed and merged.
- Mirror on the per-session server for list-change notifications; back-end-to-client requests
  of old members (elicitation, sampling, roots) and notifications forwarded as on single routes;
  `logging/setLevel` sent to all running member instances.
- Drain on member death (D43): -31004, empty lists, `list_changed`, close when idle.

### WP4 — Aggregated stateless handling (2026-07-28 clients)

- Per-request front server from the merged cache; member instances per connection + client
  identity, started lazily; old members spoken to with reduced capabilities (D14).
- Listen streams from the merged catalog; any member's catalog change updates them.
- A member instance that exits is restarted with the next request (no session, D43).

### WP5 — D50 filters (all routes)

- Per-member `instructions` modes (already on single routes) for aggregate sections.
- Mechanical filter `filter_hidden_mentions`: removes paragraphs/list items of instructions and
  sentences/list items of tool and prompt descriptions that name a tool or prompt hidden by the
  inspector, in backquotes.
- Inspector sees each member's instructions section separately; `VisibleCatalog` returns the
  catalog after the inspector's list filtering for the client.

### WP6 — Tests and documentation

- Tests per package; end-to-end with two or three test back ends (one old-only, one new-only,
  one both) behind an aggregate, both client generations.
- README and configuration reference: aggregates; remove the "not supported yet" notes.

## Decisions on the open questions

1. Old-only clients on an aggregate whose members all speak only 2026-07-28 cannot connect in
   M2; insist detection and the sessionless old → new mode follow in M3.
2. Lists in aggregated sessions come from the cache; once a running member instance reports
   `list_changed`, that member's list is taken live from the instance (stateful clients see
   per-instance changes, D58).
3. No mapping of request IDs (the SDK assigns them per connection; the proxy never relays an
   ID). Progress tokens in member-to-client requests are replaced by session-unique tokens and
   translated back (D59).
4. Aggregate `serverInfo`: `name` = aggregate name, `version` = proxy version; `title` and
   `description` configurable per aggregate, default description = members with visible entries
   (D60).
