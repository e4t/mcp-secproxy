// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package inspect

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
)

// SessionContext is the inspector's view of a session: a stateful session of
// an old-protocol client, or the back end of a stateless client on one
// connection (DESIGN.md §5, §4.7.2).
//
// It deliberately carries no transport details such as HTTP headers (D29).
type SessionContext interface {
	// ID identifies the session (stateful) or the (connection, client
	// identity) back end (stateless).
	ID() string
	// Route is the name of the route the session belongs to.
	Route() string
	// Auth returns the claims of the token of the current request; for
	// traffic without a current request (server-to-client messages, timers)
	// the latest token accepted for the session. It is nil if authorization
	// is disabled.
	Auth() *authz.Info
	// ClientInfo returns the name and version the client reports about
	// itself. They are self-asserted and must not be trusted.
	ClientInfo() (name, version string)
	// ProtocolVersion is the MCP protocol version used toward the client.
	ProtocolVersion() string
	// Values is per-session scratch space for the inspector.
	Values() *sync.Map
	// VisibleCatalog returns the catalog of the given back end as visible
	// to this client after list filtering, e.g. to adjust instructions and
	// descriptions (D50). It returns nil if the back end is unknown.
	VisibleCatalog(backend string) *Catalog
	// Terminate closes the session asynchronously, e.g. on an out-of-band
	// revocation. It is safe to call from any goroutine.
	Terminate(reason error)
}

// Inspector sees every message passing the proxy (D5) and controls session
// lifetime. Implementations are compiled in and selected by name (D54).
//
// Methods may be called concurrently, also for the same session.
type Inspector interface {
	// OnSessionOpen is called before the back end is started. Returning an
	// error rejects the session.
	OnSessionOpen(ctx context.Context, s SessionContext) error
	// Inspect is called for every message in every direction.
	Inspect(ctx context.Context, s SessionContext, m *Message) (Verdict, error)
	// OnCredentialUpdate is called before a request is processed whose
	// token differs from the one last accepted for the session (refresh,
	// changed scopes or claims). The client identity is the same by
	// construction (D27). Only Allow, Deny and Terminate are meaningful.
	OnCredentialUpdate(ctx context.Context, s SessionContext, u CredentialUpdate) (Verdict, error)
	// OnCatalog delivers a back end's probed catalog at start-up and after
	// every re-probe (§4.8.2a).
	OnCatalog(ctx context.Context, backend string, c *Catalog)
	// OnBackendEvent reports operational events that have no session
	// context.
	OnBackendEvent(ctx context.Context, backend string, e BackendEvent)
	// OnSessionClose is called exactly once for every session whose
	// OnSessionOpen succeeded.
	OnSessionClose(ctx context.Context, s SessionContext, reason error)
}

// CredentialUpdate describes a change of the token accepted for a session.
type CredentialUpdate struct {
	Old, New      *authz.Info
	ScopesAdded   []string
	ScopesRemoved []string
	// ChangedClaims lists the names of claims whose values differ,
	// excluding exp, iat, nbf and jti.
	ChangedClaims []string
}

// Catalog is a back end's catalog as JSON objects in MCP wire format
// (§4.8.2a).
type Catalog struct {
	Backend         string
	ProtocolVersion string
	ServerInfo      json.RawMessage
	Capabilities    json.RawMessage
	Instructions    string

	Tools             []json.RawMessage
	Prompts           []json.RawMessage
	Resources         []json.RawMessage
	ResourceTemplates []json.RawMessage

	// Probed is the time of the probe the catalog stems from.
	Probed time.Time
}

// BackendEventKind classifies a BackendEvent.
type BackendEventKind int

const (
	// ProbeFailed: a probe failed; the back end is not served (§4.8.2).
	ProbeFailed BackendEventKind = iota
	// VersionChanged: the back end's supported versions changed.
	VersionChanged
	// InvalidTool: a tool was skipped because of an invalid schema (G11) or
	// an overlong name (D37).
	InvalidTool
	// DuplicateURI: several members offer the same resource URI (D39).
	DuplicateURI
	// InstanceStarted: a back-end process was started.
	InstanceStarted
	// InstanceExited: a back-end process exited.
	InstanceExited
)

func (k BackendEventKind) String() string {
	switch k {
	case ProbeFailed:
		return "probe-failed"
	case VersionChanged:
		return "version-changed"
	case InvalidTool:
		return "invalid-tool"
	case DuplicateURI:
		return "duplicate-uri"
	case InstanceStarted:
		return "instance-started"
	case InstanceExited:
		return "instance-exited"
	}
	return "unknown"
}

// BackendEvent is an operational event of a back end.
type BackendEvent struct {
	Kind    BackendEventKind
	Message string
	// Err is the underlying error, if any.
	Err error
	// Details holds event-specific data, e.g. the tool name or URI.
	Details map[string]string
}
