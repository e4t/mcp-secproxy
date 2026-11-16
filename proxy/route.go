// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package proxy is the proxy core: it connects MCP clients to back-end
// instances, passes every message through the inspector, and manages
// session lifetimes (DESIGN.md §4).
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/insist"
)

// Errors returned by NewSession; the front end maps them to HTTP responses.
var (
	// ErrUnavailable: the back end is not available (probe failed or no
	// namespace); 503.
	ErrUnavailable = errors.New("back end not available")
	// ErrNoCommonVersion: client and back end share no allowed protocol
	// version (D21); 400.
	ErrNoCommonVersion = errors.New("no common protocol version")
)

// RejectedError is returned by NewSession when the inspector rejects the
// session; 403 with a JSON-RPC error body (-31001).
type RejectedError struct {
	Message string
	Err     error
}

func (e *RejectedError) Error() string { return "session rejected: " + e.Message }
func (e *RejectedError) Unwrap() error { return e.Err }

// RouteOptions configure a Route.
type RouteOptions struct {
	// Backend is the name of the route's back end.
	Backend string
	Cache   *backend.Cache
	// Inspector sees every message; default PassThrough.
	Inspector inspect.Inspector
	Logger    *slog.Logger
	// Allowed are the allowed protocol versions, newest first (D22).
	Allowed []string
	// Preferred is the preferred protocol version (D45).
	Preferred string
	// GracePeriod keeps an idle session resumable (D27).
	GracePeriod time.Duration
	// CloseMargin: sessions close this long before their token expires
	// (D17, D32).
	CloseMargin time.Duration
	// Insist recognises clients insisting on the non-preferred version
	// (D45); nil disables insist detection.
	Insist *insist.Tracker
}

// Route is a single-back-end route: one MCP endpoint backed by one back end
// (D4). It owns the stateful sessions of old-protocol clients.
type Route struct {
	opts RouteOptions

	mu       sync.Mutex
	sessions map[string]*Session // stateful sessions by ID
	bindings map[string]*binding // stateless back ends by connection + identity

	unsubscribe func()
}

// NewRoute creates a route.
func NewRoute(opts RouteOptions) *Route {
	if opts.Inspector == nil {
		opts.Inspector = inspect.PassThrough{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	r := &Route{opts: opts, sessions: map[string]*Session{}, bindings: map[string]*binding{}}
	r.unsubscribe = opts.Cache.OnUpdate(func(e *backend.Entry) {
		if e.Backend.Name() == opts.Backend {
			r.catalogUpdated(e)
		}
	})
	return r
}

// Close detaches the route from the cache. Sessions are not affected.
func (r *Route) Close() { r.unsubscribe() }

// CloseAll closes all sessions and stateless back-end bindings of the route
// (shutdown).
func (r *Route) CloseAll(reason error) {
	r.mu.Lock()
	sessions := make([]*Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		sessions = append(sessions, s)
	}
	bindings := make([]*binding, 0, len(r.bindings))
	for _, b := range r.bindings {
		bindings = append(bindings, b)
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range sessions {
		wg.Go(func() { s.Close(reason) })
	}
	for _, b := range bindings {
		wg.Go(func() { b.close(reason) })
	}
	wg.Wait()
}

// catalogFor returns a lookup of the route's cached catalog for protocol
// version v (peer.catalogFor).
func (r *Route) catalogFor(v string) func(string) *backend.Catalog {
	return func(be string) *backend.Catalog {
		if be != r.opts.Backend {
			return nil
		}
		return r.opts.Cache.Get(be).Catalog(v)
	}
}

// Name returns the name of the route's back end.
func (r *Route) Name() string { return r.opts.Backend }

// Session returns the session with the given ID, or nil.
func (r *Route) Session(id string) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id]
}

// Sessions returns all open sessions.
func (r *Route) Sessions() []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Session, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, s)
	}
	return out
}

func (r *Route) remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, id)
}

// SessionParams describe a new stateful session; the front end obtains them
// from the session-less initialize request (D19).
type SessionParams struct {
	// ID is the pre-allocated session ID.
	ID string
	// Auth is the verified token, or nil if auth is disabled.
	Auth *authz.Info
	// Initialize holds the client's initialize parameters.
	Initialize *mcp.InitializeParams
}

// NewSession sets up a stateful session per DESIGN.md §4.1: it informs the
// inspector, inspects the initialize request, starts a back-end instance with
// a common protocol version, and creates the per-session front server
// (D10). The front end then lets the SDK answer the initialize request with
// Session.Server().
func (r *Route) NewSession(ctx context.Context, p SessionParams) (*Session, error) {
	entry := r.opts.Cache.Get(r.opts.Backend)
	if !entry.Available() {
		return nil, ErrUnavailable
	}
	init := p.Initialize
	if init == nil {
		init = &mcp.InitializeParams{}
	}
	s := newSession(r, p, entry)

	if err := r.opts.Inspector.OnSessionOpen(ctx, s); err != nil {
		return nil, &RejectedError{Message: err.Error(), Err: err}
	}
	opened := false
	defer func() {
		if !opened {
			r.opts.Inspector.OnSessionClose(ctx, s, errors.New("session set-up failed"))
		}
	}()

	// The initialize request: what the inspector lets through (possibly
	// modified) is what the back end gets.
	m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Request,
		Method: "initialize", Backend: r.opts.Backend}
	v, err := s.inspectValue(ctx, m, init)
	if err != nil {
		return nil, &RejectedError{Message: rejectMessage(err), Err: err}
	}
	init = v.(*mcp.InitializeParams)

	version, ok := r.backendVersion(init.ProtocolVersion, entry)
	if !ok {
		return nil, fmt.Errorf("%w: client requested %q, back end supports %v", ErrNoCommonVersion, init.ProtocolVersion, entry.Result.Supported)
	}
	if err := s.start(ctx, init, version); err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.sessions[s.id] = s
	r.mu.Unlock()
	s.life.start(s.auth.Load())
	opened = true
	s.logger.Info("session opened", "protocol_version", version)
	return s, nil
}

// backendVersion picks the old-protocol version for a stateful session
// (D21, D45): the client's requested version if it is allowed and supported
// by the back end, otherwise the best common one, the preferred first.
func (r *Route) backendVersion(requested string, e *backend.Entry) (string, bool) {
	usable := func(v string) bool {
		return v < config.ProtocolVersion20260728 &&
			slices.Contains(r.opts.Allowed, v) && slices.Contains(e.Result.Supported, v)
	}
	if usable(requested) {
		return requested, true
	}
	if usable(r.opts.Preferred) {
		return r.opts.Preferred, true
	}
	for _, v := range r.opts.Allowed {
		if usable(v) {
			return v, true
		}
	}
	return "", false
}

func rejectMessage(err error) string {
	var re *RejectedError
	if errors.As(err, &re) {
		return re.Message
	}
	return err.Error()
}
