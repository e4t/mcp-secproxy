// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/insist"
	"github.com/e4t/mcp-secproxy/internal/reqstate"
)

// AggregateOptions configure an Aggregate.
type AggregateOptions struct {
	// Name, Title and Description identify the aggregate (D60).
	Name, Title, Description string
	// Members are back-end names in configuration order (D39).
	Members []string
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
	// Replay seals and checks requestState tokens for cancel and replay
	// (D47, D49); nil disables it.
	Replay *reqstate.Ring
	// OnReplay, if set, is told the outcome of every replay step (metrics).
	OnReplay func(route, member, outcome string)
}

// Aggregate is an aggregated route: several back ends ("members") behind one
// endpoint with namespaced tools, prompts and resources (D23, §4.8.3). It
// owns the sessions of old-protocol clients; each session has its own
// member instances, started lazily (D42). Stateless clients get member
// instances per connection and client identity (aggBinding).
type Aggregate struct {
	opts AggregateOptions

	mu       sync.Mutex
	sessions map[string]*AggSession
	bindings map[string]*aggBinding // stateless clients by connection + identity
	events   map[string]bool        // aggregation events already reported

	// statelessCat is the merged catalog as seen by stateless clients,
	// rebuilt when a member's cache entry changes.
	statelessCat atomic.Pointer[aggregateCatalog]

	unsubscribe func()
}

// NewAggregate creates an aggregated route and reports the findings of
// aggregating the cached catalogs (duplicate URIs, overlong names) to the
// inspector.
func NewAggregate(opts AggregateOptions) *Aggregate {
	if opts.Inspector == nil {
		opts.Inspector = inspect.PassThrough{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	opts.Logger = opts.Logger.With("aggregate", opts.Name)
	a := &Aggregate{opts: opts, sessions: map[string]*AggSession{}, bindings: map[string]*aggBinding{}, events: map[string]bool{}}
	a.refreshStateless()
	a.reportEvents()
	a.unsubscribe = opts.Cache.OnUpdate(func(e *backend.Entry) {
		if slices.Contains(opts.Members, e.Backend.Name()) {
			a.memberUpdated(e)
		}
	})
	return a
}

// Name returns the aggregate's name.
func (a *Aggregate) Name() string { return a.opts.Name }

// Close detaches the aggregate from the cache. Sessions are not affected.
func (a *Aggregate) Close() { a.unsubscribe() }

// CloseAll closes all sessions and stateless bindings of the aggregate
// (shutdown).
func (a *Aggregate) CloseAll(reason error) {
	var wg sync.WaitGroup
	for _, s := range a.Sessions() {
		wg.Go(func() { s.Close(reason) })
	}
	for _, b := range a.allBindings() {
		wg.Go(func() { b.close(reason) })
	}
	wg.Wait()
}

func (a *Aggregate) allBindings() []*aggBinding {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*aggBinding, 0, len(a.bindings))
	for _, b := range a.bindings {
		out = append(out, b)
	}
	return out
}

// Session returns the session with the given ID, or nil.
func (a *Aggregate) Session(id string) *AggSession {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[id]
}

// Sessions returns all open sessions.
func (a *Aggregate) Sessions() []*AggSession {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*AggSession, 0, len(a.sessions))
	for _, s := range a.sessions {
		out = append(out, s)
	}
	return out
}

func (a *Aggregate) remove(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, id)
}

// identity returns the aggregate's serverInfo settings.
func (a *Aggregate) identity() aggregateIdentity {
	return aggregateIdentity{Name: a.opts.Name, Title: a.opts.Title, Description: a.opts.Description}
}

// usable reports whether protocol version v can be used with a member.
func (a *Aggregate) usable(v string, e *backend.Entry) bool {
	return slices.Contains(a.opts.Allowed, v) && slices.Contains(e.Result.Supported, v)
}

// memberVersion picks the protocol version for a member of a session whose
// client uses clientVersion (D45, §4.8.5): the client's version if the
// member supports it — so that a mix arises only where the member insists on
// the other version —, else the preferred, else any allowed one.
func (a *Aggregate) memberVersion(clientVersion string, e *backend.Entry) (string, bool) {
	if a.usable(clientVersion, e) {
		return clientVersion, true
	}
	if a.usable(a.opts.Preferred, e) {
		return a.opts.Preferred, true
	}
	for _, v := range a.opts.Allowed {
		if a.usable(v, e) {
			return v, true
		}
	}
	return "", false
}

// clientVersion picks the old-protocol version toward a client that
// requested the given one: the requested version if it is allowed, else the
// preferred one if it is old, else the newest allowed old version.
func (a *Aggregate) clientVersion(requested string) (string, bool) {
	isOld := func(v string) bool {
		return v < config.ProtocolVersion20260728 && slices.Contains(a.opts.Allowed, v)
	}
	if isOld(requested) {
		return requested, true
	}
	if isOld(a.opts.Preferred) {
		return a.opts.Preferred, true
	}
	for _, v := range a.opts.Allowed {
		if isOld(v) {
			return v, true
		}
	}
	return "", false
}

// cachedMembers returns the members with their cached catalogs for the
// version used with clientVersion, in configuration order; unavailable
// members have no catalog (§4.8.2).
func (a *Aggregate) cachedMembers(clientVersion string) []memberCatalog {
	var out []memberCatalog
	for _, name := range a.opts.Members {
		e := a.opts.Cache.Get(name)
		if e == nil {
			continue
		}
		mc := memberCatalog{Name: name, Namespace: e.Namespace, Instructions: e.Backend.Config().Instructions}
		if e.Available() {
			if v, ok := a.memberVersion(clientVersion, e); ok {
				mc.Catalog = e.Catalog(v)
			}
		}
		out = append(out, mc)
	}
	return out
}

// reportEvents aggregates the cached catalogs and reports new findings to
// the inspector; findings already reported are not repeated (D39).
func (a *Aggregate) reportEvents() {
	v, _ := a.clientVersion(a.opts.Preferred)
	cat := buildAggregateCatalog(a.identity(), a.cachedMembers(v))
	a.mu.Lock()
	var fresh []memberEvent
	seen := map[string]bool{}
	for _, e := range cat.Events {
		key := eventKey(e)
		seen[key] = true
		if !a.events[key] {
			fresh = append(fresh, e)
		}
	}
	a.events = seen
	a.mu.Unlock()
	for _, e := range fresh {
		a.opts.Logger.Warn(e.Event.Message, "member", e.Member, "details", e.Event.Details)
		a.opts.Inspector.OnBackendEvent(context.Background(), e.Member, e.Event)
	}
}

func eventKey(e memberEvent) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\x00%v\x00%s", e.Member, e.Event.Kind, e.Event.Message)
	for _, k := range slices.Sorted(maps.Keys(e.Event.Details)) {
		fmt.Fprintf(&b, "\x00%s=%s", k, e.Event.Details[k])
	}
	return b.String()
}

// refreshStateless rebuilds the merged catalog for stateless clients.
func (a *Aggregate) refreshStateless() {
	a.statelessCat.Store(buildAggregateCatalog(a.identity(), a.cachedMembers(config.ProtocolVersion20260728)))
}

// memberUpdated is called when a member's cache entry changes: findings are
// reported, every session re-merges its catalog (D58), and the listen
// streams of stateless clients follow the new merged catalog (§4.7.2).
func (a *Aggregate) memberUpdated(*backend.Entry) {
	a.refreshStateless()
	a.reportEvents()
	for _, s := range a.Sessions() {
		s.rebuild()
	}
	for _, b := range a.allBindings() {
		b.resyncListens()
	}
}

// NewSession sets up a session of an old-protocol client per DESIGN.md §4.1
// and §4.8.4: it informs the inspector, inspects the initialize request, and
// creates the per-session front server with the merged catalog. Member
// instances are started by the first request routed to them (D42).
func (a *Aggregate) NewSession(ctx context.Context, p SessionParams) (*AggSession, error) {
	init := p.Initialize
	if init == nil {
		init = &mcp.InitializeParams{}
	}
	if !a.anyAvailable() {
		return nil, ErrUnavailable
	}
	s := newAggSession(a, p)

	if err := a.opts.Inspector.OnSessionOpen(ctx, s); err != nil {
		return nil, &RejectedError{Message: err.Error(), Err: err}
	}
	opened := false
	defer func() {
		if !opened {
			a.opts.Inspector.OnSessionClose(ctx, s, errSetupFailed)
		}
	}()

	// The initialize request belongs to the aggregate, not to a member.
	m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Request, Method: "initialize"}
	v, err := s.inspectValue(ctx, m, init)
	if err != nil {
		return nil, &RejectedError{Message: rejectMessage(err), Err: err}
	}
	init = v.(*mcp.InitializeParams)

	version, ok := a.clientVersion(init.ProtocolVersion)
	if !ok || !a.anyOldMember(version) {
		// Sessions exist only with at least one old member (D19, D42); the
		// sessionless old → new mode follows in M3.
		return nil, fmt.Errorf("%w: client requested %q", ErrNoCommonVersion, init.ProtocolVersion)
	}
	if err := s.start(ctx, init, version); err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.sessions[s.id] = s
	a.mu.Unlock()
	s.life.start(s.auth.Load())
	opened = true
	s.logger.Info("session opened", "protocol_version", version, "members", s.memberVersions())
	return s, nil
}

// anyOldMember reports whether an available member is spoken to in an old
// protocol version by a session with clientVersion.
func (a *Aggregate) anyOldMember(clientVersion string) bool {
	for _, name := range a.opts.Members {
		e := a.opts.Cache.Get(name)
		if !e.Available() {
			continue
		}
		if v, ok := a.memberVersion(clientVersion, e); ok && v < config.ProtocolVersion20260728 {
			return true
		}
	}
	return false
}

// Sessionless reports whether old-protocol clients are served without a
// session: no available member speaks an old version (old → new, D62,
// §4.8.4).
func (a *Aggregate) Sessionless() bool {
	v, ok := a.clientVersion("")
	return ok && !a.anyOldMember(v)
}

func (a *Aggregate) anyAvailable() bool {
	for _, name := range a.opts.Members {
		if a.opts.Cache.Get(name).Available() {
			return true
		}
	}
	return false
}
