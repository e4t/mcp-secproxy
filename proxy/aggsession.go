// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

var errMemberExited = errors.New("a member's back-end process exited; session drained")

// closingError is the error for requests of a draining session (D43).
func closingError() error {
	return &jsonrpc.Error{Code: inspect.CodeSessionClosing,
		Message: "a back end of this session terminated; finish pending work and re-initialize"}
}

// AggSession is a stateful session of an old-protocol client on an
// aggregated route: one per-session front server with the merged catalog
// and one lazily started instance per member (D42). It implements
// inspect.SessionContext; messages name their member in Message.Backend and
// carry the member's original names (D40).
type AggSession struct {
	peer
	agg  *Aggregate
	init *mcp.InitializeParams // as inspected

	srv *mcp.Server
	ss  atomic.Pointer[mcp.ServerSession]

	members []*member // available at session start, configuration order
	byName  map[string]*member

	catMu  sync.Mutex // serializes rebuilds
	cat    atomic.Pointer[aggregateCatalog]
	mirror mirror

	progress progressMap

	logLevel atomic.Pointer[mcp.LoggingLevel]

	drainMu  sync.Mutex
	draining bool
	pending  int // forwarded requests in progress

	life      lifecycle
	watchOnce sync.Once
	closing   atomic.Bool
	closeOnce sync.Once
	closed    chan struct{}
}

var _ inspect.SessionContext = (*AggSession)(nil)

// member is a member back end within one session.
type member struct {
	s         *AggSession
	name      string
	namespace string
	version   string // protocol version toward the member (D45)
	backend   *backend.Backend

	mu     sync.Mutex
	inst   *backend.Instance
	closed bool
	dead   bool
	// live is the member's catalog listed from its instance after it
	// reported list_changed; until then the cached catalog applies (D58).
	live         *backend.Catalog
	rootsToggled bool

	inflight inflight
}

func newAggSession(a *Aggregate, p SessionParams) *AggSession {
	s := &AggSession{
		agg: a,
		peer: peer{
			id:        p.ID,
			routeName: a.opts.Name,
			ins:       a.opts.Inspector,
			logger:    a.opts.Logger.With("session", p.ID),
		},
		byName: map[string]*member{},
		closed: make(chan struct{}),
	}
	s.terminate = s.Close
	s.catalogFor = s.memberCatalog
	s.filterHidden = cacheFilterHidden(a.opts.Cache)
	s.life.init(a.opts.GracePeriod, a.opts.CloseMargin, s.Close)
	s.progress.init()
	if init := p.Initialize; init != nil {
		s.protocolVersion = init.ProtocolVersion
		s.setClientInfo(init.ClientInfo)
	}
	if p.Auth != nil {
		s.auth.Store(p.Auth)
	}
	return s
}

// start determines the members and their versions and creates the front
// server from the merged catalog.
func (s *AggSession) start(ctx context.Context, init *mcp.InitializeParams, version string) error {
	s.init = init
	s.protocolVersion = version
	for _, name := range s.agg.opts.Members {
		e := s.agg.opts.Cache.Get(name)
		if !e.Available() {
			s.logger.Warn("member not available; omitted from the session", "member", name)
			continue
		}
		v, ok := s.agg.memberVersion(version, e)
		if !ok {
			continue
		}
		m := &member{s: s, name: name, namespace: e.Namespace, version: v, backend: e.Backend}
		m.inflight.init()
		s.members = append(s.members, m)
		s.byName[name] = m
	}
	if len(s.members) == 0 {
		return ErrUnavailable
	}

	members := s.memberCatalogs()
	cat := buildAggregateCatalog(s.agg.identity(), members)
	s.cat.Store(cat)
	// Instructions and serverInfo as presented to this client (D50); they
	// are sent once, with the initialize result.
	shown := buildAggregateCatalog(s.agg.identity(), s.presentMembers(ctx, members, "initialize"))
	opts := &mcp.ServerOptions{
		Instructions:              shown.Instructions,
		Capabilities:              aggregateFrontCapabilities(cat.Capabilities),
		SupportedProtocolVersions: []string{version},
		GetSessionID:              func() string { return s.id },
		Logger:                    s.logger,
	}
	if c := cat.Capabilities.Resources; c != nil && c.Subscribe {
		opts.SubscribeHandler = s.subscribe
		opts.UnsubscribeHandler = s.unsubscribe
	}
	s.srv = mcp.NewServer(shown.ServerInfo, opts)
	s.srv.AddReceivingMiddleware(s.frontMiddleware)
	s.mirror.init(s.srv, nil, s.logger)
	s.mirror.syncCatalog(mirrorCatalog(s.visibleMerged(ctx, s.agg.identity(), cat)))
	return nil
}

// aggregateFrontCapabilities announces list changes for every list the
// aggregate offers: its lists change when members' catalogs change or the
// session drains (D43, D58), independent of the members' capabilities.
func aggregateFrontCapabilities(caps *mcp.ServerCapabilities) *mcp.ServerCapabilities {
	c := *caps
	if c.Tools != nil {
		c.Tools = &mcp.ToolCapabilities{ListChanged: true}
	}
	if c.Prompts != nil {
		c.Prompts = &mcp.PromptCapabilities{ListChanged: true}
	}
	if c.Resources != nil {
		c.Resources = &mcp.ResourceCapabilities{ListChanged: true, Subscribe: c.Resources.Subscribe}
	}
	return &c
}

// mirrorCatalog is what the front server mirrors of a merged catalog.
func mirrorCatalog(a *aggregateCatalog) *backend.Catalog {
	return &backend.Catalog{Tools: a.Tools, Prompts: a.Prompts, Resources: a.Resources, ResourceTemplates: a.ResourceTemplates}
}

// catalog returns the member's current catalog: live if it reported a list
// change, else cached; nil if it is not available.
func (m *member) catalog() *backend.Catalog {
	m.mu.Lock()
	live := m.live
	m.mu.Unlock()
	if live != nil {
		return live
	}
	return m.s.agg.opts.Cache.Get(m.name).Catalog(m.version)
}

// memberCatalog is the peer's catalog lookup for the inspector.
func (s *AggSession) memberCatalog(name string) *backend.Catalog {
	if m := s.byName[name]; m != nil {
		return m.catalog()
	}
	return nil
}

// memberCatalogs returns the session's members with their current catalogs;
// a draining session has none (D43).
func (s *AggSession) memberCatalogs() []memberCatalog {
	draining := s.isDraining()
	out := make([]memberCatalog, 0, len(s.members))
	for _, m := range s.members {
		mc := memberCatalog{Name: m.name, Namespace: m.namespace, Instructions: m.backend.Config().Instructions}
		if !draining {
			mc.Catalog = m.catalog()
		}
		out = append(out, mc)
	}
	return out
}

// rebuild re-merges the catalog and updates the mirror with the part
// visible to the client; the SDK sends */list_changed for what changed.
func (s *AggSession) rebuild() {
	s.catMu.Lock()
	defer s.catMu.Unlock()
	cat := buildAggregateCatalog(s.agg.identity(), s.memberCatalogs())
	s.cat.Store(cat)
	s.mirror.syncCatalog(mirrorCatalog(s.visibleMerged(context.Background(), s.agg.identity(), cat)))
}

func (s *AggSession) memberVersions() string {
	parts := make([]string, 0, len(s.members))
	for _, m := range s.members {
		parts = append(parts, m.name+"="+m.version)
	}
	return strings.Join(parts, ",")
}

// Server returns the per-session front server.
func (s *AggSession) Server() *mcp.Server { return s.srv }

// Attached reports whether the SDK has delivered a message of this session.
func (s *AggSession) Attached() bool { return s.ss.Load() != nil }

// Done is closed when the session has been closed.
func (s *AggSession) Done() <-chan struct{} { return s.closed }

// Begin records the start of an HTTP request or stream of this session; see
// lifecycle.begin.
func (s *AggSession) Begin() (end func()) { return s.life.begin() }

// UpdateCredential applies the token of a request of this session; see
// Session.UpdateCredential.
func (s *AggSession) UpdateCredential(ctx context.Context, info *authz.Info) inspect.Verdict {
	return s.checkCredential(ctx, info, func(info *authz.Info) {
		s.life.armDeadline(info)
		// What the client may see can change with its claims (§5 point 6).
		go s.rebuild()
	})
}

// CancelRequest cancels the forwarded request with the given client
// JSON-RPC id, whichever member it went to.
func (s *AggSession) CancelRequest(id string) {
	for _, m := range s.members {
		m.inflight.cancel(id)
	}
}

// noteServerSession records the SDK's server session on the first message
// and closes the session when the client side ends.
func (s *AggSession) noteServerSession(req mcp.Request) {
	ss, ok := req.GetSession().(*mcp.ServerSession)
	if !ok || ss == nil {
		return
	}
	s.watchOnce.Do(func() {
		s.ss.Store(ss)
		go func() {
			done := make(chan struct{})
			go func() {
				ss.Wait()
				close(done)
			}()
			select {
			case <-done:
				s.Close(errClientClosed)
			case <-s.closed:
			}
		}()
	})
}

// Close closes the session: the front server session, all member instances,
// and informs the inspector exactly once.
func (s *AggSession) Close(reason error) {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		s.life.stop()
		s.agg.remove(s.id)
		if ss := s.ss.Load(); ss != nil {
			ss.Close()
		}
		var wg sync.WaitGroup
		for _, m := range s.members {
			wg.Go(m.close)
		}
		wg.Wait()
		s.ins.OnSessionClose(context.Background(), s, reason)
		s.logger.Info("session closed", "reason", reason)
		close(s.closed)
	})
}

// --- draining (D43) ---

func (s *AggSession) isDraining() bool {
	s.drainMu.Lock()
	defer s.drainMu.Unlock()
	return s.draining
}

// beginRequest registers a forwarded request; a draining session refuses
// new ones with -31004.
func (s *AggSession) beginRequest() error {
	s.drainMu.Lock()
	defer s.drainMu.Unlock()
	if s.draining {
		return closingError()
	}
	s.pending++
	return nil
}

func (s *AggSession) endRequest() {
	s.drainMu.Lock()
	s.pending--
	idle := s.draining && s.pending == 0
	s.drainMu.Unlock()
	if idle {
		go s.Close(errMemberExited)
	}
}

// memberExited starts draining after a member instance ended unexpectedly:
// lists become empty (with list_changed), new requests get -31004, and the
// session closes once the pending requests have finished (D43).
func (s *AggSession) memberExited(m *member) {
	if s.closing.Load() {
		return
	}
	s.drainMu.Lock()
	already := s.draining
	s.draining = true
	idle := s.pending == 0
	s.drainMu.Unlock()
	if already {
		return
	}
	s.logger.Warn("member instance exited; draining the session", "member", m.name)
	s.rebuild()
	if idle {
		go s.Close(errMemberExited)
	}
}

// --- member instances ---

// instance returns the member's instance, starting it on first use (D42).
// A member that died is not restarted (D43).
func (m *member) instance(ctx context.Context) (*backend.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.closed:
		return nil, internalError("session closed")
	case m.dead:
		return nil, closingError()
	case m.inst != nil:
		return m.inst, nil
	}
	s := m.s
	caps := &mcp.ClientCapabilities{}
	if m.old() && s.init.Capabilities != nil {
		// Announce exactly the client's capabilities (G5); new members get
		// none, they cannot send requests to a sessionful client (D14).
		caps = s.init.Capabilities
	}
	inst, err := m.backend.Open(context.WithoutCancel(ctx), backend.OpenOptions{
		ProtocolVersion: m.version,
		ClientInfo:      s.init.ClientInfo,
		ClientOptions: &mcp.ClientOptions{
			Capabilities:   caps,
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
			// With these handlers set, the SDK client of a new member
			// subscribes to its list changes; the notifications themselves
			// are forwarded by backMiddleware.
			ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) {},
			PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) {},
			ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) {},
			ResourceUpdatedHandler:     func(context.Context, *mcp.ResourceUpdatedNotificationRequest) {},
		},
		ReceivingMiddleware: []mcp.Middleware{m.backMiddleware},
	})
	if err != nil {
		s.logger.Error("starting a member failed", "member", m.name, "error", err)
		return nil, internalError("back end %s not available", m.namespace)
	}
	m.inst = inst
	if lvl := s.logLevel.Load(); lvl != nil && hasLogging(inst) {
		if err := inst.Session().SetLoggingLevel(ctx, &mcp.SetLoggingLevelParams{Level: *lvl}); err != nil {
			s.logger.Warn("setting the log level of a member failed", "member", m.name, "error", err)
		}
	}
	go m.watch(inst)
	return inst, nil
}

func (m *member) old() bool { return m.version < config.ProtocolVersion20260728 }

func hasLogging(inst *backend.Instance) bool {
	caps := inst.InitializeResult().Capabilities
	return caps != nil && caps.Logging != nil
}

// running returns the member's instance if it is running.
func (m *member) running() *backend.Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.dead {
		return nil
	}
	return m.inst
}

func (m *member) watch(inst *backend.Instance) {
	select {
	case <-inst.Done():
	case <-m.s.closed:
		return
	}
	m.mu.Lock()
	expected := m.closed
	m.dead = true
	m.mu.Unlock()
	if !expected {
		m.s.memberExited(m)
	}
}

func (m *member) close() {
	m.mu.Lock()
	m.closed = true
	inst := m.inst
	m.mu.Unlock()
	if inst != nil {
		inst.Close()
	}
}

// --- progress tokens of member-to-client requests (D59) ---

// progressMap maps the session-unique progress tokens given to the client
// in member-to-client requests back to the member and its own token.
type progressMap struct {
	mu   sync.Mutex
	seq  uint64
	byID map[string]progressTarget
}

type progressTarget struct {
	m     *member
	token any
}

func (p *progressMap) init() { p.byID = map[string]progressTarget{} }

// add registers a member's token and returns the token for the client;
// call release when the request is done.
func (p *progressMap) add(m *member, token any) (string, func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	id := fmt.Sprintf("secproxy-%d", p.seq)
	p.byID[id] = progressTarget{m: m, token: token}
	return id, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.byID, id)
	}
}

func (p *progressMap) lookup(token any) (progressTarget, bool) {
	id, ok := token.(string)
	if !ok {
		return progressTarget{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.byID[id]
	return t, ok
}

// cloneParams returns a shallow copy of request params with their own _meta,
// so that names or tokens can be changed without touching the original.
func cloneParams[P mcp.Params](p P) P {
	rv := reflect.ValueOf(p)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return p
	}
	cp := reflect.New(rv.Elem().Type())
	cp.Elem().Set(rv.Elem())
	out := cp.Interface().(P)
	if m := p.GetMeta(); m != nil {
		out.SetMeta(maps.Clone(m))
	}
	return out
}
