// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// Session is a stateful session of an old-protocol client on a
// single-back-end route: a per-session front server (D10) and one back-end
// instance. It implements inspect.SessionContext.
type Session struct {
	peer
	route *Route
	entry *backend.Entry // cache entry at session start

	srv  *mcp.Server
	inst *backend.Instance
	ss   atomic.Pointer[mcp.ServerSession]

	watchOnce sync.Once
	closeOnce sync.Once
	closed    chan struct{}

	inflight inflight
	mirror   mirror

	rootsMu      sync.Mutex
	rootsToggled bool

	life lifecycle
}

var _ inspect.SessionContext = (*Session)(nil)

func newSession(r *Route, p SessionParams, e *backend.Entry) *Session {
	s := &Session{
		route: r,
		peer: peer{
			id:        p.ID,
			routeName: r.opts.Backend,
			backend:   r.opts.Backend,
			ins:       r.opts.Inspector,
			logger:    r.opts.Logger.With("route", r.opts.Backend, "session", p.ID),
		},
		entry:  e,
		closed: make(chan struct{}),
	}
	s.terminate = s.Close
	s.life.init(r.opts.GracePeriod, r.opts.CloseMargin, s.Close)
	s.catalogFor = func(be string) *backend.Catalog { return r.catalogFor(s.protocolVersion)(be) }
	s.filterHidden = cacheFilterHidden(r.opts.Cache)
	if init := p.Initialize; init != nil {
		s.protocolVersion = init.ProtocolVersion
		s.setClientInfo(init.ClientInfo)
	}
	if p.Auth != nil {
		s.auth.Store(p.Auth)
	}
	s.inflight.init()
	return s
}

// start opens the back-end instance and creates the front server.
func (s *Session) start(ctx context.Context, init *mcp.InitializeParams, version string) error {
	caps := init.Capabilities
	if caps == nil {
		caps = &mcp.ClientCapabilities{}
	}
	inst, err := s.entry.Backend.Open(ctx, backend.OpenOptions{
		ProtocolVersion: version,
		ClientInfo:      init.ClientInfo,
		ClientOptions: &mcp.ClientOptions{
			// Announce exactly the client's capabilities (G5); no handlers
			// are set, back-end-to-client traffic is forwarded by middleware.
			Capabilities:   caps,
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		},
		ReceivingMiddleware: []mcp.Middleware{s.backMiddleware},
	})
	if err != nil {
		return err
	}
	s.inst = inst
	s.protocolVersion = inst.ProtocolVersion()

	res := inst.InitializeResult()
	cfg := s.entry.Backend.Config()
	opts := &mcp.ServerOptions{
		Instructions:              s.filterInstructions(ctx, s.backend, instructions(cfg.Instructions, res.Instructions)),
		Capabilities:              frontCapabilities(res.Capabilities),
		SupportedProtocolVersions: []string{s.protocolVersion},
		GetSessionID:              func() string { return s.id },
		Logger:                    s.logger,
	}
	if res.Capabilities != nil && res.Capabilities.Resources != nil && res.Capabilities.Resources.Subscribe {
		opts.SubscribeHandler = s.subscribe
		opts.UnsubscribeHandler = s.unsubscribe
	}
	info := res.ServerInfo
	if info == nil {
		info = &mcp.Implementation{Name: cfg.Name}
	}
	s.srv = mcp.NewServer(info, opts)
	s.srv.AddReceivingMiddleware(s.frontMiddleware)
	s.mirror.init(s.srv, inst.Session(), s.logger)
	s.mirror.filter = func(ctx context.Context, c *backend.Catalog) *backend.Catalog {
		return s.computeVisible(ctx, s.backend, c)
	}
	if err := s.mirror.sync(ctx); err != nil {
		inst.Close()
		return err
	}
	return nil
}

// instructions applies the back end's instruction mode (D50).
func instructions(cfg config.Instructions, fromBackend string) string {
	switch cfg.Mode {
	case config.InstructionsReplace:
		return cfg.Text
	case config.InstructionsAppend:
		if fromBackend == "" {
			return cfg.Text
		}
		return fromBackend + "\n\n" + cfg.Text
	case config.InstructionsDrop:
		return ""
	}
	return fromBackend
}

// frontCapabilities returns the capabilities announced to the client: the
// back end's (D21), without the tasks extension (D46).
func frontCapabilities(caps *mcp.ServerCapabilities) *mcp.ServerCapabilities {
	if caps == nil {
		return &mcp.ServerCapabilities{}
	}
	c := *caps
	if _, ok := c.Extensions["io.modelcontextprotocol/tasks"]; ok {
		ext := map[string]any{}
		for k, v := range c.Extensions {
			if k != "io.modelcontextprotocol/tasks" {
				ext[k] = v
			}
		}
		c.Extensions = ext
	}
	return &c
}

// Server returns the per-session front server; the front end hands it to the
// SDK's HTTP handler for this session.
func (s *Session) Server() *mcp.Server { return s.srv }

// Instance returns the session's back-end instance.
func (s *Session) Instance() *backend.Instance { return s.inst }

// Attached reports whether the SDK has delivered a message of this session,
// i.e. accepted it. The front end closes a session that was set up but never
// attached.
func (s *Session) Attached() bool { return s.ss.Load() != nil }

// CancelRequest cancels the forwarded request with the given client
// JSON-RPC id (e.g. when its stream is cut at the token deadline, §6.1).
func (s *Session) CancelRequest(id string) { s.inflight.cancel(id) }

// Done is closed when the session has been closed.
func (s *Session) Done() <-chan struct{} { return s.closed }

// noteServerSession records the SDK's server session on the first message
// and starts watching for the end of either side.
func (s *Session) noteServerSession(req mcp.Request) {
	ss, ok := req.GetSession().(*mcp.ServerSession)
	if !ok || ss == nil {
		return
	}
	s.watchOnce.Do(func() {
		s.ss.Store(ss)
		go s.watch(ss)
	})
}

// watch closes the session when the client side ends (e.g. DELETE) or the
// back-end process exits.
func (s *Session) watch(ss *mcp.ServerSession) {
	front := make(chan struct{})
	go func() {
		ss.Wait()
		close(front)
	}()
	select {
	case <-front:
		s.Close(errClientClosed)
	case <-s.inst.Done():
		s.Close(errBackendExited)
	case <-s.closed:
	}
}

// Close closes the session: the front server session (later requests with
// its ID get 404), the back-end instance, and informs the inspector exactly
// once (OnSessionClose).
func (s *Session) Close(reason error) {
	s.closeOnce.Do(func() {
		s.life.stop()
		s.route.remove(s.id)
		if ss := s.ss.Load(); ss != nil {
			ss.Close()
		}
		if s.inst != nil {
			s.inst.Close()
		}
		s.ins.OnSessionClose(context.Background(), s, reason)
		s.logger.Info("session closed", "reason", reason)
		// Done is signalled last, when everything has been cleaned up.
		close(s.closed)
	})
}
