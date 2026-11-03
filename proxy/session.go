// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// Session is a stateful session of an old-protocol client on a
// single-back-end route: a per-session front server (D10) and one back-end
// instance. It implements inspect.SessionContext.
type Session struct {
	id     string
	route  *Route
	ins    inspect.Inspector
	logger *slog.Logger
	entry  *backend.Entry // cache entry at session start

	clientName, clientVersion string
	protocolVersion           string // toward the client (= toward the back end, D21)
	auth                      atomic.Pointer[authz.Info]
	values                    sync.Map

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

	lifeMu sync.Mutex
	life   lifecycle
}

var _ inspect.SessionContext = (*Session)(nil)

func newSession(r *Route, p SessionParams, e *backend.Entry) *Session {
	s := &Session{
		id:     p.ID,
		route:  r,
		ins:    r.opts.Inspector,
		logger: r.opts.Logger.With("route", r.opts.Backend, "session", p.ID),
		entry:  e,
		closed: make(chan struct{}),
	}
	if init := p.Initialize; init != nil {
		s.protocolVersion = init.ProtocolVersion
		if init.ClientInfo != nil {
			s.clientName, s.clientVersion = init.ClientInfo.Name, init.ClientInfo.Version
		}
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
		Instructions:              instructions(cfg.Instructions, res.Instructions),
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
	s.mirror.init(s)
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
		s.stopLifecycle()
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

// SessionContext implementation.

func (s *Session) ID() string                   { return s.id }
func (s *Session) Route() string                { return s.route.opts.Backend }
func (s *Session) Auth() *authz.Info            { return s.auth.Load() }
func (s *Session) ClientInfo() (string, string) { return s.clientName, s.clientVersion }
func (s *Session) ProtocolVersion() string      { return s.protocolVersion }
func (s *Session) Values() *sync.Map            { return &s.values }

// VisibleCatalog returns the back end's cached catalog for the session's
// protocol version. In M1 list filtering is done per response by the
// inspector, so this is the unfiltered catalog.
func (s *Session) VisibleCatalog(backendName string) *inspect.Catalog {
	if backendName != s.route.opts.Backend {
		return nil
	}
	e := s.route.opts.Cache.Get(backendName)
	if c := e.Catalog(s.protocolVersion); c != nil {
		return c.Inspect(backendName)
	}
	return nil
}

// Terminate closes the session asynchronously.
func (s *Session) Terminate(reason error) { go s.Close(reason) }
