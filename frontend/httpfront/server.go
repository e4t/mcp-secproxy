// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package httpfront is the HTTP front end: TLS, OAuth2 per route, the
// dispatcher between stateful and stateless handling, token lifetime
// enforcement, and the routing table (DESIGN.md §4.7, §6, §7).
package httpfront

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/insist"
	"github.com/e4t/mcp-secproxy/internal/metrics"
	"github.com/e4t/mcp-secproxy/internal/reqstate"
	"github.com/e4t/mcp-secproxy/internal/version"
	"github.com/e4t/mcp-secproxy/proxy"
)

// shutdownTimeout bounds the graceful shutdown of the HTTP server.
const shutdownTimeout = 10 * time.Second

// Server is the HTTP front end with its routes.
type Server struct {
	logger *slog.Logger
	ins    inspect.Inspector
	cache  *backend.Cache

	cfg      atomic.Pointer[config.Config]
	verifier authz.TokenVerifier // nil if auth is disabled
	insist   *insist.Tracker
	metrics  *metrics.Proxy
	replay   *reqstate.Ring
	keys     *authz.JWKSProvider

	mu         sync.Mutex
	routes     map[string]*proxy.Route // by back-end name
	aggregates map[string]*aggregateState
	handlers   map[endpoint]*sdkHandlers // per route or aggregate, kept across rebuilds
	table      atomic.Pointer[routingTable]

	conns   sync.Map // net.Conn → connection ID
	connSeq atomic.Uint64

	// Certificates of the main and the metrics listener, re-read on
	// SIGHUP (nil without TLS).
	mainCert, metricsCert atomic.Pointer[certificate]

	ready       chan struct{} // closed when the listener accepts connections
	addr        atomic.Value  // net.Addr of the listener
	metricsAddr atomic.Value  // net.Addr of the metrics listener, if any
}

// aggregateState is an aggregated route with the configuration it was
// created from.
type aggregateState struct {
	cfg config.Aggregate
	agg *proxy.Aggregate
}

// routingTable maps request paths to routes and metadata documents.
type routingTable struct {
	routes   map[string]*routeEntry
	metadata map[string]http.Handler
}

// Option configures a Server.
type Option func(*options)

type options struct {
	jwksClient *http.Client
}

// WithJWKSClient sets the HTTP client used to fetch the authorization
// server's metadata and keys (e.g. with a custom CA).
func WithJWKSClient(c *http.Client) Option { return func(o *options) { o.jwksClient = c } }

// New creates the front end for cfg. It does not start anything.
func New(cfg *config.Config, ins inspect.Inspector, logger *slog.Logger, opts ...Option) (*Server, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	m := metrics.NewProxy(version.Version)
	ins = m.Inspector(ins, proxy.CloseReason)
	s := &Server{
		logger:     logger,
		ins:        ins,
		metrics:    m,
		routes:     map[string]*proxy.Route{},
		aggregates: map[string]*aggregateState{},
		handlers:   map[endpoint]*sdkHandlers{},
		ready:      make(chan struct{}),
	}
	s.cfg.Store(cfg)
	id := cfg.HTTP.InsistDetection
	s.insist = insist.New(id.RetryWindow, id.Remember, id.MaxEntries)
	s.insist.Detected = func() { m.InsistDetections.Inc() }
	ring, err := reqstate.NewRing(cfg.RequestState.MaxAge, cfg.RequestState.KeyLifetime)
	if err != nil {
		return nil, err
	}
	s.replay = ring
	m.Registry.NewGaugeFunc("mcp_secproxy_insist_tracked_clients",
		"Clients currently tracked by insist detection.", func() float64 { return float64(s.insist.Len()) })
	s.table.Store(&routingTable{routes: map[string]*routeEntry{}, metadata: map[string]http.Handler{}})
	s.cache = backend.NewCache(cfg.Backends, backend.CacheOptions{
		Allowed:   newestFirst(cfg.HTTP.SupportedProtocolVersions),
		Inspector: ins,
		Logger:    logger.With("component", "cache"),
	})
	if cfg.Auth.Enabled {
		s.keys = authz.NewJWKSProvider(authz.JWKSConfig{
			Issuer:     cfg.Auth.Issuer,
			JWKSURI:    cfg.Auth.JWKSURI,
			Refresh:    cfg.Auth.JWKSRefresh,
			HTTPClient: o.jwksClient,
			Logger:     logger.With("component", "jwks"),
		})
		v, err := authz.NewJWTVerifier(authz.JWTConfig{
			Issuer:     cfg.Auth.Issuer,
			Algorithms: cfg.Auth.Algorithms,
			Keys:       s.keys,
			ClockSkew:  cfg.Auth.ClockSkew,
		})
		if err != nil {
			return nil, err
		}
		s.verifier = v
	}
	return s, nil
}

func (s *Server) config() *config.Config { return s.cfg.Load() }

// newestFirst returns the versions sorted newest first.
func newestFirst(versions []string) []string {
	out := slices.Clone(versions)
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(b, a) })
	return out
}

// Run probes the back ends, listens and serves until ctx is cancelled, then
// shuts down: the HTTP server, all sessions and back-end instances.
func (s *Server) Run(ctx context.Context) error {
	cfg := s.config()
	s.cache.Start(ctx)
	s.cache.ProbeAll(ctx) // before accepting traffic (§4.8.2)
	if s.keys != nil {
		if err := s.keys.Refresh(ctx); err != nil {
			s.logger.Warn("loading the authorization server's keys failed; retrying on demand", "error", err)
		}
	}
	s.rebuild()
	unsubscribe := s.cache.OnUpdate(func(*backend.Entry) { s.rebuild() })
	defer unsubscribe()

	if cfg.Metrics.Enabled() {
		msrv, err := s.startMetrics(ctx, cfg)
		if err != nil {
			return err
		}
		defer msrv.Close()
	}
	ln, err := s.listen(ctx, cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		// No ReadTimeout (applied per request body, see readBody) and no
		// WriteTimeout: both would cut long-lived SSE streams (§7.1).
		ConnContext: s.connContext,
		ConnState:   s.connState,
		ErrorLog:    slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
	}
	s.addr.Store(ln.Addr())
	close(s.ready)
	s.logger.Info("listening", "addr", ln.Addr().String(), "tls", cfg.TLS.Enabled, "auth", cfg.Auth.Enabled)

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	select {
	case err := <-serveErr:
		s.closeAll(err)
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err = srv.Shutdown(sctx)
	s.closeAll(proxy.ErrShutdown)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return ctx.Err()
}

// listen opens the TCP listener with keepalive settings and, unless
// disabled, TLS.
func (s *Server) listen(ctx context.Context, cfg *config.Config) (net.Listener, error) {
	ka := cfg.HTTP.TCPKeepAlive
	lc := net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: ka.Idle, Interval: ka.Interval, Count: ka.Count,
	}}
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	if !cfg.TLS.Enabled {
		return ln, nil
	}
	cert, err := loadCertificate(cfg.TLS.Cert, cfg.TLS.Key)
	if err != nil {
		ln.Close()
		return nil, err
	}
	s.mainCert.Store(cert)
	minVersion := uint16(tls.VersionTLS13)
	if cfg.TLS.MinVersion == "1.2" {
		minVersion = tls.VersionTLS12
	}
	return tls.NewListener(ln, &tls.Config{
		GetCertificate: cert.get,
		MinVersion:     minVersion,
		NextProtos:     []string{"h2", "http/1.1"},
	}), nil
}

// Ready is closed when the server accepts connections; Addr is then valid.
func (s *Server) Ready() <-chan struct{} { return s.ready }

// Addr returns the listener's address once Ready is closed.
func (s *Server) Addr() net.Addr {
	a, _ := s.addr.Load().(net.Addr)
	return a
}

// Reload applies a new configuration (SIGHUP): back ends are re-read and
// re-probed, routes of new back ends are added and routes of removed back
// ends retired; TLS certificates and keys are read again (e.g. after a
// renewal); running sessions continue. Other listener, TLS and
// authorization settings take effect after a restart. A certificate that
// cannot be read is reported, and the current one stays in use.
func (s *Server) Reload(cfg *config.Config) error {
	s.cfg.Store(cfg)
	s.cache.Replace(context.Background(), cfg.Backends)
	s.rebuild()
	var errs []error
	if c := s.mainCert.Load(); c != nil && cfg.TLS.Enabled {
		errs = append(errs, s.reloadCertificate("main", c, cfg.TLS.Cert, cfg.TLS.Key))
	}
	if c := s.metricsCert.Load(); c != nil && cfg.Metrics.TLS.Enabled {
		errs = append(errs, s.reloadCertificate("metrics", c, cfg.Metrics.TLS.Cert, cfg.Metrics.TLS.Key))
	}
	return errors.Join(errs...)
}

func (s *Server) reloadCertificate(listener string, c *certificate, certFile, keyFile string) error {
	if err := c.reload(certFile, keyFile); err != nil {
		return fmt.Errorf("%s listener, keeping the current certificate: %w", listener, err)
	}
	s.logger.Info("TLS certificate reloaded", append([]any{"listener", listener}, c.describe()...)...)
	return nil
}

// rebuild recreates the routing table from the cache and the configuration:
// one route per available back end with its own endpoint (D41), and the
// aggregated routes (D23).
func (s *Server) rebuild() {
	cfg := s.config()
	s.mu.Lock()
	defer s.mu.Unlock()
	t := &routingTable{routes: map[string]*routeEntry{}, metadata: map[string]http.Handler{}}
	seen := map[string]bool{}
	used := map[endpoint]bool{}
	for _, e := range s.cache.Entries() {
		b := e.Backend.Config()
		ns := e.Namespace
		if ns == "" {
			ns = b.Namespace
		}
		// An unavailable back end with a known namespace keeps its route,
		// which answers 503 (§4.8.2); without a namespace there is no path.
		if ns == "" || !b.Expose.Path {
			continue
		}
		name := b.Name
		seen[name] = true
		r := s.routes[name]
		if r == nil {
			r = proxy.NewRoute(proxy.RouteOptions{
				Backend:     name,
				Cache:       s.cache,
				Inspector:   s.ins,
				Logger:      s.logger,
				Allowed:     newestFirst(cfg.HTTP.SupportedProtocolVersions),
				Preferred:   cfg.HTTP.PreferredProtocolVersion,
				GracePeriod: cfg.HTTP.GracePeriod,
				CloseMargin: s.closeMargin(cfg),
				Insist:      s.insist,
			})
			s.routes[name] = r
		}
		path := "/mcp/" + ns
		ep := routeEndpoint{r}
		t.routes[path] = newRouteEntry(ep, s.handlersFor(ep, used), path, b.Auth.ResourceMetadataURL, s.routeAuth(cfg, t, name, b.Auth), s)
	}
	for name, r := range s.routes {
		if !seen[name] {
			r.Close() // retired: running sessions continue, new requests get 404
			delete(s.routes, name)
		}
	}

	seen = map[string]bool{}
	for _, ac := range cfg.Aggregates {
		seen[ac.Name] = true
		st := s.aggregates[ac.Name]
		if st == nil || !reflect.DeepEqual(st.cfg, ac) {
			if st != nil {
				st.agg.Close() // changed: running sessions continue
			}
			st = &aggregateState{cfg: ac, agg: proxy.NewAggregate(proxy.AggregateOptions{
				Name:        ac.Name,
				Title:       ac.Title,
				Description: ac.Description,
				Members:     ac.Members,
				Cache:       s.cache,
				Inspector:   s.ins,
				Logger:      s.logger,
				Allowed:     newestFirst(cfg.HTTP.SupportedProtocolVersions),
				Preferred:   cfg.HTTP.PreferredProtocolVersion,
				GracePeriod: cfg.HTTP.GracePeriod,
				CloseMargin: s.closeMargin(cfg),
				Insist:      s.insist,
				Replay:      s.replay,
				OnReplay:    func(route, member, outcome string) { s.metrics.Replays.Inc(route, member, outcome) },
			})}
			s.aggregates[ac.Name] = st
		}
		ep := aggregateEndpoint{st.agg}
		t.routes[ac.Path] = newRouteEntry(ep, s.handlersFor(ep, used), ac.Path, ac.Auth.ResourceMetadataURL, s.routeAuth(cfg, t, ac.Name, ac.Auth), s)
	}
	for name, st := range s.aggregates {
		if !seen[name] {
			st.agg.Close()
			delete(s.aggregates, name)
		}
	}
	for ep := range s.handlers {
		if !used[ep] {
			delete(s.handlers, ep) // retired route or aggregate
		}
	}
	s.table.Store(t)
}

// handlersFor returns the SDK handlers of a route or aggregate, creating them
// on first use (s.mu held).
func (s *Server) handlersFor(ep endpoint, used map[endpoint]bool) *sdkHandlers {
	used[ep] = true
	h := s.handlers[ep]
	if h == nil {
		h = newSDKHandlers(s.config(), s.logger.With("route", ep.Name()))
		s.handlers[ep] = h
	}
	return h
}

// routeAuth returns the authorization middleware of a route and registers
// its protected-resource metadata (D20), or nil if auth is disabled.
func (s *Server) routeAuth(cfg *config.Config, t *routingTable, name string, ra config.RouteAuth) func(http.Handler) http.Handler {
	if s.verifier == nil {
		return nil
	}
	if u, err := url.Parse(ra.ResourceMetadataURL); err == nil {
		t.metadata[u.Path] = authz.MetadataHandler(ra.Resource, cfg.Auth.Issuer, ra.RequiredScopes)
	}
	return authz.Middleware(s.verifier, authz.Options{
		Resource:            ra.Resource,
		ResourceMetadataURL: ra.ResourceMetadataURL,
		RequiredScopes:      ra.RequiredScopes,
		ClockSkew:           cfg.Auth.ClockSkew,
		CloseMargin:         cfg.Auth.CloseMargin,
		Logger:              s.logger.With("route", name),
	})
}

// endpoints returns all routes and aggregated routes.
func (s *Server) endpoints() []endpoint {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]endpoint, 0, len(s.routes)+len(s.aggregates))
	for _, r := range s.routes {
		out = append(out, routeEndpoint{r})
	}
	for _, st := range s.aggregates {
		out = append(out, aggregateEndpoint{st.agg})
	}
	return out
}

func (s *Server) closeMargin(cfg *config.Config) time.Duration {
	if cfg.Auth.Enabled {
		return cfg.Auth.CloseMargin
	}
	return 0
}

// ServeHTTP routes requests by path.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t := s.table.Load()
	if e := t.routes[r.URL.Path]; e != nil {
		e.ServeHTTP(w, r)
		return
	}
	if m := t.metadata[r.URL.Path]; m != nil {
		m.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

// connContext gives every connection an ID for stateless back-end bindings
// (D12).
func (s *Server) connContext(ctx context.Context, c net.Conn) context.Context {
	id := strconv.FormatUint(s.connSeq.Add(1), 10)
	s.conns.Store(c, id)
	return context.WithValue(ctx, connIDKey{}, id)
}

// connState closes the stateless back ends of a closed connection.
func (s *Server) connState(c net.Conn, st http.ConnState) {
	if st != http.StateClosed && st != http.StateHijacked {
		return
	}
	v, ok := s.conns.LoadAndDelete(c)
	if !ok {
		return
	}
	for _, e := range s.endpoints() {
		e.ConnectionClosed(v.(string))
	}
}

// closeAll closes all sessions and back-end bindings.
func (s *Server) closeAll(reason error) {
	for _, e := range s.endpoints() {
		e.CloseAll(reason)
	}
}
