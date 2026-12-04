// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/insist"
	"github.com/e4t/mcp-secproxy/internal/metrics"
	"github.com/e4t/mcp-secproxy/proxy"
)

type (
	sessionKey   struct{}
	statelessKey struct{}
	connIDKey    struct{}
)

// routeEntry is one path of the routing table.
type routeEntry struct {
	route       endpoint
	path        string
	metadataURL string // advertised in WWW-Authenticate
	auth        func(http.Handler) http.Handler
	stateful    http.Handler // SDK handler for old-protocol sessions
	stateless   http.Handler // SDK handler for 2026-07-28 requests
	insist      *insist.Tracker
	metrics     *metrics.Proxy
	maxBody     int64
	readTimeout time.Duration
	closeMargin time.Duration
	logger      *slog.Logger
}

// sdkHandlers are the SDK's HTTP handlers of a route. The stateful handler
// keeps the route's sessions, so the handlers must outlive rebuilds of the
// routing table (cache updates, SIGHUP); otherwise open sessions would get
// "session not found".
type sdkHandlers struct {
	stateful  http.Handler // old-protocol sessions
	stateless http.Handler // 2026-07-28 requests
}

func newSDKHandlers(cfg *config.Config, logger *slog.Logger) *sdkHandlers {
	maxBody := int64(cfg.HTTP.MaxRequestBody)
	return &sdkHandlers{
		stateful: mcp.NewStreamableHTTPHandler(func(req *http.Request) *mcp.Server {
			if sess, ok := req.Context().Value(sessionKey{}).(session); ok {
				return sess.Server()
			}
			return nil
		}, &mcp.StreamableHTTPOptions{
			// Replays messages on GET streams re-opened after a cut (§6.1).
			EventStore:                 mcp.NewMemoryEventStore(nil),
			MaxRequestBodyBytes:        maxBody,
			DisableLocalhostProtection: !cfg.HTTP.LocalhostRebindingProtection,
			Logger:                     logger,
		}),
		stateless: mcp.NewStreamableHTTPHandler(func(req *http.Request) *mcp.Server {
			if q, ok := req.Context().Value(statelessKey{}).(*proxy.StatelessRequest); ok {
				return q.Server
			}
			return nil
		}, &mcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
			MaxRequestBodyBytes:          maxBody,
			DisableLocalhostProtection:   !cfg.HTTP.LocalhostRebindingProtection,
			Logger:                       logger,
		}),
	}
}

func newRouteEntry(r endpoint, h *sdkHandlers, path, metadataURL string, auth func(http.Handler) http.Handler, s *Server) *routeEntry {
	cfg := s.config()
	e := &routeEntry{
		route:       r,
		path:        path,
		metadataURL: metadataURL,
		auth:        auth,
		insist:      s.insist,
		metrics:     s.metrics,
		maxBody:     int64(cfg.HTTP.MaxRequestBody),
		readTimeout: cfg.HTTP.ReadTimeout,
		logger:      s.logger.With("route", r.Name()),
	}
	if cfg.Auth.Enabled {
		e.closeMargin = cfg.Auth.CloseMargin
	}
	e.stateful, e.stateless = h.stateful, h.stateless
	return e
}

// ServeHTTP authorizes the request (if enabled) and dispatches it.
func (e *routeEntry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e.auth != nil {
		e.auth(http.HandlerFunc(e.dispatch)).ServeHTTP(w, r)
		return
	}
	e.dispatch(w, r)
}

// dispatch routes a request by protocol version and session (§4.7.1).
func (e *routeEntry) dispatch(w http.ResponseWriter, r *http.Request) {
	info := authz.FromContext(r.Context())
	var pk peeked
	if r.Method == http.MethodPost {
		body, err := readBody(w, r, e.maxBody, e.readTimeout)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "reading request body failed", http.StatusBadRequest)
			}
			return
		}
		pk = parseBody(body)
	}

	version := r.Header.Get("MCP-Protocol-Version")
	key := clientKey(info, r, pk)
	if version >= config.ProtocolVersion20260728 {
		e.serveStateless(w, r, info, pk, version, key)
		return
	}
	if pk.method == "initialize" {
		// A fallback to the old version clears a pending rejection (D45).
		e.insist.FellBack(key)
	}
	if e.route.sessionless() {
		// Old → new on an aggregate without old members: no session (D62).
		if version == "" {
			version = config.ProtocolVersion20251125
		}
		e.serveStateless(w, r, info, pk, version, key)
		return
	}
	if r.Header.Get("Mcp-Session-Id") == "" {
		e.serveInitialize(w, r, info, pk)
		return
	}
	e.serveSession(w, r, info, pk)
}

// serveInitialize handles an old-protocol request without session: only
// initialize is accepted (D19); it sets up the session (§4.1).
func (e *routeEntry) serveInitialize(w http.ResponseWriter, r *http.Request, info *authz.Info, pk peeked) {
	if r.Method != http.MethodPost || pk.batch || pk.method != "initialize" || !pk.isCall() {
		http.Error(w, "Bad Request: requests without a session must be initialize", http.StatusBadRequest)
		return
	}
	var params mcp.InitializeParams
	if len(pk.params) > 0 && json.Unmarshal(pk.params, &params) != nil {
		http.Error(w, "Bad Request: invalid initialize params", http.StatusBadRequest)
		return
	}
	sess, err := e.route.newSession(r.Context(), proxy.SessionParams{ID: rand.Text(), Auth: info, Initialize: &params})
	if err != nil {
		e.setupError(w, pk.id, err)
		return
	}
	end := sess.Begin()
	defer func() {
		end()
		if !sess.Attached() {
			sess.Close(proxy.ErrNotEstablished)
		}
	}()
	ctx := context.WithValue(r.Context(), sessionKey{}, sess)
	e.serveGuarded(w, r.WithContext(ctx), info, pk, e.stateful, sess.CancelRequest, nil)
}

// serveSession handles an old-protocol request of an existing session.
func (e *routeEntry) serveSession(w http.ResponseWriter, r *http.Request, info *authz.Info, pk peeked) {
	sess := e.route.session(r.Header.Get("Mcp-Session-Id"))
	if sess == nil {
		// Unknown or closed: the SDK answers 404 (D17).
		e.stateful.ServeHTTP(w, r)
		return
	}
	if info != nil {
		switch v := sess.UpdateCredential(r.Context(), info); v.Action {
		case inspect.Deny:
			insufficientScope(w, e.metadataURL, verdictMessage(v, "token change denied by policy"))
			return
		case inspect.Terminate:
			http.Error(w, "session terminated", http.StatusNotFound)
			return
		}
	}
	end := sess.Begin()
	defer end()
	e.serveGuarded(w, r, info, pk, e.stateful, sess.CancelRequest, nil)
}

// serveStateless handles a 2026-07-28 request (§4.7.2), or a request of a
// sessionless old client on an aggregate (D62).
func (e *routeEntry) serveStateless(w http.ResponseWriter, r *http.Request, info *authz.Info, pk peeked, version, key string) {
	if r.Method != http.MethodPost {
		e.stateless.ServeHTTP(w, r) // 405
		return
	}
	connID, _ := r.Context().Value(connIDKey{}).(string)
	q, err := e.route.Stateless(r.Context(), proxy.RequestInfo{ConnID: connID, Auth: info, Method: pk.method,
		ProtocolVersion: version, ClientKey: key})
	if err != nil {
		var de *proxy.CredentialDeniedError
		if errors.As(err, &de) {
			insufficientScope(w, e.metadataURL, de.Message)
			return
		}
		e.setupError(w, pk.id, err)
		return
	}
	ctx := context.WithValue(r.Context(), statelessKey{}, q)
	e.serveGuarded(w, r.WithContext(ctx), info, pk, e.stateless, q.CancelRequest, q.EndListen)
}

// serveGuarded serves r with h behind the write guard and the stream
// deadline of the request's token (§6.1).
func (e *routeEntry) serveGuarded(w http.ResponseWriter, r *http.Request, info *authz.Info, pk peeked,
	h http.Handler, cancelRequest func(string), endListen func()) {
	var expiry time.Time
	if info != nil {
		expiry = info.Expiry
	}
	g := newGuardWriter(w, expiry)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	a := deadlineActions{cancelCtx: cancel, endListen: endListen,
		onCut: func(stream string) { e.metrics.DeadlineCuts.Inc(e.route.Name(), stream) }}
	switch {
	case r.Method == http.MethodGet:
		a.kind = streamGET
	case pk.method == "subscriptions/listen" && endListen != nil:
		a.kind = streamListen
	case pk.isCall():
		a.kind = streamRequest
		a.id = pk.id
		id := idString(pk.id)
		a.cancelReq = func() { cancelRequest(id) }
	}
	stop := armDeadline(g, expiry, e.closeMargin, a)
	defer stop()
	h.ServeHTTP(g, r.WithContext(ctx))
}

// setupError maps the proxy core's set-up errors to HTTP responses.
func (e *routeEntry) setupError(w http.ResponseWriter, id json.RawMessage, err error) {
	var re *proxy.RejectedError
	switch {
	case errors.Is(err, proxy.ErrUnavailable):
		http.Error(w, "back end not available", http.StatusServiceUnavailable)
	case errors.Is(err, proxy.ErrNoCommonVersion):
		http.Error(w, "Bad Request: unsupported protocol version", http.StatusBadRequest)
	case errors.As(err, &re):
		jsonrpcError(w, http.StatusForbidden, id, inspect.CodeDenied, re.Message, nil)
	default:
		e.logger.Error("setting up the request failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func verdictMessage(v inspect.Verdict, def string) string {
	if v.Error != nil && v.Error.Message != "" {
		return v.Error.Message
	}
	return def
}
