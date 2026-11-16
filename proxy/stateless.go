// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

var errConnectionClosed = errors.New("client connection closed")

// CredentialDeniedError is returned by Route.Stateless when the inspector
// denies a changed token (OnCredentialUpdate); the front end answers 403.
type CredentialDeniedError struct {
	Message string
	Data    json.RawMessage
}

func (e *CredentialDeniedError) Error() string { return "credential update denied: " + e.Message }

// RequestInfo describes a stateless (2026-07-28) request.
type RequestInfo struct {
	// ConnID identifies the client's HTTP connection (D12).
	ConnID string
	// Auth is the request's verified token, or nil if auth is disabled.
	Auth *authz.Info
	// Method is the request's JSON-RPC method if the front end knows it;
	// for subscriptions/listen (or an unknown method) the listen mirror is
	// prepared before the SDK attaches the request (see newStatelessRequest).
	Method string
	// ProtocolVersion is the request's protocol version (MCP-Protocol-Version;
	// 2025-11-25 for sessionless old clients on aggregates, D62).
	ProtocolVersion string
	// ClientKey identifies the client for insist detection (D45): client
	// identity plus self-reported client name; empty if unknown.
	ClientKey string
}

// oldClient reports whether the request uses an old protocol version (the
// sessionless old → new mode on aggregates, D62).
func (info RequestInfo) oldClient() bool {
	return info.ProtocolVersion != "" && info.ProtocolVersion < config.ProtocolVersion20260728
}

// StatelessRequest is the proxy's handling of one stateless request: a fresh
// front server for the SDK's stateless HTTP handler, connected to the
// back-end binding of the request's connection and client identity.
type StatelessRequest struct {
	// Server is the per-request front server.
	Server *mcp.Server

	host   listenHost
	cancel func(id string) // cancels a forwarded call by client id

	b     *binding       // single-back-end routes
	entry *backend.Entry // single-back-end routes

	mu      sync.Mutex
	listens []context.CancelFunc
	ls      *listenServer // the request's listen stream, if any
}

// EndListen ends the request's subscriptions/listen handler, if any: the
// SDK then sends the graceful completion result (D18) before the stream is
// closed. The front end calls it at the stream's token deadline.
func (q *StatelessRequest) EndListen() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, cancel := range q.listens {
		cancel()
	}
}

// CancelRequest cancels the request's forwarded call with the given client
// JSON-RPC id (e.g. when its stream is cut at the token deadline, §6.1).
func (q *StatelessRequest) CancelRequest(id string) { q.cancel(id) }

// listenHost is the owner of a stateless request's listen streams: the
// back-end binding of a single-back-end route or of an aggregated route.
type listenHost interface {
	listenPeer() *peer
	// addListen registers an active listen stream; call the returned
	// function when it ends.
	addListen(ls *listenServer) (remove func())
	// hostDone is closed when the binding closes; listen streams end then.
	hostDone() <-chan struct{}
	// listenCatalog is the catalog listen streams mirror (§4.7.2).
	listenCatalog() *backend.Catalog
}

func (b *binding) listenPeer() *peer         { return &b.peer }
func (b *binding) hostDone() <-chan struct{} { return b.done }
func (b *binding) listenCatalog() *backend.Catalog {
	return b.visibleCatalog(context.Background(), b.backend)
}

// resyncListens brings the binding's listen streams in line with the
// catalog visible to the client, after a catalog or claim change (§4.7.2,
// §5 point 6).
func (b *binding) resyncListens() {
	cat := b.listenCatalog()
	for _, ls := range b.activeListens() {
		ls.mirror.syncCatalog(cat)
	}
}

func (b *binding) addListen(ls *listenServer) func() {
	b.mu.Lock()
	b.listens[ls] = struct{}{}
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		delete(b.listens, ls)
		b.mu.Unlock()
	}
}

// binding is the back end of a stateless client on one connection with one
// client identity (D12, D27). It is opened (OnSessionOpen) with the first
// request and closed (OnSessionClose) when the connection closes, the
// back-end process exits, or the inspector terminates it. The back-end
// instance is started only by the first request that needs one (§4.7.2).
type binding struct {
	peer
	route       *Route
	key, connID string
	entry       *backend.Entry

	openOnce sync.Once
	openErr  error

	mu      sync.Mutex
	inst    *backend.Instance
	closed  bool
	listens map[*listenServer]struct{}

	closeOnce sync.Once
	done      chan struct{}

	inflight inflight
}

// listenServer is the front server of an active subscriptions/listen
// request, with a mirror of the back end so that the SDK emits list changes
// on the listen stream.
type listenServer struct {
	srv    *mcp.Server
	mirror mirror
	// acked is set once the SDK has acknowledged the subscription.
	acked atomic.Bool
}

// Stateless prepares the handling of a stateless request (§4.7.2): it finds
// or creates the back-end binding of the request's connection and client
// identity, applies credential updates, and returns a fresh front server
// built from the catalog cache (D26).
func (r *Route) Stateless(ctx context.Context, info RequestInfo) (*StatelessRequest, error) {
	entry := r.opts.Cache.Get(r.opts.Backend)
	if !entry.Available() {
		return nil, ErrUnavailable
	}
	identity := ""
	if info.Auth != nil {
		identity = info.Auth.Identity().Key()
	}
	key := info.ConnID + "\x00" + identity

	for attempt := 0; ; attempt++ {
		b := r.binding(key, info, entry)
		if err := b.open(ctx); err != nil {
			return nil, err
		}
		accepted := func(newer *authz.Info) {
			go b.resyncListens()
			go r.propagateCredential(b, newer)
		}
		switch v := b.checkCredential(ctx, info.Auth, accepted); v.Action {
		case inspect.Allow:
			return r.newStatelessRequest(ctx, entry, b, info), nil
		case inspect.Terminate:
			// The old back end ends; the request is served by a fresh one
			// under the new credential.
			b.close(errors.New("inspector terminated the back end on a credential update"))
			if attempt == 0 {
				continue
			}
			return nil, &RejectedError{Message: "session terminated"}
		default:
			e := &CredentialDeniedError{Message: "token change denied by policy"}
			if v.Error != nil {
				e.Message, e.Data = v.Error.Message, v.Error.Data
			}
			return nil, e
		}
	}
}

// binding returns the open binding for key or registers a new one.
func (r *Route) binding(key string, info RequestInfo, entry *backend.Entry) *binding {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.bindings[key]; b != nil && !b.isClosed() {
		return b
	}
	id := "c-" + rand.Text()[:12]
	b := &binding{
		route: r,
		peer: peer{
			id:              id,
			routeName:       r.opts.Backend,
			backend:         r.opts.Backend,
			catalogFor:      r.catalogFor(config.ProtocolVersion20260728),
			filterHidden:    cacheFilterHidden(r.opts.Cache),
			ins:             r.opts.Inspector,
			logger:          r.opts.Logger.With("route", r.opts.Backend, "binding", id),
			protocolVersion: config.ProtocolVersion20260728,
		},
		key:     key,
		connID:  info.ConnID,
		entry:   entry,
		listens: map[*listenServer]struct{}{},
		done:    make(chan struct{}),
	}
	b.terminate = b.close
	if info.Auth != nil {
		b.auth.Store(info.Auth)
	}
	b.inflight.init()
	r.bindings[key] = b
	return b
}

// ConnectionClosed closes the back ends of a client connection immediately
// (D12): stateless clients cannot resume.
func (r *Route) ConnectionClosed(connID string) {
	r.mu.Lock()
	var gone []*binding
	for _, b := range r.bindings {
		if b.connID == connID {
			gone = append(gone, b)
		}
	}
	r.mu.Unlock()
	for _, b := range gone {
		b.close(errConnectionClosed)
	}
}

// open calls OnSessionOpen once; a rejection closes the binding.
func (b *binding) open(ctx context.Context) error {
	b.openOnce.Do(func() {
		if err := b.ins.OnSessionOpen(ctx, b); err != nil {
			b.openErr = &RejectedError{Message: err.Error(), Err: err}
			b.closeQuietly()
			return
		}
		b.logger.Info("stateless client bound", "conn", b.connID)
	})
	return b.openErr
}

func (b *binding) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// instance returns the binding's back-end instance, starting it if needed.
func (b *binding) instance(ctx context.Context) (*backend.Instance, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, internalError("back end closed")
	}
	if b.inst != nil {
		return b.inst, nil
	}
	var client *mcp.Implementation
	if name, version := b.ClientInfo(); name != "" {
		client = &mcp.Implementation{Name: name, Version: version}
	}
	inst, err := b.entry.Backend.Open(context.WithoutCancel(ctx), backend.OpenOptions{
		ProtocolVersion: config.ProtocolVersion20260728,
		ClientInfo:      client,
		ClientOptions: &mcp.ClientOptions{
			// A stateless client cannot answer server-to-client requests.
			Capabilities:   &mcp.ClientCapabilities{},
			MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
			// With these handlers set, the SDK client subscribes to the back
			// end's list changes; the notifications themselves are forwarded
			// by backMiddleware.
			ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) {},
			PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) {},
			ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) {},
			ResourceUpdatedHandler:     func(context.Context, *mcp.ResourceUpdatedNotificationRequest) {},
		},
		ReceivingMiddleware: []mcp.Middleware{b.backMiddleware},
	})
	if err != nil {
		b.logger.Error("starting the back end failed", "error", err)
		return nil, internalError("back end not available")
	}
	b.inst = inst
	go func() {
		select {
		case <-inst.Done():
			b.close(errBackendExited)
		case <-b.done:
		}
	}()
	return inst, nil
}

// close ends the binding: listen streams, the back-end instance, and the
// inspector's session (exactly once).
func (b *binding) close(reason error) {
	b.closeOnce.Do(func() {
		// Listen handlers watch b.done and end with it.
		inst, _ := b.markClosed()
		if inst != nil {
			inst.Close()
		}
		b.ins.OnSessionClose(context.Background(), b, reason)
		b.logger.Info("stateless client unbound", "reason", reason)
		close(b.done)
	})
}

// closeQuietly closes a binding whose OnSessionOpen failed (no
// OnSessionClose).
func (b *binding) closeQuietly() {
	b.closeOnce.Do(func() {
		b.markClosed()
		close(b.done)
	})
}

func (b *binding) markClosed() (*backend.Instance, map[*listenServer]struct{}) {
	b.mu.Lock()
	b.closed = true
	inst, listens := b.inst, b.listens
	b.mu.Unlock()
	b.route.mu.Lock()
	if b.route.bindings[b.key] == b {
		delete(b.route.bindings, b.key)
	}
	b.route.mu.Unlock()
	return inst, listens
}

// statelessVersions returns the versions offered to a stateless request
// (D21, D45): those the back end supports; if it supports both generations
// and the preferred version is the old one, 2026-07-28 is offered only to a
// client that insists on it (§4.8.5) — others fall back to initialize.
func (r *Route) statelessVersions(e *backend.Entry, clientKey string) []string {
	var out []string
	for _, v := range r.opts.Allowed {
		if slices.Contains(e.Result.Supported, v) {
			out = append(out, v)
		}
	}
	hasNew := slices.Contains(out, config.ProtocolVersion20260728)
	if hasNew && len(out) > 1 && r.opts.Preferred != config.ProtocolVersion20260728 && !r.opts.Insist.Offer(clientKey) {
		out = slices.DeleteFunc(out, func(v string) bool { return v == config.ProtocolVersion20260728 })
	}
	return out
}

// newStatelessRequest builds the per-request front server from the cache.
func (r *Route) newStatelessRequest(ctx context.Context, e *backend.Entry, b *binding, info RequestInfo) *StatelessRequest {
	method := info.Method
	cat := e.Catalog(config.ProtocolVersion20260728)
	if cat == nil {
		cat = e.Catalog(e.Result.Supported[0])
	}
	cfg := e.Backend.Config()
	opts := &mcp.ServerOptions{
		Capabilities:              frontCapabilities(cat.Capabilities),
		SupportedProtocolVersions: r.statelessVersions(e, info.ClientKey),
		Logger:                    b.logger,
	}
	if presentsServer(method) {
		opts.Instructions = b.filterInstructions(ctx, b.backend, instructions(cfg.Instructions, cat.Instructions))
	}
	q := &StatelessRequest{b: b, entry: e, host: b, cancel: b.inflight.cancel}
	if cat.Capabilities != nil && cat.Capabilities.Resources != nil && cat.Capabilities.Resources.Subscribe {
		opts.SubscribeHandler = q.subscribe
		opts.UnsubscribeHandler = q.unsubscribe
	}
	impl := cat.ServerInfo
	if impl == nil {
		impl = &mcp.Implementation{Name: cfg.Name}
	}
	q.Server = mcp.NewServer(impl, opts)
	q.Server.AddReceivingMiddleware(q.middleware)
	q.Server.AddSendingMiddleware(q.sendingMiddleware)
	q.prepareListen(method)
	return q
}

// prepareListen fills the listen mirror while the server has no session yet
// if the request may be subscriptions/listen: the SDK then schedules no
// (spurious) list_changed for the initial entries.
// SDK workaround S5 (go-sdk c15e86b, docs/sdk-notes.md).
func (q *StatelessRequest) prepareListen(method string) {
	if method == "" || method == "subscriptions/listen" {
		ls := &listenServer{srv: q.Server}
		ls.mirror.init(q.Server, nil, q.host.listenPeer().logger)
		ls.mirror.syncCatalog(q.host.listenCatalog())
		q.ls = ls
	}
}

// presentsServer reports whether a stateless request with the given method
// (empty if unknown) may be answered with serverInfo and instructions; only
// then are they prepared (filtered and inspected, D50). Other responses
// carry neither.
func presentsServer(method string) bool {
	return method == "" || method == "server/discover" || method == "initialize"
}

// ssKey is the context key of the per-request server session, so that
// back-end notifications can be delivered to the request they belong to.
type ssKey struct{}

// middleware forwards a stateless request (§4.7.2): discovery and lists are
// answered from the cache, other requests by the binding's back end.
func (q *StatelessRequest) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		b := q.b
		defer b.recoverPanic(method, &err)
		if b.client.Load() == nil {
			b.setClientInfo(metaClientInfo(req))
		}
		if ss, ok := req.GetSession().(*mcp.ServerSession); ok {
			ctx = context.WithValue(ctx, ssKey{}, ss)
		}
		switch method {
		case "server/discover", "initialize":
			res, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			return b.inspectResult(ctx, method, req, nil, res)
		case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
			return q.listFromCache(ctx, method, req)
		case "tools/call", "prompts/get", "resources/read", "completion/complete":
			return q.forwardCall(ctx, method, req)
		case "subscriptions/listen":
			return q.listen(ctx, method, req, next)
		default:
			return next(ctx, method, req)
		}
	}
}

// metaClientInfo returns the client's self-reported implementation from the
// request's _meta (2026-07-28) or initialize params (sessionless old clients,
// D62), or nil.
func metaClientInfo(req mcp.Request) *mcp.Implementation {
	if p, ok := req.GetParams().(*mcp.InitializeParams); ok && p != nil && p.ClientInfo != nil {
		return p.ClientInfo
	}
	v, ok := meta(req.GetParams())["io.modelcontextprotocol/clientInfo"]
	if !ok {
		return nil
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var impl mcp.Implementation
	if json.Unmarshal(data, &impl) != nil || impl.Name == "" {
		return nil
	}
	return &impl
}

// listFromCache answers a list request from the catalog cache (D26), without
// starting a back end; the result is inspected per response (D40).
func (q *StatelessRequest) listFromCache(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	b := q.b
	p, err := b.inspectParams(ctx, method, req)
	if err != nil {
		return nil, err
	}
	if cursor(p) != "" {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid cursor"}
	}
	cat := q.entry.Catalog(config.ProtocolVersion20260728)
	if cat == nil {
		return nil, internalError("no catalog")
	}
	var res mcp.Result
	switch method {
	case "tools/list":
		res = &mcp.ListToolsResult{Tools: append([]*mcp.Tool{}, cat.Tools...)}
	case "prompts/list":
		res = &mcp.ListPromptsResult{Prompts: append([]*mcp.Prompt{}, cat.Prompts...)}
	case "resources/list":
		res = &mcp.ListResourcesResult{Resources: append([]*mcp.Resource{}, cat.Resources...)}
	case "resources/templates/list":
		res = &mcp.ListResourceTemplatesResult{ResourceTemplates: append([]*mcp.ResourceTemplate{}, cat.ResourceTemplates...)}
	}
	return b.inspectResult(ctx, method, req, p, b.filterDescriptions(ctx, b.backend, res))
}

// forwardCall forwards a request to the binding's back end.
func (q *StatelessRequest) forwardCall(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	b := q.b
	p, err := b.inspectParams(ctx, method, req)
	if err != nil {
		return nil, err
	}
	inst, err := b.instance(ctx)
	if err != nil {
		return nil, err
	}
	ctx, done := b.inflight.add(ctx, p, requestID(req))
	defer done()

	res, err := callBackend(ctx, inst.Session(), method, p)
	// Notifications the back end sent before its response (e.g. progress)
	// must reach the client before the response does.
	inst.AwaitNotifications(ctx)
	if err != nil {
		return nil, b.inspectBackendError(ctx, method, req, p, err)
	}
	return b.inspectResult(ctx, method, req, p, res)
}

// listen serves subscriptions/listen: the SDK acknowledges the subscription
// and keeps the stream open; the back end's changes reach it through the
// listen server's mirror and Server.ResourceUpdated (§4.7.2).
func (q *StatelessRequest) listen(ctx context.Context, method string, req mcp.Request, next mcp.MethodHandler) (mcp.Result, error) {
	h := q.host
	b := h.listenPeer()
	p, err := b.inspectParams(ctx, method, req)
	if err != nil {
		return nil, err
	}
	setParams(req, p)
	// The listen stream's lists follow the catalog cache, not a back-end
	// instance (D26, SEP-2567); a back end is started only for resource
	// subscriptions (see subscribe).
	q.mu.Lock()
	ls := q.ls
	if ls == nil {
		// Not prepared (the front end announced another method); filling
		// the mirror now may cause one spurious list_changed.
		ls = &listenServer{srv: q.Server}
		ls.mirror.init(q.Server, nil, b.logger)
		ls.mirror.syncCatalog(h.listenCatalog())
		q.ls = ls
	}
	q.mu.Unlock()
	// Register, then sync once more: a catalog change since the mirror was
	// prepared is not lost (a real change, so notifying it is correct).
	defer h.addListen(ls)()
	ls.mirror.syncCatalog(h.listenCatalog())

	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	q.mu.Lock()
	q.listens = append(q.listens, cancel)
	q.mu.Unlock()
	go func() {
		// The listen also ends when the binding closes.
		select {
		case <-h.hostDone():
			cancel()
		case <-lctx.Done():
		}
	}()

	res, err := next(lctx, method, req)
	if err != nil {
		return nil, err
	}
	return b.inspectResult(ctx, method, req, p, res)
}

// sendingMiddleware notices the SDK's acknowledgment of a listen
// subscription. The SDK registers the subscription only when its listen
// handler runs, after the mirror's initial sync; a change in between would be
// lost. So the mirror is synced once more after the acknowledgment; only real
// differences cause notifications.
// SDK workaround S6 (go-sdk c15e86b, docs/sdk-notes.md).
func (q *StatelessRequest) sendingMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		if method == "notifications/subscriptions/acknowledged" && err == nil {
			q.mu.Lock()
			ls := q.ls
			q.mu.Unlock()
			if ls != nil {
				ls.acked.Store(true)
				go ls.mirror.syncCatalog(q.host.listenCatalog())
			}
		}
		return res, err
	}
}

// subscribe and unsubscribe forward resource subscriptions of a listen
// stream to the back end.
func (q *StatelessRequest) subscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	inst, err := q.b.instance(ctx)
	if err != nil {
		return err
	}
	return inst.Session().Subscribe(ctx, req.Params)
}

func (q *StatelessRequest) unsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	inst, err := q.b.instance(ctx)
	if err != nil {
		return err
	}
	return inst.Session().Unsubscribe(ctx, req.Params)
}

// backMiddleware forwards the back end's messages to the stateless client:
// request-related notifications to the request they belong to, list changes
// and resource updates to the active listen streams. Server-to-client
// requests cannot be delivered to a stateless client (D14).
func (b *binding) backMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer b.recoverPanic(method, &err)
		switch method {
		case "sampling/createMessage", "elicitation/create", "roots/list":
			b.logger.Warn("back end sent a request a stateless client cannot answer", "method", method)
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: method + " is not available"}
		case "notifications/message", "notifications/progress", "notifications/resources/updated",
			"notifications/tools/list_changed", "notifications/prompts/list_changed", "notifications/resources/list_changed":
			return nil, b.forwardNotification(ctx, method, req)
		default:
			return next(ctx, method, req)
		}
	}
}

func (b *binding) forwardNotification(ctx context.Context, method string, req mcp.Request) error {
	if isListChanged(method) {
		b.route.opts.Cache.Invalidate(b.backend, method)
	}
	m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Notification,
		Method: method, Backend: b.backend}
	v, err := b.inspectValue(ctx, m, req.GetParams())
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}

	switch method {
	case "notifications/progress":
		p := v.(*mcp.ProgressNotificationParams)
		if fctx, ok := b.inflight.forToken(p.ProgressToken); ok {
			if ss, ok := fctx.Value(ssKey{}).(*mcp.ServerSession); ok {
				return ss.NotifyProgress(withValuesOf(ctx, fctx), p)
			}
		}
	case "notifications/message":
		// Without a related request there is no stream to deliver it on.
		if fctx, ok := b.inflight.related(); ok {
			if ss, ok := fctx.Value(ssKey{}).(*mcp.ServerSession); ok {
				return ss.Log(withValuesOf(ctx, fctx), v.(*mcp.LoggingMessageParams))
			}
		}
	case "notifications/resources/updated":
		for _, ls := range b.activeListens() {
			ls.srv.ResourceUpdated(ctx, v.(*mcp.ResourceUpdatedNotificationParams))
		}
	default:
		// */list_changed: the cache was invalidated above; if the re-probe
		// changes the catalog, catalogUpdated notifies all listen streams
		// of the route.
	}
	return nil
}

// currentCatalog returns the cached 2026-07-28 catalog of the route's back
// end.
func (r *Route) currentCatalog() *backend.Catalog {
	return r.opts.Cache.Get(r.opts.Backend).Catalog(config.ProtocolVersion20260728)
}

// propagateCredential offers a token accepted on binding src to the other
// bindings of the same client identity with open listen streams, which
// usually run on connections of their own (§5 point 6).
func (r *Route) propagateCredential(src *binding, info *authz.Info) {
	r.mu.Lock()
	var others []*binding
	for _, b := range r.bindings {
		if b != src {
			others = append(others, b)
		}
	}
	r.mu.Unlock()
	for _, b := range others {
		if len(b.activeListens()) > 0 {
			b.offerCredential(info, func(*authz.Info) { b.resyncListens() })
		}
	}
}

// catalogUpdated brings the listen streams of all stateless clients in line
// with a new cache entry; the SDK sends */list_changed where what a client
// may see changed (§4.7.2).
func (r *Route) catalogUpdated(e *backend.Entry) {
	if e.Catalog(config.ProtocolVersion20260728) == nil {
		return
	}
	r.mu.Lock()
	bindings := make([]*binding, 0, len(r.bindings))
	for _, b := range r.bindings {
		bindings = append(bindings, b)
	}
	r.mu.Unlock()
	for _, b := range bindings {
		b.resyncListens()
	}
}

func (b *binding) activeListens() []*listenServer {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*listenServer, 0, len(b.listens))
	for ls := range b.listens {
		out = append(out, ls)
	}
	return out
}

// String is used in log messages.
func (b *binding) String() string { return fmt.Sprintf("binding %s (conn %s)", b.id, b.connID) }
