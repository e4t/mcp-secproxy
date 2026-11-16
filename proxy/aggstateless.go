// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// aggBinding holds the member instances of a stateless (2026-07-28) client
// on one connection with one client identity on an aggregated route (D12,
// D27, D42). Like a single-route binding it is opened (OnSessionOpen) with
// the first request and closed (OnSessionClose) when the connection closes
// or the inspector terminates it. Member instances are started by the first
// request routed to them; one that exits is restarted with the next (D43:
// no session, no drain).
type aggBinding struct {
	peer
	agg         *Aggregate
	key, connID string

	openOnce sync.Once
	openErr  error

	mu      sync.Mutex
	closed  bool
	members map[string]*statelessMember
	listens map[*listenServer]struct{}

	closeOnce sync.Once
	done      chan struct{}
}

// statelessMember is a member's instance within an aggBinding.
type statelessMember struct {
	b    *aggBinding
	name string

	mu     sync.Mutex
	inst   *backend.Instance
	closed bool

	inflight inflight
}

// Stateless prepares the handling of a stateless request on the aggregate
// (§4.7.2): it finds or creates the binding of the request's connection and
// client identity, applies credential updates, and returns a fresh front
// server built from the merged catalog cache (D26).
func (a *Aggregate) Stateless(ctx context.Context, info RequestInfo) (*StatelessRequest, error) {
	if !a.anyAvailable() {
		return nil, ErrUnavailable
	}
	identity := ""
	if info.Auth != nil {
		identity = info.Auth.Identity().Key()
	}
	key := info.ConnID + "\x00" + identity

	for attempt := 0; ; attempt++ {
		b := a.binding(key, info)
		if err := b.open(ctx); err != nil {
			return nil, err
		}
		accepted := func(newer *authz.Info) {
			go b.resyncListens()
			go a.propagateCredential(b, newer)
		}
		switch v := b.checkCredential(ctx, info.Auth, accepted); v.Action {
		case inspect.Allow:
			return b.newRequest(ctx, info), nil
		case inspect.Terminate:
			b.close(fmt.Errorf("%w on a credential update", errTerminated))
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
func (a *Aggregate) binding(key string, info RequestInfo) *aggBinding {
	a.mu.Lock()
	defer a.mu.Unlock()
	if b := a.bindings[key]; b != nil && !b.isClosed() {
		return b
	}
	id := "c-" + rand.Text()[:12]
	b := &aggBinding{
		peer: peer{
			id:              id,
			routeName:       a.opts.Name,
			catalogFor:      a.statelessCatalogFor,
			filterHidden:    cacheFilterHidden(a.opts.Cache),
			ins:             a.opts.Inspector,
			logger:          a.opts.Logger.With("binding", id),
			protocolVersion: bindingVersion(info),
		},
		agg:     a,
		key:     key,
		connID:  info.ConnID,
		members: map[string]*statelessMember{},
		listens: map[*listenServer]struct{}{},
		done:    make(chan struct{}),
	}
	b.terminate = b.close
	if info.Auth != nil {
		b.auth.Store(info.Auth)
	}
	a.bindings[key] = b
	return b
}

// bindingVersion is the protocol version toward the client of a new binding:
// 2026-07-28, or the old version of a sessionless old client (D62).
func bindingVersion(info RequestInfo) string {
	if info.oldClient() {
		return info.ProtocolVersion
	}
	return config.ProtocolVersion20260728
}

// withoutNotifications returns caps without listChanged and subscribe.
func withoutNotifications(caps *mcp.ServerCapabilities) *mcp.ServerCapabilities {
	c := *caps
	if c.Tools != nil {
		c.Tools = &mcp.ToolCapabilities{}
	}
	if c.Prompts != nil {
		c.Prompts = &mcp.PromptCapabilities{}
	}
	if c.Resources != nil {
		c.Resources = &mcp.ResourceCapabilities{}
	}
	return &c
}

// propagateCredential offers a token accepted on binding src to the other
// bindings of the same client identity with open listen streams (§5 point
// 6, see Route.propagateCredential).
func (a *Aggregate) propagateCredential(src *aggBinding, info *authz.Info) {
	for _, b := range a.allBindings() {
		if b != src && len(b.activeListens()) > 0 {
			b.offerCredential(info, func(*authz.Info) { b.resyncListens() })
		}
	}
}

// statelessCatalogFor returns a member's cached catalog in the version used
// toward it by stateless clients (peer.catalogFor).
func (a *Aggregate) statelessCatalogFor(name string) *backend.Catalog {
	if !slices.Contains(a.opts.Members, name) {
		return nil
	}
	e := a.opts.Cache.Get(name)
	if !e.Available() {
		return nil
	}
	v, ok := a.memberVersion(config.ProtocolVersion20260728, e)
	if !ok {
		return nil
	}
	return e.Catalog(v)
}

// ConnectionClosed closes the bindings of a client connection (D12).
func (a *Aggregate) ConnectionClosed(connID string) {
	a.mu.Lock()
	var gone []*aggBinding
	for _, b := range a.bindings {
		if b.connID == connID {
			gone = append(gone, b)
		}
	}
	a.mu.Unlock()
	for _, b := range gone {
		b.close(errConnectionClosed)
	}
}

// statelessVersions returns the versions offered to stateless requests (D45,
// D62, §4.8.5). If a member speaks an old version: the old versions, and
// 2026-07-28 if it is preferred or the client insists on it — otherwise a
// dual-capable client falls back to initialize and gets a session. If no
// member does: 2026-07-28, and the old versions for sessionless old clients.
func (a *Aggregate) statelessVersions(clientKey string) []string {
	hasOld := false
	for _, name := range a.opts.Members {
		e := a.opts.Cache.Get(name)
		if !e.Available() {
			continue
		}
		for _, v := range e.Result.Supported {
			if v < config.ProtocolVersion20260728 && slices.Contains(a.opts.Allowed, v) {
				hasOld = true
			}
		}
	}
	offerNew := !hasOld || a.opts.Preferred == config.ProtocolVersion20260728 || a.opts.Insist.Offer(clientKey)
	var out []string
	for _, v := range a.opts.Allowed {
		if v < config.ProtocolVersion20260728 || offerNew {
			out = append(out, v)
		}
	}
	return out
}

// open calls OnSessionOpen once; a rejection closes the binding.
func (b *aggBinding) open(ctx context.Context) error {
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

func (b *aggBinding) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// close ends the binding: listen streams, member instances, and the
// inspector's session (exactly once).
func (b *aggBinding) close(reason error) {
	b.closeOnce.Do(func() {
		b.shutdown()
		b.ins.OnSessionClose(context.Background(), b, reason)
		b.logger.Info("stateless client unbound", "reason", reason)
		close(b.done)
	})
}

// closeQuietly closes a binding whose OnSessionOpen failed.
func (b *aggBinding) closeQuietly() {
	b.closeOnce.Do(func() {
		b.shutdown()
		close(b.done)
	})
}

func (b *aggBinding) shutdown() {
	b.mu.Lock()
	b.closed = true
	members := make([]*statelessMember, 0, len(b.members))
	for _, m := range b.members {
		members = append(members, m)
	}
	b.mu.Unlock()
	b.agg.mu.Lock()
	if b.agg.bindings[b.key] == b {
		delete(b.agg.bindings, b.key)
	}
	b.agg.mu.Unlock()
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Go(m.close)
	}
	wg.Wait()
}

// listenHost

func (b *aggBinding) listenPeer() *peer         { return &b.peer }
func (b *aggBinding) hostDone() <-chan struct{} { return b.done }
func (b *aggBinding) listenCatalog() *backend.Catalog {
	return mirrorCatalog(b.visibleMerged(context.Background(), b.agg.identity(), b.agg.statelessCat.Load()))
}

// resyncListens brings the binding's listen streams in line with the merged
// catalog visible to the client (§4.7.2, §5 point 6).
func (b *aggBinding) resyncListens() {
	cat := b.listenCatalog()
	for _, ls := range b.activeListens() {
		ls.mirror.syncCatalog(cat)
	}
}

func (b *aggBinding) addListen(ls *listenServer) func() {
	b.mu.Lock()
	b.listens[ls] = struct{}{}
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		delete(b.listens, ls)
		b.mu.Unlock()
	}
}

func (b *aggBinding) activeListens() []*listenServer {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]*listenServer, 0, len(b.listens))
	for ls := range b.listens {
		out = append(out, ls)
	}
	return out
}

// member returns the binding's member entry, creating it if needed; nil if
// the binding is closed.
func (b *aggBinding) member(name string) *statelessMember {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	m := b.members[name]
	if m == nil {
		m = &statelessMember{b: b, name: name}
		m.inflight.init()
		b.members[name] = m
	}
	return m
}

func (b *aggBinding) cancel(id string) {
	b.mu.Lock()
	members := make([]*statelessMember, 0, len(b.members))
	for _, m := range b.members {
		members = append(members, m)
	}
	b.mu.Unlock()
	for _, m := range members {
		m.inflight.cancel(id)
	}
}

// newRequest builds the per-request front server from the merged cache.
func (b *aggBinding) newRequest(ctx context.Context, ri RequestInfo) *StatelessRequest {
	a := b.agg
	method := ri.Method
	cat := a.statelessCat.Load()
	opts := &mcp.ServerOptions{
		Capabilities:              aggregateFrontCapabilities(cat.Capabilities),
		SupportedProtocolVersions: a.statelessVersions(ri.ClientKey),
		Logger:                    b.logger,
	}
	oldClient := ri.oldClient()
	if oldClient {
		// Without a session and a GET stream, change notifications cannot
		// reach an old client: neither listChanged nor subscribe (§4.8.4).
		opts.Capabilities = withoutNotifications(opts.Capabilities)
	}
	info := &mcp.Implementation{Name: a.opts.Name, Title: a.opts.Title, Version: cat.ServerInfo.Version}
	if presentsServer(method) {
		// Instructions and serverInfo as presented to this client (D50).
		presentAs := "server/discover"
		if oldClient {
			presentAs = "initialize"
		}
		shown := buildAggregateCatalog(a.identity(), b.presentMembers(ctx, cat.members, presentAs))
		opts.Instructions, info = shown.Instructions, shown.ServerInfo
	}
	if c := cat.Capabilities.Resources; c != nil && c.Subscribe && !oldClient {
		opts.SubscribeHandler = b.subscribe
		opts.UnsubscribeHandler = b.unsubscribe
	}
	q := &StatelessRequest{host: b, cancel: b.cancel}
	q.Server = mcp.NewServer(info, opts)
	q.Server.AddReceivingMiddleware(b.middleware(q))
	q.Server.AddSendingMiddleware(q.sendingMiddleware)
	q.prepareListen(method)
	return q
}

// middleware forwards a stateless request on the aggregate: discovery and
// lists are answered from the merged cache, other requests by the member
// they resolve to (§4.7.2, §4.8.3).
func (b *aggBinding) middleware(q *StatelessRequest) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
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
				return b.inspectResponse(ctx, "", method, requestID(req), nil, res)
			case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
				return b.listMerged(ctx, b.agg.identity(), b.agg.statelessCat.Load(), method, req)
			case "tools/call", "prompts/get", "resources/read", "completion/complete":
				return b.forwardCall(ctx, method, req)
			case "subscriptions/listen":
				return q.listen(ctx, method, req, next)
			default:
				return next(ctx, method, req)
			}
		}
	}
}

// forwardCall forwards a request to the member it resolves to.
func (b *aggBinding) forwardCall(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	mc, p, err := resolveRequest(b.agg.statelessCat.Load(), method, req.GetParams())
	if err != nil {
		return nil, err
	}
	id := requestID(req)
	if p, err = b.inspectRequest(ctx, mc.Name, method, id, p); err != nil {
		return nil, err
	}
	m := b.member(mc.Name)
	if m == nil {
		return nil, internalError("back end closed")
	}
	inst, err := m.instance(ctx)
	if err != nil {
		return nil, err
	}
	if raw, ok := p.(*mcp.CallToolParamsRaw); ok && method == "tools/call" && b.replayable(mc, raw) {
		return b.forwardReplayable(ctx, m, inst, mc, id, raw)
	}
	ctx, done := m.inflight.add(ctx, p, id)
	defer done()
	res, err := callBackend(ctx, inst.Session(), method, forMember(inst, p))
	inst.AwaitNotifications(ctx)
	if err != nil {
		return nil, b.inspectErrorResponse(ctx, mc.Name, method, id, p, err)
	}
	return b.inspectResponse(ctx, mc.Name, method, id, p, memberResult(res))
}

// protocolMetaKeys are the per-request protocol fields of 2026-07-28
// (SEP-2575).
var protocolMetaKeys = []string{mcp.MetaKeyProtocolVersion, mcp.MetaKeyClientInfo, mcp.MetaKeyClientCapabilities}

// forMember returns the params of a stateless client's request as they are
// sent to a member instance: an old member must not see the client's
// per-request protocol fields, which would mark the request as 2026-07-28
// (new → old, D42); its SDK client speaks 2025-11-25 with the proxy's
// capabilities (D14). The SDK client fills these fields only where they are
// absent, so the client's values would be passed on unless removed here. A
// new member gets them unchanged, as on single routes.
// SDK workaround S8 (go-sdk c15e86b, docs/sdk-notes.md).
func forMember[P mcp.Params](inst *backend.Instance, p P) P {
	if inst.ProtocolVersion() >= config.ProtocolVersion20260728 {
		return p
	}
	if raw, ok := any(p).(*mcp.CallToolParamsRaw); ok {
		// Nor does it understand multi-round-trip fields (D47).
		p = any(withoutReplayFields(raw)).(P)
	}
	m := meta(p)
	if !slices.ContainsFunc(protocolMetaKeys, func(k string) bool { _, ok := m[k]; return ok }) {
		return p
	}
	out := cloneParams(p)
	om := out.GetMeta()
	for _, k := range protocolMetaKeys {
		delete(om, k)
	}
	return out
}

// subscribe and unsubscribe forward resource subscriptions of a listen
// stream to the member serving the URI.
func (b *aggBinding) subscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	mc, ok := b.agg.statelessCat.Load().resolveURI(req.Params.URI)
	if !ok {
		return mcp.ResourceNotFoundError(req.Params.URI)
	}
	m := b.member(mc.Name)
	if m == nil {
		return internalError("back end closed")
	}
	inst, err := m.instance(ctx)
	if err != nil {
		return err
	}
	return inst.Session().Subscribe(ctx, forMember(inst, req.Params))
}

func (b *aggBinding) unsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	mc, ok := b.agg.statelessCat.Load().resolveURI(req.Params.URI)
	if !ok {
		return nil
	}
	if m := b.member(mc.Name); m != nil {
		if inst := m.running(); inst != nil {
			return inst.Session().Unsubscribe(ctx, forMember(inst, req.Params))
		}
	}
	return nil
}

// instance returns the member's instance, starting it if needed — also
// after a previous instance exited (D43).
func (m *statelessMember) instance(ctx context.Context) (*backend.Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, internalError("back end closed")
	}
	if m.inst != nil {
		return m.inst, nil
	}
	b := m.b
	e := b.agg.opts.Cache.Get(m.name)
	if !e.Available() {
		return nil, internalError("back end %s not available", m.name)
	}
	version, ok := b.agg.memberVersion(config.ProtocolVersion20260728, e)
	if !ok {
		return nil, internalError("back end %s not available", m.name)
	}
	var client *mcp.Implementation
	if name, v := b.ClientInfo(); name != "" {
		client = &mcp.Implementation{Name: name, Version: v}
	}
	inst, err := e.Backend.Open(context.WithoutCancel(ctx), backend.OpenOptions{
		ProtocolVersion: version,
		ClientInfo:      client,
		ClientOptions: &mcp.ClientOptions{
			// A stateless client cannot answer server-to-client requests
			// (D14).
			Capabilities:               replayCapabilities(e, version),
			MultiRoundTrip:             &mcp.MultiRoundTripOptions{Disabled: true},
			ToolListChangedHandler:     func(context.Context, *mcp.ToolListChangedRequest) {},
			PromptListChangedHandler:   func(context.Context, *mcp.PromptListChangedRequest) {},
			ResourceListChangedHandler: func(context.Context, *mcp.ResourceListChangedRequest) {},
			ResourceUpdatedHandler:     func(context.Context, *mcp.ResourceUpdatedNotificationRequest) {},
		},
		ReceivingMiddleware: []mcp.Middleware{m.backMiddleware},
	})
	if err != nil {
		b.logger.Error("starting a member failed", "member", m.name, "error", err)
		return nil, internalError("back end %s not available", m.name)
	}
	m.inst = inst
	go m.watch(inst)
	return inst, nil
}

// watch forgets an instance that exited, so that the next request starts a
// fresh one; its pending requests get error responses from the SDK.
func (m *statelessMember) watch(inst *backend.Instance) {
	select {
	case <-inst.Done():
	case <-m.b.done:
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inst == inst {
		m.inst = nil
		if !m.closed {
			m.b.logger.Warn("member instance exited; restarted with the next request", "member", m.name)
		}
	}
}

func (m *statelessMember) running() *backend.Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inst
}

func (m *statelessMember) close() {
	m.mu.Lock()
	m.closed = true
	inst := m.inst
	m.inst = nil
	m.mu.Unlock()
	if inst != nil {
		inst.Close()
	}
}

// backMiddleware forwards a member's messages to the stateless client:
// request-related notifications to the request they belong to, resource
// updates to the binding's listen streams (§4.7.2, §4.8.4).
func (m *statelessMember) backMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		b := m.b
		defer b.recoverPanic(method, &err)
		switch method {
		case "elicitation/create":
			return m.elicit(ctx, method, req)
		case "sampling/createMessage", "roots/list":
			msg := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Request,
				Method: method, ID: requestID(req), Backend: m.name}
			msg.Payload, _ = marshalValue(req.GetParams())
			b.ins.Inspect(ctx, b, msg)
			b.logger.Warn("member sent a request a stateless client cannot answer", "member", m.name, "method", method)
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: method + " is not available"}
		case "notifications/message", "notifications/progress", "notifications/resources/updated",
			"notifications/tools/list_changed", "notifications/prompts/list_changed", "notifications/resources/list_changed":
			return nil, m.forwardNotification(ctx, method, req)
		default:
			return next(ctx, method, req)
		}
	}
}

func (m *statelessMember) forwardNotification(ctx context.Context, method string, req mcp.Request) error {
	b := m.b
	if isListChanged(method) {
		// Listen streams follow the cache (§4.7.2): if the re-probe changes
		// the catalog, Aggregate.memberUpdated updates them.
		b.agg.opts.Cache.Invalidate(m.name, method)
	}
	msg := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Notification, Method: method, Backend: m.name}
	v, err := b.inspectValue(ctx, msg, req.GetParams())
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}
	switch method {
	case "notifications/progress":
		p := v.(*mcp.ProgressNotificationParams)
		if fctx, ok := m.inflight.forToken(p.ProgressToken); ok {
			if ss, ok := fctx.Value(ssKey{}).(*mcp.ServerSession); ok {
				return ss.NotifyProgress(withValuesOf(ctx, fctx), p)
			}
		}
	case "notifications/message":
		if fctx, ok := m.inflight.related(); ok {
			if ss, ok := fctx.Value(ssKey{}).(*mcp.ServerSession); ok {
				return ss.Log(withValuesOf(ctx, fctx), v.(*mcp.LoggingMessageParams))
			}
		}
	case "notifications/resources/updated":
		p := v.(*mcp.ResourceUpdatedNotificationParams)
		if mc, ok := b.agg.statelessCat.Load().resolveURI(p.URI); !ok || mc.Name != m.name {
			return nil // a URI the aggregate routes elsewhere (D39)
		}
		for _, ls := range b.activeListens() {
			ls.srv.ResourceUpdated(ctx, p)
		}
	}
	return nil
}
