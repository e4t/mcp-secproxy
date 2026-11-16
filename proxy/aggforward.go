// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
)

// frontMiddleware is the receiving middleware of an aggregated session's
// front server: requests are resolved to a member, de-namespaced, inspected
// per member and forwarded to its instance (§4.8.3, D40).
func (s *AggSession) frontMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer s.recoverPanic(method, &err)
		s.noteServerSession(req)
		switch method {
		case "initialize":
			// Inspected when the session was set up; the SDK answers it.
			res, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			return s.inspectResponse(ctx, "", method, requestID(req), nil, res)
		case "notifications/initialized", "ping", "notifications/cancelled":
			return next(ctx, method, req)
		case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
			return s.forwardList(ctx, method, req)
		case "tools/call", "prompts/get", "resources/read", "completion/complete":
			return s.forwardCall(ctx, method, req)
		case "logging/setLevel":
			return s.setLevel(ctx, method, req, next)
		case "resources/subscribe", "resources/unsubscribe":
			// The SDK keeps the subscription for Server.ResourceUpdated and
			// calls subscribe/unsubscribe, which forward to the member.
			uri := subscriptionURI(req.GetParams())
			mc, ok := s.cat.Load().resolveURI(uri)
			if !ok {
				return nil, mcp.ResourceNotFoundError(uri)
			}
			p, err := s.inspectRequest(ctx, mc.Name, method, requestID(req), req.GetParams())
			if err != nil {
				return nil, err
			}
			setParams(req, p)
			return next(ctx, method, req)
		case "notifications/progress":
			return nil, s.forwardProgress(ctx, method, req)
		case "notifications/roots/list_changed":
			return nil, s.forwardRootsChanged(ctx, method, req)
		default:
			return next(ctx, method, req)
		}
	}
}

func subscriptionURI(p mcp.Params) string {
	switch p := p.(type) {
	case *mcp.SubscribeParams:
		if p != nil {
			return p.URI
		}
	case *mcp.UnsubscribeParams:
		if p != nil {
			return p.URI
		}
	}
	return ""
}

// resolve finds the session member a request belongs to and returns its
// params with the member's original names.
func (s *AggSession) resolve(method string, p mcp.Params) (*member, mcp.Params, error) {
	mc, p, err := resolveRequest(s.cat.Load(), method, p)
	if err != nil {
		return nil, nil, err
	}
	m := s.byName[mc.Name]
	if m == nil {
		return nil, nil, internalError("member %s not in session", mc.Name)
	}
	return m, p, nil
}

// resolveRequest finds the member a request belongs to and returns its
// params with the member's original names (D37, D39). URIs are not
// prefixed.
func resolveRequest(cat *aggregateCatalog, method string, p mcp.Params) (*memberCatalog, mcp.Params, error) {
	var mc *memberCatalog
	var ok bool
	switch method {
	case "tools/call":
		var raw *mcp.CallToolParamsRaw
		switch p := p.(type) {
		case *mcp.CallToolParamsRaw:
			raw = p
		case *mcp.CallToolParams:
			raw = &mcp.CallToolParamsRaw{Meta: p.Meta, Name: p.Name}
		}
		if raw == nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing params"}
		}
		var name string
		if mc, name, ok = cat.resolveName(raw.Name); !ok {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", raw.Name)}
		}
		cp := cloneParams(raw)
		cp.Name = name
		p = cp
	case "prompts/get":
		gp, _ := p.(*mcp.GetPromptParams)
		if gp == nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing params"}
		}
		var name string
		if mc, name, ok = cat.resolveName(gp.Name); !ok {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown prompt %q", gp.Name)}
		}
		cp := cloneParams(gp)
		cp.Name = name
		p = cp
	case "resources/read":
		rp, _ := p.(*mcp.ReadResourceParams)
		if rp == nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing params"}
		}
		if mc, ok = cat.resolveURI(rp.URI); !ok {
			return nil, nil, mcp.ResourceNotFoundError(rp.URI)
		}
	case "completion/complete":
		cp, _ := p.(*mcp.CompleteParams)
		if cp == nil || cp.Ref == nil {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing reference"}
		}
		ref := *cp.Ref
		switch ref.Type {
		case "ref/prompt":
			var name string
			if mc, name, ok = cat.resolveName(ref.Name); ok {
				ref.Name = name
			}
		case "ref/resource":
			mc, ok = cat.resolveTemplate(ref.URI)
		}
		if !ok {
			return nil, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown completion reference"}
		}
		out := cloneParams(cp)
		out.Ref = &ref
		p = out
	default:
		return nil, nil, internalError("cannot resolve %s", method)
	}
	return mc, p, nil
}

// forwardCall forwards a request to the member it belongs to.
func (s *AggSession) forwardCall(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	if s.isDraining() {
		return nil, closingError()
	}
	m, p, err := s.resolve(method, req.GetParams())
	if err != nil {
		return nil, err
	}
	id := requestID(req)
	if p, err = s.inspectRequest(ctx, m.name, method, id, p); err != nil {
		return nil, err
	}
	if err := s.beginRequest(); err != nil {
		return nil, err
	}
	defer s.endRequest()
	inst, err := m.instance(ctx)
	if err != nil {
		return nil, err
	}
	ctx, done := m.inflight.add(ctx, p, id)
	defer done()
	res, err := callBackend(ctx, inst.Session(), method, p)
	// Notifications the member sent before its response (e.g. progress)
	// must reach the client before the response does.
	inst.AwaitNotifications(ctx)
	if err != nil {
		if m.running() == nil && ctx.Err() == nil {
			err = closingError() // the member died with the request pending (D43)
		}
		return nil, s.inspectErrorResponse(ctx, m.name, method, id, p, err)
	}
	return s.inspectResponse(ctx, m.name, method, id, p, memberResult(res))
}

// memberResult removes the per-result protocol fields of 2026-07-28
// (SEP-2575) from a member's result: resultType, and the member's own
// serverInfo in _meta, which would reveal it behind the aggregate: the
// SDK's front server adds its own serverInfo only where none is present.
// Toward 2026-07-28 clients the front server then sets both, with the
// aggregate's identity; 2025-11-25 clients get neither.
// SDK workaround S8 (go-sdk c15e86b, docs/sdk-notes.md).
func memberResult(res mcp.Result) mcp.Result {
	data, err := marshalValue(res)
	if err != nil || data == nil {
		return res
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return res
	}
	var meta map[string]json.RawMessage
	json.Unmarshal(fields["_meta"], &meta)
	_, hasType := fields["resultType"]
	_, hasInfo := meta[mcp.MetaKeyServerInfo]
	if !hasType && !hasInfo {
		return res
	}
	// SDK workaround S7 (go-sdk c15e86b, docs/sdk-notes.md):
	// ResultType cannot be cleared directly (it is promoted from an
	// unexported embedded struct), so the result is rebuilt without both.
	delete(fields, "resultType")
	if hasInfo {
		delete(meta, mcp.MetaKeyServerInfo)
		if len(meta) == 0 {
			delete(fields, "_meta")
		} else {
			fields["_meta"], _ = json.Marshal(meta)
		}
	}
	data, _ = json.Marshal(fields)
	out, err := unmarshalLike(res, data)
	if err != nil {
		return res
	}
	return out.(mcp.Result)
}

// forwardList answers a list request from the members' current catalogs
// (cached, or live after a member's list_changed, D58); a draining session
// has empty lists (D43).
func (s *AggSession) forwardList(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	return s.listMerged(ctx, s.agg.identity(), s.cat.Load(), method, req)
}

// listMerged answers a list request from the member catalogs of cat:
// request and result are inspected per member with original names, then
// prefixed and merged (D40). A member whose part the inspector denies is
// left out. Lists are complete, without pagination.
func (s *peer) listMerged(ctx context.Context, ident aggregateIdentity, cat *aggregateCatalog, method string, req mcp.Request) (mcp.Result, error) {
	if cursor(req.GetParams()) != "" {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid cursor"}
	}
	id := requestID(req)
	var parts []memberCatalog
	for _, mc := range cat.members {
		if mc.Catalog == nil {
			continue
		}
		p, err := s.inspectRequest(ctx, mc.Name, method, id, req.GetParams())
		if err == nil {
			var res mcp.Result
			res, err = s.inspectResponse(ctx, mc.Name, method, id, p, s.filterDescriptions(ctx, mc.Name, listResult(method, mc.Catalog)))
			if err == nil {
				part := mc
				part.Catalog = catalogFromList(mc.Catalog, res)
				part.Catalog.Resources = ownResources(cat, mc.Name, part.Catalog.Resources)
				parts = append(parts, part)
				continue
			}
		}
		if errorCode(err) == inspect.CodeSessionTerminated {
			return nil, err
		}
		s.logger.Debug("member left out of a list", "member", mc.Name, "method", method, "error", err)
	}
	merged := buildAggregateCatalog(ident, parts)
	switch method {
	case "tools/list":
		return &mcp.ListToolsResult{Tools: append([]*mcp.Tool{}, merged.Tools...)}, nil
	case "prompts/list":
		return &mcp.ListPromptsResult{Prompts: append([]*mcp.Prompt{}, merged.Prompts...)}, nil
	case "resources/list":
		return &mcp.ListResourcesResult{Resources: append([]*mcp.Resource{}, merged.Resources...)}, nil
	default:
		return &mcp.ListResourceTemplatesResult{ResourceTemplates: append([]*mcp.ResourceTemplate{}, merged.ResourceTemplates...)}, nil
	}
}

func errorCode(err error) int64 {
	var je *jsonrpc.Error
	if errors.As(err, &je) {
		return je.Code
	}
	return 0
}

// listResult is a member's list for method, from its catalog.
func listResult(method string, c *backend.Catalog) mcp.Result {
	switch method {
	case "tools/list":
		return &mcp.ListToolsResult{Tools: append([]*mcp.Tool{}, c.Tools...)}
	case "prompts/list":
		return &mcp.ListPromptsResult{Prompts: append([]*mcp.Prompt{}, c.Prompts...)}
	case "resources/list":
		return &mcp.ListResourcesResult{Resources: append([]*mcp.Resource{}, c.Resources...)}
	default:
		return &mcp.ListResourceTemplatesResult{ResourceTemplates: append([]*mcp.ResourceTemplate{}, c.ResourceTemplates...)}
	}
}

// catalogFromList is a catalog holding only the (inspected) list of res.
func catalogFromList(c *backend.Catalog, res mcp.Result) *backend.Catalog {
	out := &backend.Catalog{ServerInfo: c.ServerInfo, Capabilities: c.Capabilities}
	switch r := res.(type) {
	case *mcp.ListToolsResult:
		out.Tools = r.Tools
	case *mcp.ListPromptsResult:
		out.Prompts = r.Prompts
	case *mcp.ListResourcesResult:
		out.Resources = r.Resources
	case *mcp.ListResourceTemplatesResult:
		out.ResourceTemplates = r.ResourceTemplates
	}
	return out
}

// ownResources keeps the resources whose URI the session routes to member,
// so that lists and resources/read agree on duplicate URIs (D39).
func ownResources(cat *aggregateCatalog, member string, rs []*mcp.Resource) []*mcp.Resource {
	var out []*mcp.Resource
	for _, r := range rs {
		if cat.uriOwner[r.URI] == member {
			out = append(out, r)
		}
	}
	return out
}

// setLevel sends logging/setLevel to every running member that supports
// logging, remembers the level for members started later, and lets the SDK
// record it for the front server.
func (s *AggSession) setLevel(ctx context.Context, method string, req mcp.Request, next mcp.MethodHandler) (mcp.Result, error) {
	id := requestID(req)
	p, err := s.inspectRequest(ctx, "", method, id, req.GetParams())
	if err != nil {
		return nil, err
	}
	lp := p.(*mcp.SetLoggingLevelParams)
	lvl := lp.Level
	s.logLevel.Store(&lvl)
	for _, m := range s.members {
		if inst := m.running(); inst != nil && hasLogging(inst) {
			if err := inst.Session().SetLoggingLevel(ctx, lp); err != nil {
				s.logger.Warn("setting the log level of a member failed", "member", m.name, "error", err)
			}
		}
	}
	setParams(req, p)
	res, err := next(ctx, method, req)
	if err != nil {
		return nil, err
	}
	return s.inspectResponse(ctx, "", method, id, p, res)
}

// subscribe and unsubscribe are the front server's (un)subscribe handlers.
func (s *AggSession) subscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	m, err := s.uriMember(req.Params.URI)
	if err != nil {
		return err
	}
	inst, err := m.instance(ctx)
	if err != nil {
		return err
	}
	return inst.Session().Subscribe(ctx, req.Params)
}

func (s *AggSession) unsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	m, err := s.uriMember(req.Params.URI)
	if err != nil {
		return err
	}
	if inst := m.running(); inst != nil {
		return inst.Session().Unsubscribe(ctx, req.Params)
	}
	return nil
}

func (s *AggSession) uriMember(uri string) (*member, error) {
	mc, ok := s.cat.Load().resolveURI(uri)
	if !ok || s.byName[mc.Name] == nil {
		return nil, mcp.ResourceNotFoundError(uri)
	}
	return s.byName[mc.Name], nil
}

// forwardProgress forwards the client's progress notification for a
// member-to-client request to that member, with the member's own token
// (D59); others are dropped.
func (s *AggSession) forwardProgress(ctx context.Context, method string, req mcp.Request) error {
	p, _ := req.GetParams().(*mcp.ProgressNotificationParams)
	if p == nil {
		return nil
	}
	t, ok := s.progress.lookup(p.ProgressToken)
	if !ok {
		s.logger.Debug("progress notification with unknown token dropped", "token", p.ProgressToken)
		return nil
	}
	fwd := cloneParams(p)
	fwd.ProgressToken = t.token
	m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Notification, Method: method, Backend: t.m.name}
	v, err := s.inspectValue(ctx, m, fwd)
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}
	if inst := t.m.running(); inst != nil {
		return inst.Session().NotifyProgress(ctx, v.(*mcp.ProgressNotificationParams))
	}
	return nil
}

// forwardRootsChanged tells every running old member that the client's
// roots changed.
func (s *AggSession) forwardRootsChanged(ctx context.Context, method string, req mcp.Request) error {
	for _, mb := range s.members {
		inst := mb.running()
		if inst == nil || !mb.old() {
			continue
		}
		m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Notification, Method: method, Backend: mb.name}
		if _, err := s.inspectValue(ctx, m, req.GetParams()); err != nil {
			if errors.Is(err, errDropped) {
				continue
			}
			return err
		}
		mb.notifyRootsChanged(inst)
	}
	return nil
}

// notifyRootsChanged toggles the placeholder root of the member's client
// (see Session.notifyRootsChanged).
// SDK workaround S4 (go-sdk c15e86b, docs/sdk-notes.md).
func (m *member) notifyRootsChanged(inst *backend.Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rootsToggled {
		inst.Client().RemoveRoots(rootsChangedURI)
	} else {
		inst.Client().AddRoots(&mcp.Root{URI: rootsChangedURI})
	}
	m.rootsToggled = !m.rootsToggled
}

// --- member to client ---

// backMiddleware is the receiving middleware of a member's back-end client.
func (m *member) backMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer m.s.recoverPanic(method, &err)
		switch method {
		case "sampling/createMessage", "elicitation/create", "roots/list":
			return m.forwardToClient(ctx, method, req)
		case "notifications/message", "notifications/progress", "notifications/resources/updated",
			"notifications/elicitation/complete",
			"notifications/tools/list_changed", "notifications/prompts/list_changed", "notifications/resources/list_changed":
			return nil, m.forwardNotificationToClient(ctx, method, req)
		default:
			return next(ctx, method, req)
		}
	}
}

// frontContext returns the context to write a member's message for the
// client with (see Session.frontContext); only the member's own requests
// are considered.
func (m *member) frontContext(ctx context.Context, progressToken any) context.Context {
	if fctx, ok := m.inflight.forToken(progressToken); ok {
		return withValuesOf(ctx, fctx)
	}
	if fctx, ok := m.inflight.related(); ok {
		return withValuesOf(ctx, fctx)
	}
	return ctx
}

// forwardToClient forwards a member-to-client request. Its progress token,
// if any, is replaced by a session-unique one (D59).
func (m *member) forwardToClient(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	s := m.s
	id := requestID(req)
	msg := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Request, Method: method, ID: id, Backend: m.name}
	if !m.old() {
		// Not announced to new members (D14); report and reject.
		msg.Payload, _ = marshalValue(req.GetParams())
		s.ins.Inspect(ctx, s, msg)
		s.logger.Warn("member sent a request its protocol version does not allow", "member", m.name, "method", method)
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: method + " is not available"}
	}
	ss := s.ss.Load()
	if ss == nil {
		return nil, internalError("client session not established")
	}
	v, err := s.inspectValue(ctx, msg, req.GetParams())
	if err != nil {
		return nil, err
	}
	p := v.(mcp.Params)
	fwd := p
	// SDK workaround S3 (go-sdk c15e86b, docs/sdk-notes.md):
	// meta guards against typed nil params (e.g. roots/list).
	if rp, ok := p.(mcp.RequestParams); ok && meta(p) != nil && rp.GetProgressToken() != nil {
		token, release := s.progress.add(m, rp.GetProgressToken())
		defer release()
		cp := cloneParams(rp)
		cp.SetProgressToken(token)
		fwd = cp
	}
	res, err := callClient(m.frontContext(ctx, nil), ss, method, fwd)

	reqPayload, _ := marshalValue(p)
	rm := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Response, Method: method, ID: id, Request: reqPayload, Backend: m.name}
	if err != nil {
		return nil, s.inspectError(ctx, rm, err)
	}
	out, err := s.inspectValue(ctx, rm, res)
	if err != nil {
		return nil, err
	}
	return out.(mcp.Result), nil
}

// forwardNotificationToClient forwards a member's notification; a denied
// notification is dropped.
func (m *member) forwardNotificationToClient(ctx context.Context, method string, req mcp.Request) error {
	s := m.s
	if isListChanged(method) {
		// The cache is invalidated regardless of the inspector's verdict.
		s.agg.opts.Cache.Invalidate(m.name, method)
	}
	msg := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Notification, Method: method, Backend: m.name}
	v, err := s.inspectValue(ctx, msg, req.GetParams())
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}
	if isListChanged(method) {
		// From now on the member's lists come from its instance (D58).
		// Listing must not block the member's message loop.
		go m.goLive()
		return nil
	}
	ss := s.ss.Load()
	if ss == nil {
		return nil
	}
	switch method {
	case "notifications/message":
		return ss.Log(m.frontContext(ctx, nil), v.(*mcp.LoggingMessageParams))
	case "notifications/progress":
		p := v.(*mcp.ProgressNotificationParams)
		fctx, ok := m.inflight.forToken(p.ProgressToken)
		if !ok {
			// Only tokens of the member's own pending requests are valid.
			s.logger.Debug("progress notification with unknown token dropped", "member", m.name)
			return nil
		}
		return ss.NotifyProgress(withValuesOf(ctx, fctx), p)
	case "notifications/elicitation/complete":
		return ss.NotifyElicitationComplete(m.frontContext(ctx, nil), v.(*mcp.ElicitationCompleteParams))
	case "notifications/resources/updated":
		p := v.(*mcp.ResourceUpdatedNotificationParams)
		if mc, ok := s.cat.Load().resolveURI(p.URI); !ok || mc.Name != m.name {
			return nil // a URI the session routes elsewhere (D39)
		}
		return s.srv.ResourceUpdated(ctx, p)
	}
	return nil
}

// goLive lists the member's catalog from its instance and re-merges.
func (m *member) goLive() {
	inst := m.running()
	if inst == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), resyncTimeout)
	defer cancel()
	cat, err := liveCatalog(ctx, inst.Session())
	if err != nil {
		m.s.logger.Warn("listing a member's catalog failed", "member", m.name, "error", err)
		return
	}
	res := inst.InitializeResult()
	cat.ServerInfo, cat.Instructions = res.ServerInfo, res.Instructions
	m.mu.Lock()
	m.live = cat
	m.mu.Unlock()
	m.s.rebuild()
}
