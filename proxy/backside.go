// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
)

// backMiddleware is the receiving middleware of the back-end client: it
// forwards server-to-client requests and notifications to the client,
// passing them and the client's responses through the inspector (§4.3,
// §4.4).
func (s *Session) backMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer s.recoverPanic(method, &err)
		switch method {
		case "sampling/createMessage", "elicitation/create", "roots/list":
			return s.forwardToClient(ctx, method, req)
		case "notifications/message", "notifications/progress", "notifications/resources/updated",
			"notifications/elicitation/complete",
			"notifications/tools/list_changed", "notifications/prompts/list_changed", "notifications/resources/list_changed":
			return nil, s.forwardNotificationToClient(ctx, method, req)
		default:
			// ping and notifications/cancelled are handled by the SDK.
			return next(ctx, method, req)
		}
	}
}

// frontContext returns the context to write a message for the client with:
// cancellation comes from ctx (the back end's request), the values — which
// tell the SDK the related client request and hence the HTTP stream — come
// from the forwarded client request the message belongs to, if known.
func (s *Session) frontContext(ctx context.Context, progressToken any) context.Context {
	if fctx, ok := s.inflight.forToken(progressToken); ok {
		return withValuesOf(ctx, fctx)
	}
	if fctx, ok := s.inflight.related(); ok {
		return withValuesOf(ctx, fctx)
	}
	return ctx
}

// forwardToClient forwards a server-to-client request.
func (s *Session) forwardToClient(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	ss := s.ss.Load()
	if ss == nil {
		return nil, internalError("client session not established")
	}
	m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Request,
		Method: method, ID: requestID(req), Backend: s.backend}
	v, err := s.inspectValue(ctx, m, req.GetParams())
	if err != nil {
		return nil, err
	}
	p := v.(mcp.Params)

	res, err := callClient(s.frontContext(ctx, nil), ss, method, p)

	reqPayload, _ := marshalValue(p)
	rm := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Response,
		Method: method, ID: m.ID, Request: reqPayload, Backend: s.backend}
	if err != nil {
		return nil, s.inspectError(ctx, rm, err)
	}
	out, err := s.inspectValue(ctx, rm, res)
	if err != nil {
		return nil, err
	}
	return out.(mcp.Result), nil
}

// callClient sends a forwarded server-to-client request to the client.
func callClient(ctx context.Context, ss *mcp.ServerSession, method string, p mcp.Params) (mcp.Result, error) {
	switch method {
	case "sampling/createMessage":
		return ss.CreateMessageWithTools(ctx, p.(*mcp.CreateMessageWithToolsParams))
	case "elicitation/create":
		return ss.Elicit(ctx, p.(*mcp.ElicitParams))
	case "roots/list":
		return ss.ListRoots(ctx, p.(*mcp.ListRootsParams))
	}
	return nil, internalError("cannot forward %s", method)
}

// forwardNotificationToClient forwards a server-to-client notification; a
// denied notification is dropped.
func (s *Session) forwardNotificationToClient(ctx context.Context, method string, req mcp.Request) error {
	if isListChanged(method) {
		// The cache is invalidated regardless of the inspector's verdict.
		s.route.opts.Cache.Invalidate(s.backend, method)
	}
	m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Notification,
		Method: method, Backend: s.backend}
	v, err := s.inspectValue(ctx, m, req.GetParams())
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}
	ss := s.ss.Load()
	if ss == nil {
		return nil // nobody to tell yet
	}

	switch method {
	case "notifications/message":
		return ss.Log(s.frontContext(ctx, nil), v.(*mcp.LoggingMessageParams))
	case "notifications/progress":
		p := v.(*mcp.ProgressNotificationParams)
		return ss.NotifyProgress(s.frontContext(ctx, p.ProgressToken), p)
	case "notifications/elicitation/complete":
		return ss.NotifyElicitationComplete(s.frontContext(ctx, nil), v.(*mcp.ElicitationCompleteParams))
	case "notifications/resources/updated":
		// Delivered by the SDK to the session if it subscribed to the URI.
		return s.srv.ResourceUpdated(ctx, v.(*mcp.ResourceUpdatedNotificationParams))
	default: // */list_changed
		// Re-sync the mirror; the SDK then notifies the client if something
		// changed (D10). Done asynchronously: listing from the back end
		// must not block the back end's message loop.
		go s.resync()
	}
	return nil
}

func isListChanged(method string) bool {
	switch method {
	case "notifications/tools/list_changed", "notifications/prompts/list_changed", "notifications/resources/list_changed":
		return true
	}
	return false
}

// resyncTimeout bounds a mirror re-sync.
const resyncTimeout = 30 * time.Second

func (s *Session) resync() {
	ctx, cancel := context.WithTimeout(context.Background(), resyncTimeout)
	defer cancel()
	if err := s.mirror.sync(ctx); err != nil {
		s.logger.Warn("re-syncing the mirror failed", "error", err)
	}
}

// rootsChangedURI is a placeholder root used to make the back-end client send
// notifications/roots/list_changed. The SDK client only sends that
// notification when its own roots change; the back end's roots/list itself is
// answered by forwarding to the client, so the placeholder is never seen.
// SDK workaround S4 (go-sdk c15e86b, docs/sdk-notes.md).
const rootsChangedURI = "secproxy:roots-changed"

// notifyRootsChanged tells the back end that the client's roots changed, by
// toggling the placeholder root (exactly one notification per call).
func (s *Session) notifyRootsChanged() {
	s.rootsMu.Lock()
	defer s.rootsMu.Unlock()
	c := s.inst.Client()
	if s.rootsToggled {
		c.RemoveRoots(rootsChangedURI)
	} else {
		c.AddRoots(&mcp.Root{URI: rootsChangedURI})
	}
	s.rootsToggled = !s.rootsToggled
}

// withValuesOf returns a context with the deadline and cancellation of ctx
// and the values of vals (falling back to ctx).
func withValuesOf(ctx, vals context.Context) context.Context {
	return valuesContext{Context: ctx, vals: vals}
}

type valuesContext struct {
	context.Context
	vals context.Context
}

func (c valuesContext) Value(key any) any {
	if v := c.vals.Value(key); v != nil {
		return v
	}
	return c.Context.Value(key)
}
