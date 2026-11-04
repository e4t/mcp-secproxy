// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
)

var (
	errClientClosed  = errors.New("client closed the session")
	errBackendExited = errors.New("back-end process exited")
)

// frontMiddleware is the receiving middleware of the per-session front
// server: it forwards client-to-server traffic to the back end, passing
// every message and every response through the inspector (§4.2).
func (s *Session) frontMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer s.recoverPanic(method, &err)
		s.noteServerSession(req)
		switch method {
		case "initialize":
			// The request was inspected when the session was set up; the SDK
			// answers it from the per-session server.
			res, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			return s.inspectResult(ctx, method, req, nil, res)
		case "notifications/initialized", "ping", "notifications/cancelled":
			// Handled by the SDK (cancellation propagates through ctx).
			return next(ctx, method, req)
		case "tools/list", "prompts/list", "resources/list", "resources/templates/list":
			return s.forwardList(ctx, method, req)
		case "tools/call", "prompts/get", "resources/read", "completion/complete":
			return s.forwardCall(ctx, method, req)
		case "logging/setLevel":
			// Forward to the back end, then let the SDK record the level so
			// that the front server applies it to forwarded log messages.
			p, err := s.inspectParams(ctx, method, req)
			if err != nil {
				return nil, err
			}
			if err := s.inst.Session().SetLoggingLevel(ctx, p.(*mcp.SetLoggingLevelParams)); err != nil {
				return nil, s.inspectBackendError(ctx, method, req, p, err)
			}
			setParams(req, p)
			res, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			return s.inspectResult(ctx, method, req, p, res)
		case "resources/subscribe", "resources/unsubscribe":
			// The SDK keeps the subscription for Server.ResourceUpdated and
			// calls subscribe/unsubscribe, which forward to the back end.
			p, err := s.inspectParams(ctx, method, req)
			if err != nil {
				return nil, err
			}
			setParams(req, p)
			return next(ctx, method, req)
		case "notifications/progress", "notifications/roots/list_changed":
			return nil, s.forwardNotification(ctx, method, req)
		default:
			return next(ctx, method, req)
		}
	}
}

// inspectParams inspects the params of a client-to-server request and
// returns them, possibly modified.
func (s *peer) inspectParams(ctx context.Context, method string, req mcp.Request) (mcp.Params, error) {
	return s.inspectRequest(ctx, s.backend, method, requestID(req), req.GetParams())
}

// inspectRequest inspects client-to-server request params p for back end be.
func (s *peer) inspectRequest(ctx context.Context, be, method, id string, p mcp.Params) (mcp.Params, error) {
	m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Request,
		Method: method, ID: id, Backend: be}
	v, err := s.inspectValue(ctx, m, p)
	if err != nil {
		return nil, err
	}
	return v.(mcp.Params), nil
}

// inspectResult inspects the result of a client-to-server request.
func (s *peer) inspectResult(ctx context.Context, method string, req mcp.Request, params mcp.Params, res mcp.Result) (mcp.Result, error) {
	return s.inspectResponse(ctx, s.backend, method, requestID(req), params, res)
}

// inspectResponse inspects the result of a request with params to back end
// be.
func (s *peer) inspectResponse(ctx context.Context, be, method, id string, params mcp.Params, res mcp.Result) (mcp.Result, error) {
	reqPayload, _ := marshalValue(params)
	m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response,
		Method: method, ID: id, Request: reqPayload, Backend: be}
	v, err := s.inspectValue(ctx, m, res)
	if err != nil {
		return nil, err
	}
	return v.(mcp.Result), nil
}

// inspectBackendError lets the inspector see an error response of the back
// end.
func (s *peer) inspectBackendError(ctx context.Context, method string, req mcp.Request, params mcp.Params, err error) error {
	return s.inspectErrorResponse(ctx, s.backend, method, requestID(req), params, err)
}

// inspectErrorResponse lets the inspector see an error response of back end
// be to a request with params.
func (s *peer) inspectErrorResponse(ctx context.Context, be, method, id string, params mcp.Params, err error) error {
	reqPayload, _ := marshalValue(params)
	m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response,
		Method: method, ID: id, Request: reqPayload, Backend: be}
	return s.inspectError(ctx, m, err)
}

// forwardCall forwards a request to the back end.
func (s *Session) forwardCall(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	p, err := s.inspectParams(ctx, method, req)
	if err != nil {
		return nil, err
	}
	ctx, done := s.inflight.add(ctx, p, requestID(req))
	defer done()

	res, err := callBackend(ctx, s.inst.Session(), method, p)
	// Notifications the back end sent before its response (e.g. progress)
	// must reach the client before the response does.
	s.inst.AwaitNotifications(ctx)
	if err != nil {
		return nil, s.inspectBackendError(ctx, method, req, p, err)
	}
	return s.inspectResult(ctx, method, req, p, res)
}

// callBackend sends a forwarded client request to a back-end instance.
func callBackend(ctx context.Context, cs *mcp.ClientSession, method string, p mcp.Params) (mcp.Result, error) {
	switch method {
	case "tools/call":
		return cs.CallTool(ctx, callToolParams(p))
	case "prompts/get":
		return cs.GetPrompt(ctx, p.(*mcp.GetPromptParams))
	case "resources/read":
		return cs.ReadResource(ctx, p.(*mcp.ReadResourceParams))
	case "completion/complete":
		return cs.Complete(ctx, p.(*mcp.CompleteParams))
	}
	return nil, internalError("cannot forward %s", method)
}

// forwardList answers a list request with the back end's complete list
// (all pages), inspected as a whole. The proxy does not paginate: any cursor
// is rejected, and results carry no nextCursor (D40: pagination after
// inspection).
func (s *Session) forwardList(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	p, err := s.inspectParams(ctx, method, req)
	if err != nil {
		return nil, err
	}
	if cursor(p) != "" {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid cursor"}
	}
	cs := s.inst.Session()
	var res mcp.Result
	switch method {
	case "tools/list":
		r := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
		for t, ierr := range cs.Tools(ctx, &mcp.ListToolsParams{Meta: meta(p)}) {
			if err = ierr; err != nil {
				break
			}
			if backend.ValidateTool(t) == "" {
				r.Tools = append(r.Tools, t)
			}
		}
		res = r
	case "prompts/list":
		r := &mcp.ListPromptsResult{Prompts: []*mcp.Prompt{}}
		for pr, ierr := range cs.Prompts(ctx, &mcp.ListPromptsParams{Meta: meta(p)}) {
			if err = ierr; err != nil {
				break
			}
			r.Prompts = append(r.Prompts, pr)
		}
		res = r
	case "resources/list":
		r := &mcp.ListResourcesResult{Resources: []*mcp.Resource{}}
		for rs, ierr := range cs.Resources(ctx, &mcp.ListResourcesParams{Meta: meta(p)}) {
			if err = ierr; err != nil {
				break
			}
			r.Resources = append(r.Resources, rs)
		}
		res = r
	case "resources/templates/list":
		r := &mcp.ListResourceTemplatesResult{ResourceTemplates: []*mcp.ResourceTemplate{}}
		for rt, ierr := range cs.ResourceTemplates(ctx, &mcp.ListResourceTemplatesParams{Meta: meta(p)}) {
			if err = ierr; err != nil {
				break
			}
			r.ResourceTemplates = append(r.ResourceTemplates, rt)
		}
		res = r
	}
	if err != nil {
		return nil, s.inspectBackendError(ctx, method, req, p, err)
	}
	return s.inspectResult(ctx, method, req, p, s.filterDescriptions(ctx, s.backend, res))
}

// forwardNotification forwards a client-to-server notification; a denied
// notification is dropped.
func (s *Session) forwardNotification(ctx context.Context, method string, req mcp.Request) error {
	m := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Notification,
		Method: method, Backend: s.backend}
	v, err := s.inspectValue(ctx, m, req.GetParams())
	if errors.Is(err, errDropped) {
		return nil
	}
	if err != nil {
		return err
	}
	switch method {
	case "notifications/progress":
		return s.inst.Session().NotifyProgress(ctx, v.(*mcp.ProgressNotificationParams))
	case "notifications/roots/list_changed":
		s.notifyRootsChanged()
	}
	return nil
}

// subscribe and unsubscribe are the front server's (un)subscribe handlers.
func (s *Session) subscribe(ctx context.Context, req *mcp.SubscribeRequest) error {
	return s.inst.Session().Subscribe(ctx, req.Params)
}

func (s *Session) unsubscribe(ctx context.Context, req *mcp.UnsubscribeRequest) error {
	return s.inst.Session().Unsubscribe(ctx, req.Params)
}

// callToolParams converts the server-side tools/call params (arguments as raw
// JSON) to the client-side type; the arguments pass through unchanged.
func callToolParams(p mcp.Params) *mcp.CallToolParams {
	switch p := p.(type) {
	case *mcp.CallToolParams:
		return p
	case *mcp.CallToolParamsRaw:
		out := &mcp.CallToolParams{Meta: p.Meta, Name: p.Name, InputResponses: p.InputResponses, RequestState: p.RequestState}
		if len(p.Arguments) > 0 {
			out.Arguments = p.Arguments
		}
		return out
	}
	return &mcp.CallToolParams{}
}
