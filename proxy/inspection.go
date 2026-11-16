// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
)

// errDropped is returned by inspectValue for a notification the inspector
// denied: it is dropped silently.
var errDropped = errors.New("notification dropped by the inspector")

// inspectValue runs the inspector on m, whose payload is v (params of a
// request or notification, or a result). It returns v unchanged, a modified
// value of the same type, or an error to send to the peer: Deny and
// Terminate become JSON-RPC errors with the proxy's codes (D31); for
// notifications they yield errDropped. An inspector failure or an invalid
// verdict is treated as Deny (fail closed).
func (s *peer) inspectValue(ctx context.Context, m *inspect.Message, v any) (any, error) {
	payload, err := marshalValue(v)
	if err != nil {
		return nil, internalError("marshalling %s: %v", m.Method, err)
	}
	m.Payload = payload
	verdict, err := s.ins.Inspect(ctx, s, m)
	if err == nil {
		err = verdict.Validate()
	}
	if err != nil {
		s.logger.Error("inspector failed; denying", "method", m.Method, "direction", m.Direction, "error", err)
		verdict = inspect.DenyWith("denied: policy evaluation failed")
	}
	switch verdict.Action {
	case inspect.Allow:
		return v, nil
	case inspect.Modify:
		out, err := unmarshalLike(v, verdict.Payload)
		if err != nil {
			s.logger.Error("inspector returned an unusable payload; denying", "method", m.Method, "error", err)
			return nil, s.reject(m, inspect.DenyWith("denied: policy produced an invalid message"))
		}
		return out, nil
	default:
		return nil, s.reject(m, verdict)
	}
}

// reject turns a Deny or Terminate verdict into the error to return.
func (s *peer) reject(m *inspect.Message, v inspect.Verdict) error {
	if v.Action == inspect.Terminate {
		reason := "session terminated by policy"
		if v.Error != nil && v.Error.Message != "" {
			reason = v.Error.Message
		}
		go s.terminate(fmt.Errorf("%w: %s", errTerminated, reason))
		if m.Kind == inspect.Notification {
			return errDropped
		}
		return verdictError(inspect.CodeSessionTerminated, v, "session terminated by policy")
	}
	if m.Kind == inspect.Notification {
		return errDropped
	}
	return verdictError(inspect.CodeDenied, v, "denied by policy")
}

// inspectError lets the inspector see an error response. Allow (and Modify,
// which cannot change an error) pass the original error on.
func (s *peer) inspectError(ctx context.Context, m *inspect.Message, err error) error {
	m.Error = rpcError(err)
	verdict, ierr := s.ins.Inspect(ctx, s, m)
	if ierr == nil {
		ierr = verdict.Validate()
	}
	if ierr != nil {
		s.logger.Error("inspector failed on an error response; denying", "method", m.Method, "error", ierr)
		return s.reject(m, inspect.DenyWith("denied: policy evaluation failed"))
	}
	switch verdict.Action {
	case inspect.Deny, inspect.Terminate:
		return s.reject(m, verdict)
	}
	return err
}

func verdictError(code int64, v inspect.Verdict, def string) error {
	e := &jsonrpc.Error{Code: code, Message: def}
	if v.Error != nil {
		if v.Error.Message != "" {
			e.Message = v.Error.Message
		}
		e.Data = v.Error.Data
	}
	return e
}

func internalError(format string, args ...any) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: fmt.Sprintf(format, args...)}
}

// rpcError converts an error from the SDK into the inspector's form.
func rpcError(err error) *inspect.RPCError {
	var je *jsonrpc.Error
	if errors.As(err, &je) {
		return &inspect.RPCError{Code: je.Code, Message: je.Message, Data: je.Data}
	}
	return &inspect.RPCError{Code: jsonrpc.CodeInternalError, Message: err.Error()}
}

// marshalValue marshals params or a result; a nil value yields no payload.
func marshalValue(v any) (json.RawMessage, error) {
	if v == nil || (reflect.ValueOf(v).Kind() == reflect.Pointer && reflect.ValueOf(v).IsNil()) {
		return nil, nil
	}
	return json.Marshal(v)
}

// unmarshalLike decodes data into a new value of the same (pointer) type as v.
func unmarshalLike(v any, data json.RawMessage) (any, error) {
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer {
		return nil, fmt.Errorf("cannot modify a value of type %T", v)
	}
	out := reflect.New(t.Elem()).Interface()
	if err := json.Unmarshal(data, out); err != nil {
		return nil, err
	}
	return out, nil
}

// requestID returns the JSON-RPC ID of req in string form, or "".
func requestID(req mcp.Request) string {
	if req == nil {
		return ""
	}
	id := req.GetID()
	if !id.IsValid() {
		return ""
	}
	return fmt.Sprint(id.Raw())
}

// setParams replaces the params of an SDK request (a *ServerRequest[P] or
// *ClientRequest[P]) with p, e.g. after the inspector modified them.
func setParams(req mcp.Request, p mcp.Params) {
	rv := reflect.ValueOf(req)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return
	}
	f := rv.Elem().FieldByName("Params")
	pv := reflect.ValueOf(p)
	if f.IsValid() && f.CanSet() && pv.IsValid() && pv.Type().AssignableTo(f.Type()) {
		f.Set(pv)
	}
}

// cursor returns the pagination cursor of list params, or "".
func cursor(p mcp.Params) string {
	rv := reflect.ValueOf(p)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return ""
	}
	if f := rv.Elem().FieldByName("Cursor"); f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

// meta returns the _meta of params, which may be a typed nil.
// SDK workaround S3 (go-sdk c15e86b, docs/sdk-notes.md).
func meta(p mcp.Params) mcp.Meta {
	rv := reflect.ValueOf(p)
	if !rv.IsValid() || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
		return nil
	}
	return p.GetMeta()
}

// recoverPanic turns a panic in a middleware into an internal error for the
// peer, so that a bug affects one message rather than the whole process.
func (s *peer) recoverPanic(method string, err *error) {
	if r := recover(); r != nil {
		s.logger.Error("panic while handling a message", "method", method, "panic", r, "stack", string(debug.Stack()))
		*err = internalError("internal error handling %s", method)
	}
}
