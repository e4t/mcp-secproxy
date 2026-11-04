// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package inspect defines the inspector API: the pluggable component that
// sees every MCP message passing the proxy and may allow, modify or deny it,
// or terminate the session (DESIGN.md §5).
//
// The API is independent of the MCP SDK: payloads are JSON, and all other
// information is passed in plain types, so inspectors keep working when the
// proxy's internals change.
package inspect

import (
	"encoding/json"
	"fmt"
)

// Direction is the direction a message travels.
type Direction int

const (
	// ClientToServer: from the MCP client to the back end.
	ClientToServer Direction = iota
	// ServerToClient: from the back end to the MCP client.
	ServerToClient
)

func (d Direction) String() string {
	switch d {
	case ClientToServer:
		return "client-to-server"
	case ServerToClient:
		return "server-to-client"
	}
	return fmt.Sprintf("Direction(%d)", int(d))
}

// Kind is the kind of JSON-RPC message.
type Kind int

const (
	Request Kind = iota
	Response
	Notification
)

func (k Kind) String() string {
	switch k {
	case Request:
		return "request"
	case Response:
		return "response"
	case Notification:
		return "notification"
	}
	return fmt.Sprintf("Kind(%d)", int(k))
}

// Message is an MCP message as seen by the inspector.
type Message struct {
	Direction Direction
	Kind      Kind
	// Method of the request or notification; for responses the method of
	// the originating request.
	Method string
	// ID is the JSON-RPC request ID in its opaque string form; empty for
	// notifications.
	ID string
	// Payload holds the params of a request or notification, or the result
	// of a response. It is nil for error responses.
	Payload json.RawMessage
	// Error is set for error responses.
	Error *RPCError
	// Request is set on responses: the (possibly modified) request payload,
	// so that response policies can correlate.
	Request json.RawMessage
	// Backend is the back end (member) the message belongs to. Payload and
	// Request always use the back end's original, unprefixed names and URIs
	// (D40).
	Backend string
	// Synthetic is set for messages that do not exist on the wire: the proxy
	// builds them to have the inspector evaluate the lists visible to the
	// client (SessionContext.VisibleCatalog) and, on aggregated routes, each
	// member's instructions section (D50). The verdict is applied like for
	// a real message; Terminate ends the session.
	Synthetic bool
}

// RPCError is a JSON-RPC error carried by an error response.
type RPCError struct {
	Code    int64           `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Action is an inspector's decision about a message.
type Action int

const (
	// Allow passes the message on unchanged.
	Allow Action = iota
	// Modify replaces the payload with Verdict.Payload.
	Modify
	// Deny rejects this message; the session stays.
	Deny
	// Terminate rejects the message and closes the session.
	Terminate
)

func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Modify:
		return "modify"
	case Deny:
		return "deny"
	case Terminate:
		return "terminate"
	}
	return fmt.Sprintf("Action(%d)", int(a))
}

// Verdict is an inspector's decision.
type Verdict struct {
	Action Action
	// Payload replaces the message payload for Modify.
	Payload json.RawMessage
	// Error describes what the client sees for Deny and Terminate. If nil,
	// the proxy uses a generic message.
	Error *Error
}

// Error is what the client sees for Deny and Terminate. The JSON-RPC code is
// set by the proxy according to the action (D31); the inspector supplies a
// descriptive message and optional structured data.
type Error struct {
	Message string
	Data    json.RawMessage
}

// Proxy error codes (D31). They are application-defined, outside the
// JSON-RPC reserved range -32768…-32000, so they cannot collide with
// JSON-RPC or MCP codes.
const (
	// CodeDenied: the message was denied by the inspector; the session
	// continues.
	CodeDenied = -31001
	// CodeSessionTerminated: the session was terminated by the inspector.
	CodeSessionTerminated = -31002
	// CodeAuthorizationExpired: the request was cut because its token is
	// about to expire (§6.1).
	CodeAuthorizationExpired = -31003
	// CodeSessionClosing: a member instance died and the session is
	// draining (§4.8.4).
	CodeSessionClosing = -31004
)

// Allowed is the verdict that passes a message on unchanged.
var Allowed = Verdict{Action: Allow}

// DenyWith returns a Deny verdict with the given message.
func DenyWith(format string, args ...any) Verdict {
	return Verdict{Action: Deny, Error: &Error{Message: fmt.Sprintf(format, args...)}}
}

// TerminateWith returns a Terminate verdict with the given message.
func TerminateWith(format string, args ...any) Verdict {
	return Verdict{Action: Terminate, Error: &Error{Message: fmt.Sprintf(format, args...)}}
}

// ModifyTo returns a Modify verdict replacing the payload.
func ModifyTo(payload json.RawMessage) Verdict {
	return Verdict{Action: Modify, Payload: payload}
}

// Validate checks that the verdict is well-formed. The proxy treats an
// invalid verdict like an inspector failure (fail closed).
func (v Verdict) Validate() error {
	switch v.Action {
	case Allow, Deny, Terminate:
		return nil
	case Modify:
		if !json.Valid(v.Payload) {
			return fmt.Errorf("inspect: Modify verdict with invalid JSON payload")
		}
		return nil
	}
	return fmt.Errorf("inspect: unknown action %v", v.Action)
}
