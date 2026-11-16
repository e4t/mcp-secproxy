// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/proxy"
)

// endpoint is what a path of the routing table serves: a single-back-end
// route or an aggregated route.
type endpoint interface {
	Name() string
	newSession(ctx context.Context, p proxy.SessionParams) (session, error)
	// session returns the open session with the given ID, or nil.
	session(id string) session
	Stateless(ctx context.Context, info proxy.RequestInfo) (*proxy.StatelessRequest, error)
	ConnectionClosed(connID string)
	CloseAll(reason error)
	Close()
	// sessionless reports whether old-protocol clients are served without
	// a session (aggregates without a 2025-11-25 member, D62).
	sessionless() bool
}

// session is a stateful session of an old-protocol client.
type session interface {
	Server() *mcp.Server
	Begin() (end func())
	Attached() bool
	Close(reason error)
	CancelRequest(id string)
	UpdateCredential(ctx context.Context, info *authz.Info) inspect.Verdict
}

type routeEndpoint struct{ *proxy.Route }

func (e routeEndpoint) newSession(ctx context.Context, p proxy.SessionParams) (session, error) {
	s, err := e.NewSession(ctx, p)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (e routeEndpoint) sessionless() bool { return false }

func (e routeEndpoint) session(id string) session {
	if s := e.Session(id); s != nil {
		return s
	}
	return nil
}

type aggregateEndpoint struct{ *proxy.Aggregate }

func (e aggregateEndpoint) newSession(ctx context.Context, p proxy.SessionParams) (session, error) {
	s, err := e.NewSession(ctx, p)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (e aggregateEndpoint) sessionless() bool { return e.Sessionless() }

func (e aggregateEndpoint) session(id string) session {
	if s := e.Session(id); s != nil {
		return s
	}
	return nil
}
