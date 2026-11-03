// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// inflight tracks the client requests currently forwarded to the back end,
// with their contexts. Messages the back end sends while handling a request
// must be written with that request's context, so that the SDK delivers them
// on the request's HTTP stream rather than the standalone stream.
//
// Over stdio, an old-protocol back end gives no indication which request a
// message belongs to. Progress notifications are matched by their progress
// token; for other messages the context is used only if exactly one request
// is in flight (see related).
type inflight struct {
	mu      sync.Mutex
	byToken map[any]context.Context
	active  map[*int]context.Context
	byID    map[string]context.CancelFunc
}

func (f *inflight) init() {
	f.byToken = map[any]context.Context{}
	f.active = map[*int]context.Context{}
	f.byID = map[string]context.CancelFunc{}
}

// add registers a forwarded request with the client's JSON-RPC id; the
// returned context is cancelled by cancel(id). Call the returned function
// when the request completes.
func (f *inflight) add(ctx context.Context, p mcp.Params, id string) (context.Context, func()) {
	ctx, cancelCtx := context.WithCancel(ctx)
	key := new(int)
	var token any
	if rp, ok := p.(mcp.RequestParams); ok {
		token = rp.GetProgressToken()
	}
	f.mu.Lock()
	f.active[key] = ctx
	if token != nil {
		f.byToken[token] = ctx
	}
	if id != "" {
		f.byID[id] = cancelCtx
	}
	f.mu.Unlock()
	return ctx, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.active, key)
		if token != nil && f.byToken[token] == ctx {
			delete(f.byToken, token)
		}
		if id != "" {
			delete(f.byID, id)
		}
		cancelCtx()
	}
}

// cancel cancels the forwarded request with the given client id, if it is
// in flight; the SDK then sends notifications/cancelled to the back end.
func (f *inflight) cancel(id string) {
	f.mu.Lock()
	cancel := f.byID[id]
	f.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// forToken returns the context of the request with the given progress token.
func (f *inflight) forToken(token any) (context.Context, bool) {
	if token == nil {
		return nil, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ctx, ok := f.byToken[token]
	return ctx, ok
}

// related returns the context of the only request in flight, if there is
// exactly one.
func (f *inflight) related() (context.Context, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.active) != 1 {
		return nil, false
	}
	for _, ctx := range f.active {
		return ctx, true
	}
	return nil, false
}
