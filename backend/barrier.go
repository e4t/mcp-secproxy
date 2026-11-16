// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// notificationBarrier restores the order of a back end's messages.
//
// SDK workaround S1 (go-sdk c15e86b, docs/sdk-notes.md):
// The SDK's JSON-RPC connection delivers responses directly from its read
// loop to the waiting call, but queues incoming notifications for a handler
// goroutine. A response can therefore overtake notifications the back end
// sent before it, e.g. progress notifications of the same request. The
// barrier counts notifications as they are read (transport wrapper) and as
// their handling finishes (outermost middleware); Wait blocks until all
// notifications read so far have been handled.
type notificationBarrier struct {
	mu      sync.Mutex
	cond    *sync.Cond
	read    uint64
	handled uint64
}

func newNotificationBarrier() *notificationBarrier {
	b := &notificationBarrier{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// barrierTimeout bounds Wait. Notifications the SDK rejects before any
// middleware runs (unknown methods) are never counted as handled; the
// timeout keeps them from blocking forwarding.
const barrierTimeout = time.Second

// Wait blocks until all notifications read before the call have been
// handled, ctx is done, or barrierTimeout has passed.
func (b *notificationBarrier) Wait(ctx context.Context) {
	b.mu.Lock()
	target := b.read
	if b.handled >= target {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()

	done := make(chan struct{})
	go func() {
		b.mu.Lock()
		for b.handled < target {
			b.cond.Wait()
		}
		b.mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(barrierTimeout):
	}
	// A waiter that gave up stays blocked until enough notifications are
	// handled; unblock it if they never are.
	go func() {
		<-time.After(barrierTimeout)
		b.mu.Lock()
		if b.handled < target {
			b.handled = target
			b.cond.Broadcast()
		}
		b.mu.Unlock()
	}()
}

func (b *notificationBarrier) noteRead() {
	b.mu.Lock()
	b.read++
	b.mu.Unlock()
}

func (b *notificationBarrier) noteHandled() {
	b.mu.Lock()
	b.handled++
	b.cond.Broadcast()
	b.mu.Unlock()
}

// middleware counts handled notifications; it must be the outermost
// receiving middleware.
func (b *notificationBarrier) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if !req.GetID().IsValid() {
			defer b.noteHandled()
		}
		return next(ctx, method, req)
	}
}

// countingTransport wraps a transport to count notifications as they are
// read.
type countingTransport struct {
	mcp.Transport
	barrier *notificationBarrier
}

func (t *countingTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Connection: conn, barrier: t.barrier}, nil
}

type countingConn struct {
	mcp.Connection
	barrier *notificationBarrier
}

func (c *countingConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	msg, err := c.Connection.Read(ctx)
	if req, ok := msg.(*jsonrpc.Request); ok && err == nil && !req.IsCall() {
		c.barrier.noteRead()
	}
	return msg, err
}
