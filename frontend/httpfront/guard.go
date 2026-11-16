// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/e4t/mcp-secproxy/inspect"
)

// errStreamClosed is returned by guardWriter for writes after the stream was
// closed or its token expired.
var errStreamClosed = errors.New("stream closed: authorization expired")

// guardWriter wraps the response writer of every request (§6.1): nothing is
// written after the token that authorized the request has expired (the hard
// limit), or after the stream was closed deliberately at its deadline. Each
// write is checked under a lock, so the rule holds even if a timer loses a
// race; the SDK writes every SSE event with a single Write, so events are
// never torn (SDK assumption S9, go-sdk c15e86b, docs/sdk-notes.md).
//
// The handler gets its own header map: the deadline timer may start the
// response from another goroutine (cutWithError), and http.Header is not
// safe for concurrent use. The handler's headers are copied to the real
// response when the handler starts it, in the handler's goroutine.
type guardWriter struct {
	w    http.ResponseWriter
	hdr  http.Header // the handler's headers
	hard time.Time   // token expiry; zero: no limit
	now  func() time.Time

	mu          sync.Mutex
	closed      bool
	wroteHeader bool
}

func newGuardWriter(w http.ResponseWriter, hard time.Time) *guardWriter {
	return &guardWriter{w: w, hdr: http.Header{}, hard: hard, now: time.Now}
}

// startLocked copies the handler's headers and starts the response.
func (g *guardWriter) startLocked(code int) {
	dst := g.w.Header()
	for k, v := range g.hdr {
		dst[k] = v
	}
	g.wroteHeader = true
	g.w.WriteHeader(code)
}

func (g *guardWriter) allowedLocked() bool {
	return !g.closed && (g.hard.IsZero() || g.now().Before(g.hard))
}

func (g *guardWriter) Header() http.Header { return g.hdr }

func (g *guardWriter) WriteHeader(code int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowedLocked() || g.wroteHeader {
		return
	}
	g.startLocked(code)
}

func (g *guardWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowedLocked() {
		return 0, errStreamClosed
	}
	if !g.wroteHeader {
		g.startLocked(http.StatusOK)
	}
	return g.w.Write(p)
}

// FlushError is used by http.ResponseController (and hence the SDK).
func (g *guardWriter) FlushError() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowedLocked() {
		return errStreamClosed
	}
	if !g.wroteHeader {
		g.startLocked(http.StatusOK)
	}
	return http.NewResponseController(g.w).Flush()
}

// Flush implements http.Flusher.
func (g *guardWriter) Flush() { _ = g.FlushError() }

// Unwrap lets http.ResponseController reach the underlying writer for
// deadline control; writes and flushes always go through the guard.
func (g *guardWriter) Unwrap() http.ResponseWriter { return g.w }

// close closes the stream: later writes fail.
func (g *guardWriter) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}

// cutWithError writes a final JSON-RPC error response for the request id as
// an SSE event, then closes the stream (§6.1, D32). It does nothing if the
// stream is already closed or expired.
func (g *guardWriter) cutWithError(id json.RawMessage, code int, message string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowedLocked() {
		g.closed = true
		return
	}
	if !g.wroteHeader {
		// Only the real response's headers are touched here, never the
		// handler's map (see guardWriter).
		g.w.Header().Set("Content-Type", "text/event-stream")
		g.w.Header().Set("Cache-Control", "no-cache")
		g.wroteHeader = true
		g.w.WriteHeader(http.StatusOK)
	}
	data, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
	fmt.Fprintf(g.w, "event: message\ndata: %s\n\n", data)
	_ = http.NewResponseController(g.w).Flush()
	g.closed = true
}

// expiryMessage is the descriptive message of a request cut at its token
// deadline (D32).
const expiryMessage = "request cancelled: the authorization token used for this request expires; refresh the token and retry"

// streamKind classifies a request for deadline handling.
type streamKind int

const (
	streamNone    streamKind = iota // notification or response: answered at once
	streamRequest                   // a JSON-RPC request: cut with -31003
	streamListen                    // subscriptions/listen: graceful closure
	streamGET                       // standalone GET stream: ended
)

// deadlineActions are the actions at a stream's deadline.
type deadlineActions struct {
	kind      streamKind
	id        json.RawMessage     // request id (streamRequest)
	cancelReq func()              // cancels the forwarded back-end call
	endListen func()              // ends a listen stream gracefully
	cancelCtx func()              // ends the HTTP handler
	onCut     func(stream string) // counts the cut (metrics), may be nil
}

// armDeadline schedules the stream deadline (token expiry minus close
// margin) and the hard limit; it returns a function that stops both timers.
func armDeadline(g *guardWriter, expiry time.Time, margin time.Duration, a deadlineActions) (stop func()) {
	if expiry.IsZero() || a.kind == streamNone {
		return func() {}
	}
	soft := time.AfterFunc(time.Until(expiry.Add(-margin)), func() {
		if a.onCut != nil {
			a.onCut(map[streamKind]string{streamListen: "listen", streamRequest: "request", streamGET: "get"}[a.kind])
		}
		switch a.kind {
		case streamListen:
			a.endListen() // the SDK sends the completion result (D18)
		case streamRequest:
			g.cutWithError(a.id, inspect.CodeAuthorizationExpired, expiryMessage)
			a.cancelReq()
			a.cancelCtx()
		case streamGET:
			g.close()
			a.cancelCtx()
		}
	})
	hard := time.AfterFunc(time.Until(expiry), func() {
		g.close()
		a.cancelCtx()
	})
	return func() {
		soft.Stop()
		hard.Stop()
	}
}
