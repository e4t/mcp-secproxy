// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

const v2026 = config.ProtocolVersion20260728

type connKey struct{}

// statelessEndpoint is a Route or an Aggregate.
type statelessEndpoint interface {
	Stateless(context.Context, RequestInfo) (*StatelessRequest, error)
	ConnectionClosed(string)
}

// statelessServer serves route with the SDK's stateless HTTP handler, with
// connection IDs and connection-close notifications like the front end.
func statelessServer(t *testing.T, route statelessEndpoint) *httptest.Server {
	t.Helper()
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		q, err := route.Stateless(r.Context(), RequestInfo{ConnID: r.Context().Value(connKey{}).(string)})
		if err != nil {
			t.Logf("Stateless: %v", err)
			return nil
		}
		return q.Server
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connKey{}, fmt.Sprintf("%p", c))
	}
	ts.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateClosed || st == http.StateHijacked {
			route.ConnectionClosed(fmt.Sprintf("%p", c))
		}
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

func connectStateless(t *testing.T, ts *httptest.Server, version string, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "stateless-client", Version: "2.0"}, opts).
		Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()},
			&mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func preferNew(o *RouteOptions) { o.Preferred = v2026 }

func TestStatelessCacheAndLazyStart(t *testing.T) {
	rec := &recorder{}
	ts := statelessServer(t, newTestRoute(t, rec, nil, preferNew))
	cs := connectStateless(t, ts, v2026, nil)
	ctx := context.Background()

	if got := cs.InitializeResult().ProtocolVersion; got != v2026 {
		t.Fatalf("negotiated %q, want %q", got, v2026)
	}
	tools, err := cs.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("ListTools: %v, %d tools", err, len(tools.Tools))
	}
	if rec.startCount() != 0 {
		t.Fatalf("discover and list started %d back ends, want 0 (served from the cache)", rec.startCount())
	}
	for i := 0; i < 2; i++ {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "tool0"})
		if err != nil || text(t, res) != "tool0 called" {
			t.Fatalf("CallTool: %v, %+v", err, res)
		}
	}
	if rec.startCount() != 1 {
		t.Errorf("started %d back ends for two calls on one connection, want 1", rec.startCount())
	}
	for _, want := range []string{"server-to-client response server/discover", "client-to-server request tools/list", "server-to-client response tools/call"} {
		if !rec.seen(want) {
			t.Errorf("inspector did not see %q", want)
		}
	}
}

func TestStatelessConnectionClose(t *testing.T) {
	rec := &recorder{}
	ts := statelessServer(t, newTestRoute(t, rec, nil, preferNew))
	cs := connectStateless(t, ts, v2026, nil)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tool0"}); err != nil {
		t.Fatal(err)
	}
	cs.Close()
	waitFor(t, "OnSessionClose after the connection closed", func() bool {
		// The connection may still be busy right after Close; repeat until
		// it is idle and closed.
		ts.Client().Transport.(*http.Transport).CloseIdleConnections()
		return rec.closeCount() == 1
	})
}

func TestStatelessVersions(t *testing.T) {
	// The back end supports both versions and 2025-11-25 is preferred: the
	// client is steered to 2025-11-25 (D45).
	ts := statelessServer(t, newTestRoute(t, nil, nil))
	if got := connectStateless(t, ts, v2026, nil).InitializeResult().ProtocolVersion; got != v2025 {
		t.Errorf("preferred 2025-11-25: negotiated %q", got)
	}
	// A back end that only speaks 2026-07-28 is offered as such.
	ts = statelessServer(t, newTestRoute(t, nil, map[string]string{testbackend.EnvVersions: v2026}))
	if got := connectStateless(t, ts, v2026, nil).InitializeResult().ProtocolVersion; got != v2026 {
		t.Errorf("2026-only back end: negotiated %q", got)
	}
}

func TestStatelessListen(t *testing.T) {
	// The listen stream follows the catalog cache: when a re-probe finds a
	// changed catalog, the client gets tools/list_changed (§4.7.2).
	toolsFile := filepath.Join(t.TempDir(), "tools")
	os.WriteFile(toolsFile, []byte("2"), 0o644)
	rec := &recorder{}
	changed := make(chan struct{}, 10)
	route := newTestRoute(t, rec, map[string]string{testbackend.EnvToolsFile: toolsFile}, preferNew)
	ts := statelessServer(t, route)
	cs := connectStateless(t, ts, v2026, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	waitFor(t, "the client's acknowledged listen stream", func() bool { return activeListens(route) > 0 })
	if rec.startCount() != 0 {
		t.Errorf("a listen stream without resource subscriptions started %d back ends", rec.startCount())
	}
	time.Sleep(200 * time.Millisecond) // the SDK debounces list_changed
	if len(changed) != 0 {
		t.Fatalf("%d spurious tools/list_changed at listen start", len(changed))
	}

	os.WriteFile(toolsFile, []byte("3"), 0o644)
	route.opts.Cache.Invalidate("fs", "test") // as on a back end's tools/list_changed
	select {
	case <-changed:
	case <-waitTimeout():
		t.Fatal("no tools/list_changed on the listen stream")
	}
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Errorf("ListTools after the change: %v, %d tools, want 4", err, len(tools.Tools))
	}
}

func TestStatelessProgress(t *testing.T) {
	var mu sync.Mutex
	var progress []float64
	ts := statelessServer(t, newTestRoute(t, nil, map[string]string{testbackend.EnvInteractive: "1"}, preferNew))
	cs := connectStateless(t, ts, v2026, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			progress = append(progress, r.Params.Progress)
		},
	})
	params := &mcp.CallToolParams{Name: "progress"}
	params.SetProgressToken("p1")
	if _, err := cs.CallTool(context.Background(), params); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "progress notifications", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(progress) == 2
	})
}

func TestStatelessCredentialUpdate(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{}
	route := newTestRoute(t, rec, nil, preferNew)
	q1, err := route.Stateless(ctx, RequestInfo{ConnID: "c1", Auth: token("t1", time.Hour, "mcp", "files:write")})
	if err != nil {
		t.Fatal(err)
	}

	rec.cred = func(u inspect.CredentialUpdate) (inspect.Verdict, error) {
		return inspect.DenyWith("no downgrade"), nil
	}
	_, err = route.Stateless(ctx, RequestInfo{ConnID: "c1", Auth: token("t2", time.Hour, "mcp")})
	var de *CredentialDeniedError
	if !errors.As(err, &de) || de.Message != "no downgrade" {
		t.Fatalf("err = %v, want CredentialDeniedError", err)
	}

	rec.cred = func(inspect.CredentialUpdate) (inspect.Verdict, error) { return inspect.TerminateWith("restart"), nil }
	q2, err := route.Stateless(ctx, RequestInfo{ConnID: "c1", Auth: token("t3", time.Hour, "mcp")})
	if err != nil {
		t.Fatal(err)
	}
	if q1.b == q2.b || q2.b.Auth().TokenID != "t3" {
		t.Error("Terminate did not lead to a fresh binding under the new token")
	}
	if rec.closeCount() != 1 {
		t.Errorf("OnSessionClose called %d times, want 1 (old binding)", rec.closeCount())
	}

	// Another identity on the same connection gets its own binding (D27).
	other := token("t9", time.Hour, "mcp")
	other.Subject = "bob"
	q3, err := route.Stateless(ctx, RequestInfo{ConnID: "c1", Auth: other})
	if err != nil || q3.b == q2.b {
		t.Errorf("other identity shares the binding (err %v)", err)
	}
	route.ConnectionClosed("c1")
	if rec.closeCount() != 3 {
		t.Errorf("OnSessionClose called %d times after the connection closed, want 3", rec.closeCount())
	}
}

func TestStatelessRejected(t *testing.T) {
	rec := &recorder{open: func() error { return errors.New("go away") }}
	route := newTestRoute(t, rec, nil, preferNew)
	_, err := route.Stateless(context.Background(), RequestInfo{ConnID: "c1"})
	var re *RejectedError
	if !errors.As(err, &re) {
		t.Errorf("err = %v, want RejectedError", err)
	}
	if rec.closeCount() != 0 {
		t.Error("OnSessionClose for a rejected binding")
	}
}

// activeListens counts the acknowledged listen streams of all bindings.
func activeListens(r *Route) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, b := range r.bindings {
		for _, ls := range b.activeListens() {
			if ls.acked.Load() {
				n++
			}
		}
	}
	return n
}
