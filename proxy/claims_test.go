// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
)

// adminOnly is a claim-based policy: tool0 (of every back end) is visible
// only with scope "admin".
func adminOnly(s inspect.SessionContext, m *inspect.Message) (inspect.Verdict, error) {
	if m.Method != "tools/list" || m.Kind != inspect.Response {
		return inspect.Allowed, nil
	}
	if a := s.Auth(); a != nil && a.HasScope("admin") {
		return inspect.Allowed, nil
	}
	var r mcp.ListToolsResult
	json.Unmarshal(m.Payload, &r)
	r.Tools = slices.DeleteFunc(r.Tools, func(t *mcp.Tool) bool { return t.Name == "tool0" })
	data, _ := json.Marshal(r)
	return inspect.Verdict{Action: inspect.Modify, Payload: data}, nil
}

// changeNotifier is a client that reports tools/list_changed.
func changeNotifier() (*mcp.Client, chan struct{}) {
	changed := make(chan struct{}, 10)
	return mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	}), changed
}

func expectChange(t *testing.T, changed chan struct{}, want bool, what string) {
	t.Helper()
	select {
	case <-changed:
		if !want {
			t.Errorf("unexpected tools/list_changed: %s", what)
		}
	case <-time.After(500 * time.Millisecond): // the SDK debounces list_changed
		if want {
			t.Errorf("no tools/list_changed: %s", what)
		}
	}
}

// connectWithAuth is connectClient with a token on the session.
func connectWithAuth(t *testing.T, newSession func(SessionParams) (interface{ Server() *mcp.Server }, error), client *mcp.Client) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	s, err := newSession(SessionParams{ID: "claims", Initialize: initParams(), Auth: token("t1", time.Hour, "mcp")})
	if err != nil {
		t.Fatal(err)
	}
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Server().Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: v2025})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestClaimChangeSession(t *testing.T) {
	rec := &recorder{inspectCtx: adminOnly}
	route := newTestRoute(t, rec, nil)
	client, changed := changeNotifier()
	var sess *Session
	cs := connectWithAuth(t, func(p SessionParams) (interface{ Server() *mcp.Server }, error) {
		s, err := route.NewSession(context.Background(), p)
		sess = s
		if s != nil {
			t.Cleanup(func() { s.Close(errors.New("test done")) })
		}
		return s, err
	}, client)
	ctx := context.Background()
	if slices.Contains(toolNames(t, cs), "tool0") {
		t.Fatal("tool0 visible without admin")
	}

	// A refresh with the same claims changes nothing visible.
	sess.UpdateCredential(ctx, token("t2", time.Hour, "mcp"))
	expectChange(t, changed, false, "refresh with unchanged claims")

	// Gaining "admin" makes tool0 visible: the client is told (§5 point 6).
	sess.UpdateCredential(ctx, token("t3", time.Hour, "mcp", "admin"))
	expectChange(t, changed, true, "scope admin added")
	if !slices.Contains(toolNames(t, cs), "tool0") {
		t.Error("tool0 not listed after gaining admin")
	}
	// Losing it hides tool0 again.
	sess.UpdateCredential(ctx, token("t4", time.Hour, "mcp"))
	expectChange(t, changed, true, "scope admin removed")
}

func TestClaimChangeAggregate(t *testing.T) {
	rec := &recorder{inspectCtx: adminOnly}
	a := newTestAggregate(t, rec, testMember{"fs", oldOnly}, testMember{"git", nil})
	client, changed := changeNotifier()
	var sess *AggSession
	cs := connectWithAuth(t, func(p SessionParams) (interface{ Server() *mcp.Server }, error) {
		s, err := a.NewSession(context.Background(), p)
		sess = s
		return s, err
	}, client)
	if got := toolNames(t, cs); slices.Contains(got, "fs.tool0") || slices.Contains(got, "git.tool0") {
		t.Fatalf("tool0 visible without admin: %v", got)
	}
	sess.UpdateCredential(context.Background(), token("t2", time.Hour, "mcp", "admin"))
	expectChange(t, changed, true, "scope admin added")
	if got := toolNames(t, cs); !slices.Contains(got, "fs.tool0") || !slices.Contains(got, "git.tool0") {
		t.Errorf("tools after gaining admin: %v", got)
	}
}

// tokenServer is statelessServer with a token per request, taken from the
// X-Test-Token header ("id scope scope ...").
func tokenServer(t *testing.T, ep statelessEndpoint) *httptest.Server {
	t.Helper()
	var seq atomic.Int64
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		var auth *authz.Info
		if f := strings.Fields(r.Header.Get("X-Test-Token")); len(f) > 0 {
			// Later tokens expire later (offerCredential adopts newer ones).
			auth = token(f[0], time.Hour+time.Duration(seq.Add(1))*time.Second, f[1:]...)
		}
		q, err := ep.Stateless(r.Context(), RequestInfo{ConnID: r.Context().Value(connKey{}).(string), Auth: auth})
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
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

// headerTransport adds a switchable X-Test-Token header.
type headerTransport struct {
	token atomic.Value
	base  http.RoundTripper
}

func (h *headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Test-Token", h.token.Load().(string))
	return h.base.RoundTrip(r)
}

func TestClaimChangeListenStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		ep   func(*recorder) (statelessEndpoint, func() int)
		tool string
	}{
		{"route", func(rec *recorder) (statelessEndpoint, func() int) {
			r := newTestRoute(t, rec, nil, preferNew)
			return r, func() int { return activeListens(r) }
		}, "tool0"},
		{"aggregate", func(rec *recorder) (statelessEndpoint, func() int) {
			a := preferNewAggregate(newTestAggregate(t, rec, testMember{"fs", nil}, testMember{"git", oldOnly}))
			return a, func() int { return aggregateListens(a) }
		}, "git.tool0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{inspectCtx: adminOnly}
			ep, listens := tc.ep(rec)
			ts := tokenServer(t, ep)
			ht := &headerTransport{base: ts.Client().Transport}
			ht.token.Store("t1 mcp")
			client, changed := changeNotifier()
			cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: &http.Client{Transport: ht}},
				&mcp.ClientSessionOptions{ProtocolVersion: v2026})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cs.Close() })
			waitFor(t, "the acknowledged listen stream", func() bool { return listens() > 0 })
			if slices.Contains(toolNames(t, cs), tc.tool) {
				t.Fatalf("%s visible without admin", tc.tool)
			}
			expectChange(t, changed, false, "before the token change")

			// The refreshed token arrives with a request — over HTTP/1.1 on a
			// connection other than the listen stream's — and reaches the
			// listen stream's binding (propagation per identity).
			ht.token.Store("t2 mcp admin")
			if !slices.Contains(toolNames(t, cs), tc.tool) {
				t.Fatalf("%s not listed with admin", tc.tool)
			}
			expectChange(t, changed, true, "scope admin added")
		})
	}
}
