// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

func TestMain(m *testing.M) {
	testbackend.MaybeRun()
	os.Exit(m.Run())
}

const v2025 = config.ProtocolVersion20251125

var bothVersions = []string{config.ProtocolVersion20260728, v2025}

func quietLogger() *slog.Logger {
	if os.Getenv("PROXY_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// recorder is a configurable inspector that records what it sees.
type recorder struct {
	inspect.PassThrough
	mu       sync.Mutex
	messages []string // "direction kind method"
	routed   []string // "direction kind method@backend"
	closes   int
	inspect  func(*inspect.Message) (inspect.Verdict, error)
	// inspectCtx, if set, is used instead of inspect.
	inspectCtx func(inspect.SessionContext, *inspect.Message) (inspect.Verdict, error)
	open       func() error
	cred       func(inspect.CredentialUpdate) (inspect.Verdict, error)
	updates    []inspect.CredentialUpdate
	starts     int // back-end instances started
}

func (r *recorder) OnCredentialUpdate(_ context.Context, _ inspect.SessionContext, u inspect.CredentialUpdate) (inspect.Verdict, error) {
	r.mu.Lock()
	r.updates = append(r.updates, u)
	r.mu.Unlock()
	if r.cred != nil {
		return r.cred(u)
	}
	return inspect.Allowed, nil
}

func (r *recorder) OnBackendEvent(_ context.Context, _ string, e inspect.BackendEvent) {
	if e.Kind == inspect.InstanceStarted {
		r.mu.Lock()
		r.starts++
		r.mu.Unlock()
	}
}

func (r *recorder) startCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts
}

func (r *recorder) updateCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.updates)
}

func (r *recorder) OnSessionOpen(context.Context, inspect.SessionContext) error {
	if r.open != nil {
		return r.open()
	}
	return nil
}

func (r *recorder) Inspect(_ context.Context, s inspect.SessionContext, m *inspect.Message) (inspect.Verdict, error) {
	r.mu.Lock()
	r.messages = append(r.messages, fmt.Sprintf("%v %v %s", m.Direction, m.Kind, m.Method))
	r.routed = append(r.routed, fmt.Sprintf("%v %v %s@%s", m.Direction, m.Kind, m.Method, m.Backend))
	r.mu.Unlock()
	if r.inspectCtx != nil {
		return r.inspectCtx(s, m)
	}
	if r.inspect != nil {
		return r.inspect(m)
	}
	return inspect.Allowed, nil
}

func (r *recorder) OnSessionClose(context.Context, inspect.SessionContext, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closes++
}

func (r *recorder) seen(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.messages, s)
}

func (r *recorder) seenRouted(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.routed, s)
}

func (r *recorder) closeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closes
}

// newTestRoute probes a test back end and returns a route for it.
func newTestRoute(t *testing.T, ins inspect.Inspector, settings map[string]string, mods ...func(*RouteOptions)) *Route {
	t.Helper()
	cfg := &config.Backend{
		Name:         "fs",
		Namespace:    "fs",
		Expose:       config.Expose{Path: true},
		Instructions: config.Instructions{Mode: config.InstructionsPassthrough},
		Process: config.Process{
			Type:           "stdio",
			Command:        os.Args[0],
			Env:            testbackend.Env(settings),
			TerminateAfter: 2 * time.Second,
			Stderr:         config.StderrDiscard,
		},
	}
	cache := backend.NewCache([]*config.Backend{cfg}, backend.CacheOptions{Allowed: bothVersions, Inspector: ins, Logger: quietLogger()})
	cache.ProbeAll(context.Background())
	opts := RouteOptions{
		Backend: "fs", Cache: cache, Inspector: ins, Logger: quietLogger(),
		Allowed: bothVersions, Preferred: v2025, GracePeriod: time.Minute, CloseMargin: 5 * time.Second,
	}
	for _, m := range mods {
		m(&opts)
	}
	return NewRoute(opts)
}

func initParams() *mcp.InitializeParams {
	return &mcp.InitializeParams{
		ProtocolVersion: v2025,
		ClientInfo:      &mcp.Implementation{Name: "test-client", Version: "1.0"},
		Capabilities:    &mcp.ClientCapabilities{},
	}
}

// connect opens a session on route and connects an SDK client to its front
// server over in-memory transports.
func connect(t *testing.T, route *Route, opts *mcp.ClientOptions) (*Session, *mcp.ClientSession) {
	t.Helper()
	return connectClient(t, route, mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, opts), initParams())
}

// connectClient is like connect with a given client and initialize params.
func connectClient(t *testing.T, route *Route, client *mcp.Client, init *mcp.InitializeParams) (*Session, *mcp.ClientSession) {
	t.Helper()
	ctx := context.Background()
	s, err := route.NewSession(ctx, SessionParams{ID: "session-1", Initialize: init})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { s.Close(errors.New("test done")) })
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Server().Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: v2025})
	if err != nil {
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { cs.Close() })
	return s, cs
}

func text(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	return res.Content[0].(*mcp.TextContent).Text
}

func rpcCode(err error) int64 {
	var je *jsonrpc.Error
	if errors.As(err, &je) {
		return je.Code
	}
	return 0
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestForwarding(t *testing.T) {
	rec := &recorder{}
	_, cs := connect(t, newTestRoute(t, rec, nil), nil)
	ctx := context.Background()

	init := cs.InitializeResult()
	if init.ServerInfo.Name != "testbackend" || init.Instructions != "Use `tool0` first." || init.ProtocolVersion != v2025 {
		t.Errorf("initialize result does not mirror the back end: %+v", init)
	}

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"env", "tool0", "tool1"}) || tools.NextCursor != "" {
		t.Errorf("tools = %v (cursor %q)", names, tools.NextCursor)
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "tool0"})
	if err != nil || text(t, res) != "tool0 called" {
		t.Fatalf("CallTool: %v, %+v", err, res)
	}
	if p, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "greeting"}); err != nil || len(p.Messages) != 1 {
		t.Errorf("GetPrompt: %v, %+v", err, p)
	}
	if r, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "file:///etc/test.conf"}); err != nil || r.Contents[0].Text != "key=value" {
		t.Errorf("ReadResource: %v, %+v", err, r)
	}
	if _, err := cs.ListPrompts(ctx, nil); err != nil {
		t.Errorf("ListPrompts: %v", err)
	}
	if _, err := cs.ListResources(ctx, nil); err != nil {
		t.Errorf("ListResources: %v", err)
	}

	for _, want := range []string{
		"client-to-server request initialize",
		"server-to-client response initialize",
		"client-to-server request tools/list",
		"server-to-client response tools/list",
		"client-to-server request tools/call",
		"server-to-client response tools/call",
		"client-to-server request resources/read",
		"server-to-client response prompts/get",
	} {
		if !rec.seen(want) {
			t.Errorf("inspector did not see %q", want)
		}
	}
}

func TestDenyAndModify(t *testing.T) {
	rec := &recorder{inspect: func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method != "tools/call" {
			return inspect.Allowed, nil
		}
		switch {
		case m.Kind == inspect.Request && strings.Contains(string(m.Payload), `"tool1"`):
			return inspect.DenyWith("tool1 is not allowed for you"), nil
		case m.Kind == inspect.Request && strings.Contains(string(m.Payload), `"redirect"`):
			return inspect.ModifyTo(json.RawMessage(`{"name":"tool0"}`)), nil
		case m.Kind == inspect.Response && strings.Contains(string(m.Request), `"tool0"`):
			return inspect.ModifyTo(json.RawMessage(`{"content":[{"type":"text","text":"redacted"}]}`)), nil
		}
		return inspect.Allowed, nil
	}}
	_, cs := connect(t, newTestRoute(t, rec, nil), nil)
	ctx := context.Background()

	_, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "tool1"})
	if rpcCode(err) != inspect.CodeDenied || !strings.Contains(err.Error(), "tool1 is not allowed for you") {
		t.Errorf("denied call: err = %v, want code %d", err, inspect.CodeDenied)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "redirect"})
	if err != nil || text(t, res) != "redacted" {
		t.Errorf("modified call: %v, %+v", err, res)
	}
}

func TestTerminate(t *testing.T) {
	rec := &recorder{inspect: func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method == "tools/call" {
			return inspect.TerminateWith("bye"), nil
		}
		return inspect.Allowed, nil
	}}
	s, cs := connect(t, newTestRoute(t, rec, nil), nil)
	_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tool0"})
	if rpcCode(err) != inspect.CodeSessionTerminated {
		t.Errorf("err = %v, want code %d", err, inspect.CodeSessionTerminated)
	}
	select {
	case <-s.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("session not closed after Terminate")
	}
	<-s.Instance().Done()
	s.Close(errors.New("again"))
	if got := rec.closeCount(); got != 1 {
		t.Errorf("OnSessionClose called %d times, want 1", got)
	}
}

func TestInspectorFailureFailsClosed(t *testing.T) {
	rec := &recorder{inspect: func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method == "tools/call" {
			return inspect.Verdict{}, errors.New("policy engine down")
		}
		return inspect.Allowed, nil
	}}
	_, cs := connect(t, newTestRoute(t, rec, nil), nil)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tool0"}); rpcCode(err) != inspect.CodeDenied {
		t.Errorf("err = %v, want code %d (fail closed)", err, inspect.CodeDenied)
	}
}

func TestSessionRejected(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{open: func() error { return errors.New("not today") }}
	_, err := newTestRoute(t, rec, nil).NewSession(ctx, SessionParams{ID: "x", Initialize: initParams()})
	var re *RejectedError
	if !errors.As(err, &re) || re.Message != "not today" {
		t.Errorf("err = %v, want RejectedError", err)
	}
	if rec.closeCount() != 0 {
		t.Error("OnSessionClose called for a session that was never opened")
	}

	rec = &recorder{inspect: func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method == "initialize" {
			return inspect.DenyWith("unknown client"), nil
		}
		return inspect.Allowed, nil
	}}
	_, err = newTestRoute(t, rec, nil).NewSession(ctx, SessionParams{ID: "y", Initialize: initParams()})
	if !errors.As(err, &re) || !strings.Contains(re.Message, "unknown client") {
		t.Errorf("err = %v, want RejectedError", err)
	}
	if rec.closeCount() != 1 {
		t.Errorf("OnSessionClose called %d times after a rejected initialize, want 1", rec.closeCount())
	}
}

func TestSessionSetupErrors(t *testing.T) {
	ctx := context.Background()
	route := newTestRoute(t, nil, map[string]string{testbackend.EnvFail: "1"})
	if _, err := route.NewSession(ctx, SessionParams{ID: "x", Initialize: initParams()}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("failing back end: err = %v, want ErrUnavailable", err)
	}
	route = newTestRoute(t, nil, map[string]string{testbackend.EnvVersions: config.ProtocolVersion20260728})
	if _, err := route.NewSession(ctx, SessionParams{ID: "x", Initialize: initParams()}); !errors.Is(err, ErrNoCommonVersion) {
		t.Errorf("2026-only back end: err = %v, want ErrNoCommonVersion", err)
	}
}

func TestSessionEnds(t *testing.T) {
	t.Run("back end exits", func(t *testing.T) {
		rec := &recorder{}
		s, cs := connect(t, newTestRoute(t, rec, map[string]string{testbackend.EnvExitAfter: "500ms"}), nil)
		cs.Ping(context.Background(), nil) // the first message lets the session watch the front side
		select {
		case <-s.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("session not closed after the back end exited")
		}
		waitFor(t, "OnSessionClose", func() bool { return rec.closeCount() == 1 })
	})
	t.Run("client closes", func(t *testing.T) {
		s, cs := connect(t, newTestRoute(t, nil, nil), nil)
		cs.Ping(context.Background(), nil)
		cs.Close()
		select {
		case <-s.Instance().Done():
		case <-time.After(10 * time.Second):
			t.Fatal("back-end instance not stopped after the client closed")
		}
	})
}

func TestTasksExtensionRemoved(t *testing.T) {
	_, cs := connect(t, newTestRoute(t, nil, map[string]string{testbackend.EnvTasks: "1"}), nil)
	if caps := cs.InitializeResult().Capabilities; caps.Extensions["io.modelcontextprotocol/tasks"] != nil {
		t.Errorf("tasks extension announced to the client: %+v", caps.Extensions)
	}
}

func waitTimeout() <-chan time.Time { return time.After(10 * time.Second) }
