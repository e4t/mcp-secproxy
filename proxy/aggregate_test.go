// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

// testMember is a member back end of a test aggregate.
type testMember struct {
	name     string
	settings map[string]string
}

// newTestAggregate probes the members and returns an aggregate "all" of
// them, in the given order.
func newTestAggregate(t *testing.T, ins inspect.Inspector, members ...testMember) *Aggregate {
	t.Helper()
	var cfgs []*config.Backend
	var names []string
	for _, m := range members {
		cfgs = append(cfgs, &config.Backend{
			Name:         m.name,
			Namespace:    m.name,
			Instructions: config.Instructions{Mode: config.InstructionsPassthrough},
			Process: config.Process{
				Type:           "stdio",
				Command:        os.Args[0],
				Env:            testbackend.Env(m.settings),
				TerminateAfter: 2 * time.Second,
				Stderr:         config.StderrDiscard,
			},
		})
		names = append(names, m.name)
	}
	cache := backend.NewCache(cfgs, backend.CacheOptions{Allowed: bothVersions, Inspector: ins, Logger: quietLogger()})
	cache.ProbeAll(context.Background())
	a := NewAggregate(AggregateOptions{
		Name: "all", Members: names, Cache: cache, Inspector: ins, Logger: quietLogger(),
		Allowed: bothVersions, Preferred: v2025, GracePeriod: time.Minute, CloseMargin: 5 * time.Second,
	})
	t.Cleanup(func() {
		a.CloseAll(errors.New("test done"))
		a.Close()
	})
	return a
}

// connectAggregate opens a session on a and connects client to it.
func connectAggregate(t *testing.T, a *Aggregate, client *mcp.Client, init *mcp.InitializeParams) (*AggSession, *mcp.ClientSession) {
	t.Helper()
	ctx := context.Background()
	s, err := a.NewSession(ctx, SessionParams{ID: "agg-1", Initialize: init})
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

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var out []string
	for _, tool := range res.Tools {
		out = append(out, tool.Name)
	}
	slices.Sort(out)
	return out
}

var (
	oldOnly = map[string]string{testbackend.EnvVersions: v2025}
	newOnly = map[string]string{testbackend.EnvVersions: config.ProtocolVersion20260728}
)

func TestAggregateSession(t *testing.T) {
	rec := &recorder{}
	rec.inspect = func(m *inspect.Message) (inspect.Verdict, error) {
		// The inspector sees original names (D40).
		if m.Method == "tools/call" && m.Kind == inspect.Request && strings.Contains(string(m.Payload), `"fs.`) {
			t.Errorf("tools/call payload has a prefixed name: %s", m.Payload)
		}
		return inspect.Allowed, nil
	}
	a := newTestAggregate(t, rec,
		testMember{"fs", oldOnly},
		testMember{"git", newOnly}, // spoken to in 2026-07-28 within the session
		testMember{"down", map[string]string{testbackend.EnvFail: "1"}},
	)
	starts := rec.startCount()
	s, cs := connectAggregate(t, a, mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil), initParams())

	init := cs.InitializeResult()
	if init.ServerInfo.Name != "all" || !strings.Contains(init.ServerInfo.Description, "fs: testbackend 1.0.0") {
		t.Errorf("serverInfo = %+v", init.ServerInfo)
	}
	if want := "## fs (testbackend 1.0.0)\nUse `fs.tool0` first."; !strings.HasPrefix(init.Instructions, want) {
		t.Errorf("instructions = %q", init.Instructions)
	}
	if got := s.memberVersions(); got != "fs=2025-11-25,git=2026-07-28" {
		t.Errorf("member versions = %s", got)
	}

	want := []string{"fs.env", "fs.tool0", "fs.tool1", "git.env", "git.tool0", "git.tool1"}
	if got := toolNames(t, cs); !slices.Equal(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
	if !rec.seenRouted("client-to-server request tools/list@fs") || !rec.seenRouted("server-to-client response tools/list@git") {
		t.Error("lists not inspected per member")
	}
	if rec.startCount() != starts {
		t.Error("a list started a member instance")
	}

	cr, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git.tool1"})
	if err != nil || text(t, cr) != "tool1 called" {
		t.Fatalf("git.tool1 = %v, %v", cr, err)
	}
	if _, ok := cr.Meta[mcp.MetaKeyServerInfo]; ok {
		t.Error("new member's serverInfo reached the 2025-11-25 client")
	}
	if !rec.seenRouted("client-to-server request tools/call@git") {
		t.Error("call not inspected with its member")
	}
	if rec.startCount() != starts+1 {
		t.Errorf("%d instances started, want 1 (lazy start)", rec.startCount()-starts)
	}
	if got := call(t, cs, "fs.tool0"); got != "tool0 called" {
		t.Errorf("fs.tool0 = %q", got)
	}

	// Duplicate URI: the first member serves it (D39).
	if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "file:///etc/test.conf"}); err != nil {
		t.Fatalf("resources/read: %v", err)
	}
	if !rec.seenRouted("client-to-server request resources/read@fs") || rec.seenRouted("client-to-server request resources/read@git") {
		t.Error("duplicate URI not routed to the first member")
	}
	res, err := cs.ListResources(context.Background(), nil)
	if err != nil || len(res.Resources) != 1 || res.Resources[0].Name != "fs.config" {
		t.Errorf("resources = %v, %v", res, err)
	}

	pr, err := cs.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "git.greeting"})
	if err != nil || len(pr.Messages) != 1 {
		t.Errorf("prompts/get = %v, %v", pr, err)
	}

	for _, name := range []string{"tool0", "down.tool0", "nope.tool0", "fs.nope"} {
		if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name}); err == nil {
			t.Errorf("calling %s succeeded", name)
		}
	}
}

func TestAggregateListDenied(t *testing.T) {
	rec := &recorder{}
	rec.inspect = func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method == "tools/list" && m.Backend == "git" && m.Kind == inspect.Response {
			return inspect.DenyWith("hidden"), nil
		}
		if m.Method == "tools/list" && m.Backend == "fs" && m.Kind == inspect.Response {
			// Hide tool1 of fs.
			var r mcp.ListToolsResult
			json.Unmarshal(m.Payload, &r)
			r.Tools = slices.DeleteFunc(r.Tools, func(t *mcp.Tool) bool { return t.Name == "tool1" })
			data, _ := json.Marshal(r)
			return inspect.Verdict{Action: inspect.Modify, Payload: data}, nil
		}
		return inspect.Allowed, nil
	}
	a := newTestAggregate(t, rec, testMember{"fs", oldOnly}, testMember{"git", nil})
	_, cs := connectAggregate(t, a, mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil), initParams())
	if got, want := toolNames(t, cs), []string{"fs.env", "fs.tool0"}; !slices.Equal(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
}

func TestAggregateVersions(t *testing.T) {
	a := newTestAggregate(t, nil, testMember{"a", newOnly}, testMember{"b", newOnly})
	_, err := a.NewSession(context.Background(), SessionParams{ID: "x", Initialize: initParams()})
	if !errors.Is(err, ErrNoCommonVersion) {
		t.Errorf("all-new aggregate: err = %v, want ErrNoCommonVersion", err)
	}
	a = newTestAggregate(t, nil, testMember{"a", map[string]string{testbackend.EnvFail: "1"}})
	if _, err := a.NewSession(context.Background(), SessionParams{ID: "x", Initialize: initParams()}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no member available: err = %v, want ErrUnavailable", err)
	}
	if _, err := a.Stateless(context.Background(), RequestInfo{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("stateless, no member available: err = %v, want ErrUnavailable", err)
	}
}

func TestAggregateServerToClient(t *testing.T) {
	rec := &recorder{}
	ic := newInteractiveClient()
	interactive := map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}
	a := newTestAggregate(t, rec, testMember{"fs", interactive}, testMember{"git", interactive})
	_, cs := connectAggregate(t, a, ic.client, interactiveInit())

	if got := call(t, cs, "git.ask"); got != "accept Alice" {
		t.Errorf("git.ask = %q", got)
	}
	if !rec.seenRouted("server-to-client request elicitation/create@git") {
		t.Error("elicitation not inspected with its member")
	}
	if got := call(t, cs, "fs.sample"); got != "model says hi" {
		t.Errorf("fs.sample = %q", got)
	}
	if got := call(t, cs, "fs.roots"); got != "file:///work" {
		t.Errorf("fs.roots = %q", got)
	}

	params := &mcp.CallToolParams{Name: "git.progress"}
	params.SetProgressToken("p1")
	if _, err := cs.CallTool(context.Background(), params); err != nil {
		t.Fatal(err)
	}
	ic.mu.Lock()
	progress, logs := slices.Clone(ic.progress), slices.Clone(ic.logs)
	ic.mu.Unlock()
	if !slices.Equal(progress, []float64{1, 2}) {
		t.Errorf("progress = %v", progress)
	}
	_ = logs // logging requires logging/setLevel first; see TestAggregateLogLevel
}

func TestAggregateLogLevel(t *testing.T) {
	ic := newInteractiveClient()
	interactive := map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}
	a := newTestAggregate(t, nil, testMember{"fs", interactive}, testMember{"git", interactive})
	_, cs := connectAggregate(t, a, ic.client, interactiveInit())

	call(t, cs, "fs.tool0") // fs runs before the level is set, git starts after
	if err := cs.SetLoggingLevel(context.Background(), &mcp.SetLoggingLevelParams{Level: "info"}); err != nil {
		t.Fatal(err)
	}
	call(t, cs, "fs.progress")
	call(t, cs, "git.progress")
	waitFor(t, "log messages of both members", func() bool {
		ic.mu.Lock()
		defer ic.mu.Unlock()
		return len(ic.logs) == 2
	})
}

func TestAggregateListChangedLive(t *testing.T) {
	ic := newInteractiveClient()
	interactive := map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}
	a := newTestAggregate(t, nil, testMember{"fs", interactive}, testMember{"git", oldOnly})
	_, cs := connectAggregate(t, a, ic.client, interactiveInit())

	call(t, cs, "fs.addtool")
	select {
	case <-ic.toolsChange:
	case <-waitTimeout():
		t.Fatal("no tools/list_changed")
	}
	if !slices.Contains(toolNames(t, cs), "fs.added") {
		t.Fatal("fs.added not listed")
	}
	if got := call(t, cs, "fs.added"); got != "added called" {
		t.Errorf("fs.added = %q", got)
	}
}

func TestAggregateDrain(t *testing.T) {
	ic := newInteractiveClient()
	interactive := map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}
	rec := &recorder{}
	a := newTestAggregate(t, rec, testMember{"fs", interactive}, testMember{"git", interactive})
	s, cs := connectAggregate(t, a, ic.client, interactiveInit())

	// A pending request of the other member keeps the session draining.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sleeping := make(chan error, 1)
	go func() {
		_, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "git.sleep"})
		sleeping <- err
	}()
	waitFor(t, "git.sleep forwarded", func() bool { return rec.seenRouted("client-to-server request tools/call@git") })

	call(t, cs, "fs.exit")
	waitFor(t, "draining", s.isDraining)
	select {
	case <-ic.toolsChange:
	case <-waitTimeout():
		t.Fatal("no tools/list_changed when draining")
	}
	if got := toolNames(t, cs); len(got) != 0 {
		t.Errorf("tools while draining = %v", got)
	}
	_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git.tool0"})
	if rpcCode(err) != inspect.CodeSessionClosing {
		t.Errorf("call while draining: %v, want -31004", err)
	}
	if closedWithin(s, 300*time.Millisecond) {
		t.Fatal("session closed with a request pending")
	}

	cancel() // the pending request ends; the session closes
	<-sleeping
	select {
	case <-s.Done():
	case <-waitTimeout():
		t.Fatal("drained session not closed")
	}
	if a.Session("agg-1") != nil {
		t.Error("closed session still registered")
	}
	if rec.closeCount() != 1 {
		t.Errorf("OnSessionClose called %d times", rec.closeCount())
	}
}

func TestProgressMap(t *testing.T) {
	var p progressMap
	p.init()
	m1, m2 := &member{name: "a"}, &member{name: "b"}
	t1, rel1 := p.add(m1, "tok")
	t2, _ := p.add(m2, "tok")
	if t1 == t2 {
		t.Fatal("tokens not unique")
	}
	if got, ok := p.lookup(t2); !ok || got.m != m2 || got.token != "tok" {
		t.Errorf("lookup = %+v %v", got, ok)
	}
	rel1()
	if _, ok := p.lookup(t1); ok {
		t.Error("released token still mapped")
	}
	if _, ok := p.lookup(42); ok {
		t.Error("non-string token mapped")
	}
}

func TestMemberResult(t *testing.T) {
	var res mcp.CallToolResult
	json.Unmarshal([]byte(`{"content":[],"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"member"},"keep":1}}`), &res)
	data, _ := json.Marshal(memberResult(&res))
	if got := string(data); strings.Contains(got, "resultType") || strings.Contains(got, "serverInfo") || !strings.Contains(got, `"keep":1`) {
		t.Errorf("member result = %s", got)
	}
}
