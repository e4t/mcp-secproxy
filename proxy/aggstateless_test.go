// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/internal/insist"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

// preferNewAggregate makes 2026-07-28 the aggregate's preferred version.
func preferNewAggregate(a *Aggregate) *Aggregate {
	a.opts.Preferred = v2026
	return a
}

func aggregateListens(a *Aggregate) int {
	n := 0
	for _, b := range a.allBindings() {
		for _, ls := range b.activeListens() {
			if ls.acked.Load() {
				n++
			}
		}
	}
	return n
}

func TestAggregateStateless(t *testing.T) {
	rec := &recorder{}
	a := preferNewAggregate(newTestAggregate(t, rec,
		testMember{"fs", nil},      // both versions: spoken to in 2026-07-28
		testMember{"git", oldOnly}, // spoken to in 2025-11-25 (new → old, D42)
	))
	starts := rec.startCount()
	ts := statelessServer(t, a)
	cs := connectStateless(t, ts, v2026, nil)
	ctx := context.Background()

	if got := cs.InitializeResult().ProtocolVersion; got != v2026 {
		t.Fatalf("negotiated %q", got)
	}
	if got := cs.InitializeResult().ServerInfo.Name; got != "all" {
		t.Errorf("serverInfo.name = %q", got)
	}
	want := []string{"fs.env", "fs.tool0", "fs.tool1", "git.env", "git.tool0", "git.tool1"}
	if got := toolNames(t, cs); !slices.Equal(got, want) {
		t.Errorf("tools = %v, want %v", got, want)
	}
	if rec.startCount() != starts {
		t.Fatal("discover and lists started a member")
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "fs.tool0"})
	if err != nil {
		t.Fatal(err)
	}
	if si, _ := res.Meta[mcp.MetaKeyServerInfo].(map[string]any); si["name"] != "all" {
		t.Errorf("serverInfo in a member's result = %v, want the aggregate's", res.Meta[mcp.MetaKeyServerInfo])
	}
	for range 2 {
		if got := call(t, cs, "git.tool0"); got != "tool0 called" {
			t.Errorf("git.tool0 = %q", got)
		}
		if got := call(t, cs, "fs.tool1"); got != "tool1 called" {
			t.Errorf("fs.tool1 = %q", got)
		}
	}
	if n := rec.startCount() - starts; n != 2 {
		t.Errorf("%d member instances started for calls on one connection, want 2", n)
	}
	if !rec.seenRouted("client-to-server request tools/call@git") || !rec.seenRouted("server-to-client response tools/list@fs") {
		t.Error("messages not inspected per member")
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "file:///etc/test.conf"}); err != nil {
		t.Fatal(err)
	}
	if !rec.seenRouted("client-to-server request resources/read@fs") {
		t.Error("duplicate URI not routed to the first member")
	}

	cs.Close()
	waitFor(t, "OnSessionClose after the connection closed", func() bool {
		// The connection may still be busy right after Close; repeat until
		// it is idle and closed.
		ts.Client().Transport.(*http.Transport).CloseIdleConnections()
		return rec.closeCount() == 1
	})
}

func TestAggregateStatelessVersions(t *testing.T) {
	// A member speaks 2025-11-25, which is preferred: the client is steered
	// to it (D45) and gets a session.
	a := newTestAggregate(t, nil, testMember{"fs", nil}, testMember{"git", newOnly})
	if got := connectStateless(t, statelessServer(t, a), v2026, nil).InitializeResult().ProtocolVersion; got != v2025 {
		t.Errorf("old member, 2025-11-25 preferred: negotiated %q", got)
	}
	if got := a.statelessVersions(""); !slices.Equal(got, []string{v2025}) {
		t.Errorf("offered %v", got)
	}
	// Every member speaks only 2026-07-28: it is offered.
	a = newTestAggregate(t, nil, testMember{"fs", newOnly}, testMember{"git", newOnly})
	if got := a.statelessVersions(""); !slices.Equal(got, []string{v2026, v2025}) {
		t.Errorf("all-new members: offered %v (2025-11-25 for sessionless old clients)", got)
	}
}

func TestAggregateStatelessRestart(t *testing.T) {
	rec := &recorder{}
	interactive := map[string]string{testbackend.EnvInteractive: "1"}
	a := preferNewAggregate(newTestAggregate(t, rec, testMember{"fs", interactive}, testMember{"git", nil}))
	cs := connectStateless(t, statelessServer(t, a), v2026, nil)
	starts := rec.startCount()

	call(t, cs, "fs.exit")
	waitFor(t, "the member's exit", func() bool { // it exits after answering
		bs := a.allBindings()
		return len(bs) == 1 && bs[0].member("fs").running() == nil
	})
	if got := call(t, cs, "fs.tool0"); got != "tool0 called" {
		t.Errorf("fs.tool0 after the member exited = %q", got)
	}
	if n := rec.startCount() - starts; n != 2 {
		t.Errorf("%d instances started, want 2 (restart after exit, D43)", n)
	}
	if rec.closeCount() != 0 {
		t.Error("binding closed when a member exited")
	}
}

func TestAggregateStatelessProgress(t *testing.T) {
	var mu sync.Mutex
	var progress []float64
	interactive := map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}
	a := preferNewAggregate(newTestAggregate(t, nil, testMember{"fs", nil}, testMember{"git", interactive}))
	cs := connectStateless(t, statelessServer(t, a), v2026, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			progress = append(progress, r.Params.Progress)
		},
	})
	params := &mcp.CallToolParams{Name: "git.progress"}
	params.SetProgressToken("p1")
	if _, err := cs.CallTool(context.Background(), params); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(progress, []float64{1, 2}) {
		t.Errorf("progress = %v", progress)
	}

	// An old member's server-to-client request cannot reach a stateless
	// client (D14).
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "git.ask"}); err == nil {
		t.Error("elicitation reached a stateless client")
	}
}

func TestAggregateStatelessListen(t *testing.T) {
	toolsFile := filepath.Join(t.TempDir(), "tools")
	os.WriteFile(toolsFile, []byte("2"), 0o644)
	changed := make(chan struct{}, 10)
	a := preferNewAggregate(newTestAggregate(t, nil,
		testMember{"fs", nil}, testMember{"git", map[string]string{testbackend.EnvToolsFile: toolsFile}}))
	cs := connectStateless(t, statelessServer(t, a), v2026, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	waitFor(t, "the client's acknowledged listen stream", func() bool { return aggregateListens(a) > 0 })
	time.Sleep(200 * time.Millisecond) // the SDK debounces list_changed
	if len(changed) != 0 {
		t.Fatalf("%d spurious tools/list_changed at listen start", len(changed))
	}

	os.WriteFile(toolsFile, []byte("3"), 0o644)
	a.opts.Cache.Invalidate("git", "test") // as on the member's tools/list_changed
	select {
	case <-changed:
	case <-waitTimeout():
		t.Fatal("no tools/list_changed on the listen stream")
	}
	if !slices.Contains(toolNames(t, cs), "git.tool2") {
		t.Error("git.tool2 not listed after the change")
	}
}

func TestInsistingClientOffered(t *testing.T) {
	tracker := insist.New(time.Minute, time.Hour, 100)
	route := newTestRoute(t, nil, nil, func(o *RouteOptions) { o.Insist = tracker })
	e := route.opts.Cache.Get("fs")
	if got := route.statelessVersions(e, "k"); !slices.Equal(got, []string{v2025}) {
		t.Errorf("first request: offered %v", got)
	}
	if got := route.statelessVersions(e, "k"); !slices.Equal(got, bothVersions) {
		t.Errorf("retry: offered %v, want both (insisting)", got)
	}
	if got := route.statelessVersions(e, "other"); !slices.Equal(got, []string{v2025}) {
		t.Errorf("other client: offered %v", got)
	}

	a := newTestAggregate(t, nil, testMember{"fs", nil}, testMember{"git", oldOnly})
	a.opts.Insist = tracker
	if got := a.statelessVersions("k"); !slices.Equal(got, bothVersions) {
		t.Errorf("aggregate, insisting client: offered %v", got)
	}
	if got := a.statelessVersions("x"); !slices.Equal(got, []string{v2025}) {
		t.Errorf("aggregate, first request: offered %v", got)
	}
}
