// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
)

// TestReplayEndToEnd: a 2026-07-28 client on an aggregate answers an
// elicitation of an old member through cancel and replay (D47).
func TestReplayEndToEnd(t *testing.T) {
	e := newEnv(t, envOptions{aggregate: true, preferred: v2026, replay: true,
		metrics: func(string) map[string]any { return map[string]any{"listen": "127.0.0.1:0"} }})
	asked := 0
	cs, _ := e.connectTo(e.base+"/mcp/all", e.tokenFor(aggResource, nil), v2026, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked++
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "Alice"}}, nil
		},
	})
	if got := cs.InitializeResult().ProtocolVersion; got != v2026 {
		t.Fatalf("negotiated %q", got)
	}
	if got := callText(t, cs, "old.ask"); got != "accept Alice" || asked != 1 {
		t.Errorf("old.ask = %q, client asked %d times", got, asked)
	}

	resp, err := http.Get("http://" + e.srv.MetricsAddr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{
		`mcp_secproxy_replays_total{route="all",backend="old",outcome="input-required"} 1`,
		`mcp_secproxy_replays_total{route="all",backend="old",outcome="completed"} 1`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// adminOnly hides tool0 from clients without scope "admin".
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

// TestClaimChangeEndToEnd: a refreshed token with an additional scope makes
// a hidden tool visible, and the client is told (§5 point 6).
func TestClaimChangeEndToEnd(t *testing.T) {
	e := newEnv(t, envOptions{policy: adminOnly})
	changed := make(chan struct{}, 10)
	cs, b := e.connect(v2025, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	toolNames := func() []string {
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, tool := range res.Tools {
			names = append(names, tool.Name)
		}
		return names
	}
	if slices.Contains(toolNames(), "tool0") {
		t.Fatal("tool0 visible without admin")
	}
	// The next request carries a token with "admin".
	b.token.Store(e.token(func(c map[string]any) { c["scope"] = "mcp admin" }))
	if !slices.Contains(toolNames(), "tool0") {
		t.Error("tool0 not listed with admin")
	}
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Error("no tools/list_changed after the claim change")
	}
}
