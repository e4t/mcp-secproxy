// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

// hideTool returns an inspect function that removes tool from every
// tools/list response of back end be (or of every back end if be is ""),
// counting the synthetic ones.
func hideTool(be, tool string, synthetic *atomic.Int32) func(*inspect.Message) (inspect.Verdict, error) {
	return func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method != "tools/list" || m.Kind != inspect.Response || (be != "" && m.Backend != be) {
			return inspect.Allowed, nil
		}
		if m.Synthetic {
			synthetic.Add(1)
		}
		var r mcp.ListToolsResult
		json.Unmarshal(m.Payload, &r)
		r.Tools = slices.DeleteFunc(r.Tools, func(t *mcp.Tool) bool { return t.Name == tool })
		data, _ := json.Marshal(r)
		return inspect.Verdict{Action: inspect.Modify, Payload: data}, nil
	}
}

var mentioning = map[string]string{testbackend.EnvMentions: "1"}

func TestVisibleCatalogAndFilters(t *testing.T) {
	var synthetic atomic.Int32
	rec := &recorder{}
	rec.inspect = hideTool("", "tool0", &synthetic)
	route := newTestRoute(t, rec, mentioning)
	route.opts.Cache.Get("fs").Backend.Config().FilterHiddenMentions = true
	s, cs := connect(t, route, nil)

	// Instructions: the paragraph naming the hidden tool0 is gone (D50).
	if got := cs.InitializeResult().Instructions; got != "Call `tool1` for more." {
		t.Errorf("instructions = %q", got)
	}
	// Descriptions: the sentence naming tool0 is gone.
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "tool0" {
			t.Error("hidden tool0 listed")
		}
		if tool.Name == "tool1" && tool.Description != "Test tool tool1." {
			t.Errorf("tool1 description = %q", tool.Description)
		}
	}
	// VisibleCatalog is the catalog after the inspector's list filtering.
	vc := s.VisibleCatalog("fs")
	if vc == nil || len(vc.Tools) != 2 {
		t.Fatalf("VisibleCatalog = %+v", vc)
	}
	for _, raw := range vc.Tools {
		if strings.Contains(string(raw), `"tool0"`) {
			t.Error("VisibleCatalog contains the hidden tool0")
		}
	}
	if s.VisibleCatalog("other") != nil {
		t.Error("VisibleCatalog of a foreign back end")
	}
	// Synthetic list inspection happens once per catalog and token for the
	// visible catalog, plus once for the session's mirror (live catalog).
	if n := synthetic.Load(); n != 2 {
		t.Errorf("%d synthetic tools/list inspections, want 2", n)
	}
	s.VisibleCatalog("fs")
	cs.ListTools(context.Background(), nil)
	if n := synthetic.Load(); n != 2 {
		t.Errorf("%d synthetic tools/list inspections after reuse, want still 2 (memoized)", n)
	}
}

func TestFilterDisabled(t *testing.T) {
	var synthetic atomic.Int32
	rec := &recorder{}
	rec.inspect = hideTool("", "tool0", &synthetic)
	_, cs := connect(t, newTestRoute(t, rec, mentioning), nil)
	if got := cs.InitializeResult().Instructions; got != "Use `tool0` first.\n\nCall `tool1` for more." {
		t.Errorf("instructions without filter = %q", got)
	}
}

func TestAggregatePresentation(t *testing.T) {
	var synthetic atomic.Int32
	hide := hideTool("fs", "tool0", &synthetic)
	rec := &recorder{}
	rec.inspect = func(m *inspect.Message) (inspect.Verdict, error) {
		// Nothing of git is visible.
		if m.Backend == "git" && m.Kind == inspect.Response && strings.HasSuffix(m.Method, "/list") {
			return inspect.DenyWith("hidden"), nil
		}
		// The inspector redacts git's instructions section (§5 point 7).
		if m.Backend == "git" && m.Method == "initialize" && m.Synthetic {
			var r mcp.InitializeResult
			json.Unmarshal(m.Payload, &r)
			r.Instructions = "Redacted."
			data, _ := json.Marshal(r)
			return inspect.Verdict{Action: inspect.Modify, Payload: data}, nil
		}
		return hide(m)
	}
	a := newTestAggregate(t, rec, testMember{"fs", mentioning}, testMember{"git", nil})
	a.opts.Cache.Get("fs").Backend.Config().FilterHiddenMentions = true
	s, cs := connectAggregate(t, a, mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil), initParams())

	init := cs.InitializeResult()
	if want := "Members: fs: testbackend 1.0.0"; init.ServerInfo.Description != want {
		t.Errorf("description = %q, want %q (only members with visible entries)", init.ServerInfo.Description, want)
	}
	want := "## fs (testbackend 1.0.0)\nCall `fs.tool1` for more.\n\n## git (testbackend 1.0.0)\nRedacted."
	if init.Instructions != want {
		t.Errorf("instructions =\n%s\nwant\n%s", init.Instructions, want)
	}
	if got := toolNames(t, cs); !slices.Equal(got, []string{"fs.env", "fs.tool1"}) {
		t.Errorf("tools = %v", got)
	}
	if vc := s.VisibleCatalog("git"); vc == nil || len(vc.Tools) != 0 {
		t.Errorf("VisibleCatalog(git) = %+v", vc)
	}
}

func TestAggregateStatelessPresentation(t *testing.T) {
	var synthetic atomic.Int32
	rec := &recorder{}
	rec.inspect = hideTool("fs", "tool0", &synthetic)
	a := preferNewAggregate(newTestAggregate(t, rec, testMember{"fs", mentioning}, testMember{"git", nil}))
	a.opts.Cache.Get("fs").Backend.Config().FilterHiddenMentions = true
	cs := connectStateless(t, statelessServer(t, a), v2026, nil)
	if got := cs.InitializeResult().Instructions; !strings.HasPrefix(got, "## fs (testbackend 1.0.0)\nCall `fs.tool1` for more.\n\n## git") {
		t.Errorf("instructions = %q", got)
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name == "fs.tool1" && tool.Description != "Test tool tool1." {
			t.Errorf("fs.tool1 description = %q", tool.Description)
		}
		if tool.Name == "fs.tool0" {
			t.Error("hidden fs.tool0 listed")
		}
	}
	if !rec.seenRouted("server-to-client response server/discover@fs") {
		t.Error("synthetic member sections not inspected as server/discover results")
	}
}
