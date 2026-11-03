// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/version"
)

func testMembers() []memberCatalog {
	fs := &backend.Catalog{
		ServerInfo:   &mcp.Implementation{Name: "filesystem", Version: "1.2"},
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}, Resources: &mcp.ResourceCapabilities{Subscribe: true}, Logging: &mcp.LoggingCapabilities{}},
		Instructions: "Use `read` before `write`; `read_all` reads everything. Never call read in a loop.",
		Tools:        []*mcp.Tool{{Name: "read"}, {Name: "write"}, {Name: strings.Repeat("x", 126)}},
		Prompts:      []*mcp.Prompt{{Name: "summarize"}},
		Resources:    []*mcp.Resource{{Name: "readme", URI: "file:///README"}},
		ResourceTemplates: []*mcp.ResourceTemplate{
			{Name: "file", URITemplate: "file:///{path}"},
		},
	}
	git := &backend.Catalog{
		ServerInfo: &mcp.Implementation{Name: "git", Version: "0.9"},
		Capabilities: &mcp.ServerCapabilities{
			Tools:      &mcp.ToolCapabilities{ListChanged: true},
			Prompts:    &mcp.PromptCapabilities{ListChanged: true},
			Extensions: map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}, "x/other": true},
		},
		Instructions: "Call `log` first.",
		Tools:        []*mcp.Tool{{Name: "log"}, {Name: "read"}},
		Resources:    []*mcp.Resource{{Name: "readme", URI: "file:///README"}, {Name: "head", URI: "git://HEAD"}},
		ResourceTemplates: []*mcp.ResourceTemplate{
			{Name: "files", URITemplate: "file:///{+path}"},
			{Name: "commit", URITemplate: "git://commit/{sha}"},
		},
	}
	return []memberCatalog{
		{Name: "files", Namespace: "fs", Catalog: fs, Instructions: config.Instructions{Mode: config.InstructionsPassthrough}},
		{Name: "repo", Namespace: "git", Catalog: git, Instructions: config.Instructions{Mode: config.InstructionsPassthrough}},
		{Name: "down", Namespace: "down"}, // not available
	}
}

func names[T any](list []T, name func(T) string) []string {
	var out []string
	for _, x := range list {
		out = append(out, name(x))
	}
	return out
}

func TestAggregateNamespacing(t *testing.T) {
	members := testMembers()
	a := buildAggregateCatalog(aggregateIdentity{Name: "all"}, members)

	got := strings.Join(names(a.Tools, func(t *mcp.Tool) string { return t.Name }), " ")
	if got != "fs.read fs.write git.log git.read" {
		t.Errorf("tools = %q", got)
	}
	if members[0].Catalog.Tools[0].Name != "read" {
		t.Error("member catalog was modified")
	}
	if got := names(a.Prompts, func(p *mcp.Prompt) string { return p.Name }); len(got) != 1 || got[0] != "fs.summarize" {
		t.Errorf("prompts = %v", got)
	}
	got = strings.Join(names(a.Resources, func(r *mcp.Resource) string { return r.Name + "=" + r.URI }), " ")
	if got != "fs.readme=file:///README git.head=git://HEAD" {
		t.Errorf("resources = %q", got)
	}
	got = strings.Join(names(a.ResourceTemplates, func(r *mcp.ResourceTemplate) string { return r.Name }), " ")
	if got != "fs.file git.files git.commit" {
		t.Errorf("templates = %q", got)
	}

	kinds := map[inspect.BackendEventKind][]string{}
	for _, e := range a.Events {
		kinds[e.Event.Kind] = append(kinds[e.Event.Kind], e.Member)
	}
	if got := kinds[inspect.InvalidTool]; len(got) != 1 || got[0] != "files" {
		t.Errorf("InvalidTool events for %v, want [files]", got)
	}
	// Duplicate resource URI and overlapping template, both from repo.
	if got := kinds[inspect.DuplicateURI]; len(got) != 2 || got[0] != "repo" || got[1] != "repo" {
		t.Errorf("DuplicateURI events for %v, want [repo repo]", got)
	}
}

func TestAggregateResolve(t *testing.T) {
	a := buildAggregateCatalog(aggregateIdentity{Name: "all"}, testMembers())

	for _, tc := range []struct {
		in, member, name string
	}{
		{"fs.read", "files", "read"},
		{"git.read", "repo", "read"},
		{"git.a.b", "repo", "a.b"},
		{"down.x", "", ""},
		{"nope.x", "", ""},
		{"read", "", ""},
		{".read", "", ""},
		{"fs.", "", ""},
	} {
		m, name, ok := a.resolveName(tc.in)
		if tc.member == "" {
			if ok {
				t.Errorf("resolveName(%q) = %s, want none", tc.in, m.Name)
			}
			continue
		}
		if !ok || m.Name != tc.member || name != tc.name {
			t.Errorf("resolveName(%q) = %v %q %v, want %s %q", tc.in, m, name, ok, tc.member, tc.name)
		}
	}

	for _, tc := range []struct{ uri, member string }{
		{"file:///README", "files"},  // exact, first member wins
		{"git://HEAD", "repo"},       // exact
		{"file:///etc", "files"},     // template, first member wins
		{"file:///a/b", "repo"},      // only {+path} matches slashes
		{"git://commit/abc", "repo"}, // template
		{"http://x", ""},
	} {
		m, ok := a.resolveURI(tc.uri)
		switch {
		case tc.member == "" && ok:
			t.Errorf("resolveURI(%q) = %s, want none", tc.uri, m.Name)
		case tc.member != "" && (!ok || m.Name != tc.member):
			t.Errorf("resolveURI(%q) = %v %v, want %s", tc.uri, m, ok, tc.member)
		}
	}
}

func TestAggregateCapabilities(t *testing.T) {
	a := buildAggregateCatalog(aggregateIdentity{Name: "all"}, testMembers())
	c := a.Capabilities
	if c.Tools == nil || !c.Tools.ListChanged {
		t.Errorf("tools = %+v", c.Tools)
	}
	if c.Prompts == nil || !c.Prompts.ListChanged {
		t.Errorf("prompts = %+v", c.Prompts)
	}
	if c.Resources == nil || !c.Resources.Subscribe || c.Resources.ListChanged {
		t.Errorf("resources = %+v", c.Resources)
	}
	if c.Logging == nil || c.Completions != nil {
		t.Errorf("logging = %v, completions = %v", c.Logging, c.Completions)
	}
	if _, ok := c.Extensions["io.modelcontextprotocol/tasks"]; ok || c.Extensions["x/other"] != true {
		t.Errorf("extensions = %v", c.Extensions)
	}
}

func TestAggregateServerInfoAndInstructions(t *testing.T) {
	a := buildAggregateCatalog(aggregateIdentity{Name: "all"}, testMembers())
	si := a.ServerInfo
	if si.Name != "all" || si.Version != version.Version || si.Description != "Members: fs: filesystem 1.2, git: git 0.9" {
		t.Errorf("serverInfo = %+v", si)
	}
	want := "## fs (filesystem 1.2)\n" +
		"Use `fs.read` before `fs.write`; `read_all` reads everything. Never call read in a loop.\n\n" +
		"## git (git 0.9)\nCall `git.log` first."
	if a.Instructions != want {
		t.Errorf("instructions =\n%s\nwant\n%s", a.Instructions, want)
	}

	members := testMembers()
	members[0].Instructions = config.Instructions{Mode: config.InstructionsDrop}
	members[1].Instructions = config.Instructions{Mode: config.InstructionsReplace, Text: "Only `log` and `read`."}
	a = buildAggregateCatalog(aggregateIdentity{Name: "all", Title: "All", Description: "Everything"}, members)
	if a.ServerInfo.Title != "All" || a.ServerInfo.Description != "Everything" {
		t.Errorf("serverInfo = %+v", a.ServerInfo)
	}
	if want := "## git (git 0.9)\nOnly `git.log` and `git.read`."; a.Instructions != want {
		t.Errorf("instructions = %q, want %q", a.Instructions, want)
	}
}

func TestRewriteCodeNames(t *testing.T) {
	rename := map[string]string{"read": "fs.read", "a-b": "fs.a-b"}
	for in, want := range map[string]string{
		"`read`":                   "`fs.read`",
		"read `read(x)` read":      "read `fs.read(x)` read",
		"`reader` `x.read` `a-b`":  "`reader` `x.read` `fs.a-b`",
		"unbalanced `read":         "unbalanced `fs.read",
		"```\nread then read\n```": "```\nfs.read then fs.read\n```",
	} {
		if got := rewriteCodeNames(in, rename); got != want {
			t.Errorf("rewriteCodeNames(%q) = %q, want %q", in, got, want)
		}
	}
}
