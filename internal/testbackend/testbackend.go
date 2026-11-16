// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package testbackend implements a configurable stdio MCP server for tests.
//
// Test binaries run it by re-executing themselves: a TestMain calls
// MaybeRun, which serves MCP on stdin/stdout and exits if the environment
// variable EnvMarker is set. Its behaviour is controlled by further
// environment variables (see Config).
package testbackend

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Environment variables controlling the test back end.
const (
	EnvMarker    = "SECPROXY_TESTBACKEND"
	EnvName      = "TB_NAME"       // server name (default "testbackend")
	EnvVersions  = "TB_VERSIONS"   // comma-separated supported protocol versions
	EnvTools     = "TB_TOOLS"      // number of tools tool0..toolN-1 (default 2)
	EnvBadTool   = "TB_BAD_TOOL"   // "1": add a tool with an invalid input schema to tools/list
	EnvTasks     = "TB_TASKS"      // "1": announce the tasks extension
	EnvStderr    = "TB_STDERR"     // line written to stderr at start-up
	EnvExitAfter = "TB_EXIT_AFTER" // exit after this duration
	EnvFail      = "TB_FAIL"       // "1": exit immediately with status 3
	// EnvMentions "1": instructions and tool descriptions mention other
	// tools in backquotes (filter_hidden_mentions, D50).
	EnvMentions = "TB_MENTIONS"
	// EnvToolsFile names a file holding the number of tools; read at
	// start-up, it overrides EnvTools (lets tests change the catalog
	// between probes).
	EnvToolsFile = "TB_TOOLS_FILE"
	// EnvInteractive "1" adds tools exercising server-to-client traffic:
	// ask, ask2, askloop, askurl, sample, roots, rootscount, progress, addtool,
	// sleep, touch, exit.
	EnvInteractive = "TB_INTERACTIVE"
)

// Env returns the environment for a test back end with the given settings,
// in "KEY=value" form, including the marker.
func Env(settings map[string]string) map[string]string {
	env := map[string]string{EnvMarker: "1"}
	for k, v := range settings {
		env[k] = v
	}
	return env
}

// MaybeRun runs the test back end and exits if EnvMarker is set; otherwise
// it returns immediately. Call it first thing in TestMain.
func MaybeRun() {
	if os.Getenv(EnvMarker) == "" {
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "testbackend:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func run() error {
	if os.Getenv(EnvFail) == "1" {
		os.Exit(3)
	}
	if line := os.Getenv(EnvStderr); line != "" {
		fmt.Fprintln(os.Stderr, line)
	}
	if d, err := time.ParseDuration(os.Getenv(EnvExitAfter)); err == nil {
		time.AfterFunc(d, func() { os.Exit(0) })
	}

	name := os.Getenv(EnvName)
	if name == "" {
		name = "testbackend"
	}
	instr := "Use `tool0` first."
	if os.Getenv(EnvMentions) == "1" {
		instr += "\n\nCall `tool1` for more."
	}
	opts := &mcp.ServerOptions{
		Instructions:     instr,
		HasTools:         true,
		HasPrompts:       true,
		HasResources:     true,
		SubscribeHandler: func(context.Context, *mcp.SubscribeRequest) error { return nil },
		UnsubscribeHandler: func(context.Context, *mcp.UnsubscribeRequest) error {
			return nil
		},
		RootsListChangedHandler: func(context.Context, *mcp.RootsListChangedRequest) {
			rootsChanged.Add(1)
		},
	}
	if v := os.Getenv(EnvVersions); v != "" {
		opts.SupportedProtocolVersions = strings.Split(v, ",")
	}
	if os.Getenv(EnvTasks) == "1" {
		opts.Capabilities = &mcp.ServerCapabilities{
			Extensions: map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
		}
	}
	s := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1.0.0"}, opts)

	n := 2
	if v, err := strconv.Atoi(os.Getenv(EnvTools)); err == nil {
		n = v
	}
	if f := os.Getenv(EnvToolsFile); f != "" {
		if data, err := os.ReadFile(f); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
				n = v
			}
		}
	}
	for i := 0; i < n; i++ {
		tool := fmt.Sprintf("tool%d", i)
		desc := "Test tool " + tool
		if i > 0 && os.Getenv(EnvMentions) == "1" {
			desc += ". Use after `tool0`."
		}
		s.AddTool(&mcp.Tool{
			Name:        tool,
			Description: desc,
			InputSchema: map[string]any{"type": "object"},
		}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: tool + " called"}}}, nil
		})
	}
	// "env" reports the process environment, to test the allow-list.
	s.AddTool(&mcp.Tool{Name: "env", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Join(os.Environ(), "\n")}}}, nil
		})
	s.AddPrompt(&mcp.Prompt{Name: "greeting", Description: "Say hello"},
		func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: "hello"}}}}, nil
		})
	s.AddResource(&mcp.Resource{Name: "config", URI: "file:///etc/test.conf", MIMEType: "text/plain"},
		func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: req.Params.URI, Text: "key=value"}}}, nil
		})

	if os.Getenv(EnvInteractive) == "1" {
		addInteractiveTools(s)
	}

	if os.Getenv(EnvBadTool) == "1" {
		// The SDK refuses to register an invalid tool, so inject it into the
		// tools/list result instead.
		s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				res, err := next(ctx, method, req)
				if lt, ok := res.(*mcp.ListToolsResult); ok && err == nil {
					lt.Tools = append(lt.Tools, &mcp.Tool{Name: "bad", InputSchema: map[string]any{"type": "string"}})
				}
				return res, err
			}
		})
	}
	return s.Run(context.Background(), &mcp.StdioTransport{})
}

// rootsChanged counts notifications/roots/list_changed received.
var rootsChanged atomic.Int32

// loops counts executions of askloop and askurl.
var loops atomic.Int32

func textResult(format string, args ...any) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}}}
}

// addInteractiveTools adds tools that exercise server-to-client traffic.
func addInteractiveTools(s *mcp.Server) {
	obj := map[string]any{"type": "object"}
	add := func(name string, h mcp.ToolHandler) { s.AddTool(&mcp.Tool{Name: name, InputSchema: obj}, h) }

	// ask: elicits a name from the client.
	add("ask", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
			Message: "What is your name?",
			RequestedSchema: map[string]any{"type": "object",
				"properties": map[string]any{"name": map[string]any{"type": "string"}}},
		})
		if err != nil {
			return nil, err
		}
		return textResult("%s %v", res.Action, res.Content["name"]), nil
	})
	// sample: asks the client's model for a completion.
	add("sample", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := req.Session.CreateMessage(ctx, &mcp.CreateMessageParams{
			MaxTokens: 10,
			Messages:  []*mcp.SamplingMessage{{Role: "user", Content: &mcp.TextContent{Text: "hi"}}},
		})
		if err != nil {
			return nil, err
		}
		return textResult("%s", res.Content.(*mcp.TextContent).Text), nil
	})
	// roots: lists the client's roots.
	add("roots", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := req.Session.ListRoots(ctx, nil)
		if err != nil {
			return nil, err
		}
		var uris []string
		for _, r := range res.Roots {
			uris = append(uris, r.URI)
		}
		return textResult("%s", strings.Join(uris, ",")), nil
	})
	// rootscount: reports how many roots/list_changed notifications arrived.
	add("rootscount", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return textResult("%d", rootsChanged.Load()), nil
	})
	// progress: sends two progress notifications and a log message.
	add("progress", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if tok := req.Params.GetProgressToken(); tok != nil {
			for i := 1; i <= 2; i++ {
				req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: tok, Progress: float64(i), Total: 2})
			}
		}
		req.Session.Log(ctx, &mcp.LoggingMessageParams{Level: "info", Data: "working"})
		return textResult("done"), nil
	})
	// addtool: adds a tool at run time (the SDK sends tools/list_changed).
	add("addtool", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		s.AddTool(&mcp.Tool{Name: "added", InputSchema: obj},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return textResult("added called"), nil
			})
		return textResult("ok"), nil
	})
	// sleep: waits until cancelled (or 10 s), for deadline tests.
	add("sleep", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return textResult("slept"), nil
		}
	})
	// ask2: elicits a name and an age; safe to repeat (cancel and replay).
	s.AddTool(&mcp.Tool{Name: "ask2", InputSchema: obj, Annotations: &mcp.ToolAnnotations{IdempotentHint: true}},
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var answers []any
			for _, q := range []string{"name", "age"} {
				res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
					Message: "What is your " + q + "?",
					RequestedSchema: map[string]any{"type": "object",
						"properties": map[string]any{q: map[string]any{"type": "string"}}},
				})
				if err != nil {
					return nil, err
				}
				answers = append(answers, res.Content[q])
			}
			return textResult("%v %v", answers[0], answers[1]), nil
		})
	// askloop: asks a different question on every execution.
	add("askloop", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		n := loops.Add(1)
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
			Message:         fmt.Sprintf("Question %d?", n),
			RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		})
		if err != nil {
			return nil, err
		}
		return textResult("%s", res.Action), nil
	})
	// askurl: a URL-mode elicitation.
	add("askurl", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
			Mode: "url", Message: "Please sign in.", URL: "https://auth.example/login", ElicitationID: fmt.Sprint(loops.Add(1)),
		})
		if err != nil {
			return nil, err
		}
		return textResult("%s", res.Action), nil
	})
	// exit: ends the process shortly after answering.
	add("exit", func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		time.AfterFunc(100*time.Millisecond, func() { os.Exit(0) })
		return textResult("bye"), nil
	})
	// touch: reports an update of the test resource to subscribers.
	add("touch", func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		s.ResourceUpdated(ctx, &mcp.ResourceUpdatedNotificationParams{URI: "file:///etc/test.conf"})
		return textResult("ok"), nil
	})
}
