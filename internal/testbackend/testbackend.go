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
	opts := &mcp.ServerOptions{
		Instructions: "Use `tool0` first.",
		HasTools:     true,
		HasPrompts:   true,
		HasResources: true,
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
	for i := 0; i < n; i++ {
		tool := fmt.Sprintf("tool%d", i)
		s.AddTool(&mcp.Tool{
			Name:        tool,
			Description: "Test tool " + tool,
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
