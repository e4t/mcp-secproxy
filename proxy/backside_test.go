// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

// interactiveClient is an SDK client with handlers for server-to-client
// traffic, plus what they observed.
type interactiveClient struct {
	client      *mcp.Client
	elicited    atomic.Int32
	toolsChange chan struct{}
	updated     chan string
	mu          sync.Mutex
	progress    []float64
	logs        []string
}

func newInteractiveClient() *interactiveClient {
	ic := &interactiveClient{toolsChange: make(chan struct{}, 10), updated: make(chan string, 10)}
	ic.client = mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			ic.elicited.Add(1)
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "Alice"}}, nil
		},
		CreateMessageHandler: func(context.Context, *mcp.CreateMessageRequest) (*mcp.CreateMessageResult, error) {
			return &mcp.CreateMessageResult{Role: "assistant", Model: "test", Content: &mcp.TextContent{Text: "model says hi"}}, nil
		},
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { ic.toolsChange <- struct{}{} },
		ResourceUpdatedHandler: func(_ context.Context, r *mcp.ResourceUpdatedNotificationRequest) {
			ic.updated <- r.Params.URI
		},
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			ic.mu.Lock()
			defer ic.mu.Unlock()
			ic.progress = append(ic.progress, r.Params.Progress)
		},
		LoggingMessageHandler: func(_ context.Context, r *mcp.LoggingMessageRequest) {
			ic.mu.Lock()
			defer ic.mu.Unlock()
			ic.logs = append(ic.logs, r.Params.Data.(string))
		},
	})
	ic.client.AddRoots(&mcp.Root{URI: "file:///work"})
	return ic
}

// interactiveInit announces the capabilities of interactiveClient, as the
// front end would see them in the client's initialize request.
func interactiveInit() *mcp.InitializeParams {
	p := initParams()
	p.Capabilities = &mcp.ClientCapabilities{
		Sampling:    &mcp.SamplingCapabilities{},
		Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}},
		RootsV2:     &mcp.RootCapabilities{ListChanged: true},
	}
	return p
}

func connectInteractive(t *testing.T, rec *recorder) (*Session, *mcp.ClientSession, *interactiveClient) {
	t.Helper()
	ic := newInteractiveClient()
	route := newTestRoute(t, rec, map[string]string{testbackend.EnvInteractive: "1"})
	s, cs := connectClient(t, route, ic.client, interactiveInit())
	return s, cs, ic
}

func call(t *testing.T, cs *mcp.ClientSession, tool string) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool})
	if err != nil {
		t.Fatalf("calling %s: %v", tool, err)
	}
	return text(t, res)
}

func TestServerToClientRequests(t *testing.T) {
	rec := &recorder{}
	_, cs, _ := connectInteractive(t, rec)
	if got := call(t, cs, "ask"); got != "accept Alice" {
		t.Errorf("ask = %q", got)
	}
	if got := call(t, cs, "sample"); got != "model says hi" {
		t.Errorf("sample = %q", got)
	}
	if got := call(t, cs, "roots"); got != "file:///work" {
		t.Errorf("roots = %q (the placeholder root must not leak)", got)
	}
	for _, want := range []string{
		"server-to-client request elicitation/create",
		"client-to-server response elicitation/create",
		"server-to-client request sampling/createMessage",
		"server-to-client request roots/list",
	} {
		if !rec.seen(want) {
			t.Errorf("inspector did not see %q", want)
		}
	}
}

func TestServerToClientDenied(t *testing.T) {
	rec := &recorder{inspect: func(m *inspect.Message) (inspect.Verdict, error) {
		if m.Method == "elicitation/create" && m.Kind == inspect.Request {
			return inspect.DenyWith("no elicitation"), nil
		}
		return inspect.Allowed, nil
	}}
	_, cs, ic := connectInteractive(t, rec)
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "ask"})
	if err == nil && !res.IsError {
		t.Errorf("ask succeeded although elicitation was denied: %+v", res)
	}
	if ic.elicited.Load() != 0 {
		t.Error("the client's elicitation handler was called despite the denial")
	}
}

func TestRootsListChanged(t *testing.T) {
	_, cs, ic := connectInteractive(t, &recorder{})
	for want := 1; want <= 2; want++ {
		ic.client.AddRoots(&mcp.Root{URI: "file:///more" + strings.Repeat("x", want)})
		waitFor(t, "roots/list_changed at the back end", func() bool { return call(t, cs, "rootscount") == string(rune('0'+want)) })
	}
}

func TestProgressAndLogging(t *testing.T) {
	_, cs, ic := connectInteractive(t, &recorder{})
	ctx := context.Background()
	if err := cs.SetLoggingLevel(ctx, &mcp.SetLoggingLevelParams{Level: "debug"}); err != nil {
		t.Fatal(err)
	}
	params := &mcp.CallToolParams{Name: "progress"}
	params.SetProgressToken("p1")
	if _, err := cs.CallTool(ctx, params); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "progress and log", func() bool {
		ic.mu.Lock()
		defer ic.mu.Unlock()
		return len(ic.progress) == 2 && len(ic.logs) == 1
	})
}

func TestListChangedResync(t *testing.T) {
	_, cs, ic := connectInteractive(t, &recorder{})
	call(t, cs, "addtool")
	select {
	case <-ic.toolsChange:
	case <-waitTimeout():
		t.Fatal("no tools/list_changed reached the client")
	}
	if got := call(t, cs, "added"); got != "added called" {
		t.Errorf("added = %q", got)
	}
}

func TestResourceUpdated(t *testing.T) {
	_, cs, ic := connectInteractive(t, &recorder{})
	if err := cs.Subscribe(context.Background(), &mcp.SubscribeParams{URI: "file:///etc/test.conf"}); err != nil {
		t.Fatal(err)
	}
	call(t, cs, "touch")
	select {
	case uri := <-ic.updated:
		if uri != "file:///etc/test.conf" {
			t.Errorf("updated URI %q", uri)
		}
	case <-waitTimeout():
		t.Fatal("no resources/updated reached the client")
	}
}
