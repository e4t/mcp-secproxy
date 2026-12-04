// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

func callText(t *testing.T, cs *mcp.ClientSession, tool string) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool})
	if err != nil {
		t.Fatalf("calling %s: %v", tool, err)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func TestOldClientEndToEnd(t *testing.T) {
	e := newEnv(t, envOptions{})
	cs, _ := e.connect(v2025, nil)
	if got := cs.InitializeResult().ProtocolVersion; got != v2025 {
		t.Errorf("negotiated %q", got)
	}
	if got := callText(t, cs, "tool0"); got != "tool0 called" {
		t.Errorf("tool0 = %q", got)
	}
	if res, err := cs.ListTools(context.Background(), nil); err != nil || len(res.Tools) != 3 {
		t.Errorf("ListTools: %v", err)
	}
	cs.Close() // DELETE ends the session
	waitFor(t, "session close after DELETE", func() bool { return e.rec.closeCount() == 1 })
}

func TestNewClientEndToEnd(t *testing.T) {
	e := newEnv(t, envOptions{preferred: v2026})
	cs, _ := e.connect(v2026, nil)
	if got := cs.InitializeResult().ProtocolVersion; got != v2026 {
		t.Errorf("negotiated %q", got)
	}
	if got := callText(t, cs, "tool0"); got != "tool0 called" {
		t.Errorf("tool0 = %q", got)
	}
}

func TestUnauthorizedAndMetadata(t *testing.T) {
	e := newEnv(t, envOptions{})
	hc, _ := e.httpClient("")
	resp, err := hc.Post(e.url, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	const metadataURL = "https://proxy.test/.well-known/oauth-protected-resource/mcp/fs"
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `resource_metadata="`+metadataURL+`"`) {
		t.Errorf("status %d, WWW-Authenticate %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	resp, err = hc.Get(e.base + "/.well-known/oauth-protected-resource/mcp/fs")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	if m["resource"] != resource {
		t.Errorf("metadata %v", m)
	}
	if as, _ := m["authorization_servers"].([]any); len(as) != 1 || as[0] != e.issuer.URL() {
		t.Errorf("authorization_servers %v", m["authorization_servers"])
	}

	resp, err = hc.Get(e.base + "/no/such/path")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: status %d", resp.StatusCode)
	}
}

func TestRequestsBeforeInitialize(t *testing.T) {
	// D19: without a session only initialize is accepted (400 otherwise).
	e := newEnv(t, envOptions{})
	hc, _ := e.httpClient(e.token(nil))
	for _, tc := range []struct {
		method, body string
	}{
		{http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tool0"}}`},
		{http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{http.MethodPost, `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
		{http.MethodGet, ``},
		{http.MethodDelete, ``},
	} {
		req, _ := http.NewRequest(tc.method, e.url, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", v2025)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s %s: status %d, want 400", tc.method, tc.body, resp.StatusCode)
		}
	}
}

func rpcCode(err error) int64 {
	var je *jsonrpc.Error
	if errors.As(err, &je) {
		return je.Code
	}
	return 0
}

func TestStreamDeadline(t *testing.T) {
	// A pending request is cut shortly before its token expires, with a
	// final -31003 error (§6.1, D32).
	for _, version := range []string{v2025, v2026} {
		t.Run(version, func(t *testing.T) {
			e := newEnv(t, envOptions{
				settings:    map[string]string{testbackend.EnvInteractive: "1"},
				preferred:   version,
				closeMargin: time.Second,
			})
			cs, b := e.connect(version, nil)
			b.token.Store(e.token(func(c map[string]any) { c["exp"] = time.Now().Add(2500 * time.Millisecond).Unix() }))
			start := time.Now()
			_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "sleep"})
			if rpcCode(err) != inspect.CodeAuthorizationExpired || !strings.Contains(err.Error(), "authorization token") {
				t.Fatalf("err = %v, want code %d", err, inspect.CodeAuthorizationExpired)
			}
			if d := time.Since(start); d > 2500*time.Millisecond {
				t.Errorf("cut after %v, after the token expired", d)
			}
		})
	}
}

func TestCredentialUpdateDenied(t *testing.T) {
	e := newEnv(t, envOptions{})
	e.rec.cred = func(u inspect.CredentialUpdate) (inspect.Verdict, error) {
		if len(u.ScopesRemoved) > 0 {
			return inspect.DenyWith("scope reduction not allowed"), nil
		}
		return inspect.Allowed, nil
	}
	cs, b := e.connect(v2025, nil)
	b.token.Store(e.token(func(c map[string]any) { c["scope"] = "mcp" })) // files:read removed
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tool0"}); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("err = %v, want 403 Forbidden", err)
	}
	// Deny rejects the request only; the session stays open on the proxy
	// (the SDK client itself gives up after a 403).
	time.Sleep(200 * time.Millisecond)
	if e.rec.closeCount() != 0 {
		t.Error("session closed after a denied credential update")
	}
}

func TestUnavailableBackend(t *testing.T) {
	e := newEnv(t, envOptions{settings: map[string]string{testbackend.EnvFail: "1"}})
	hc, _ := e.httpClient(e.token(nil))
	req, _ := http.NewRequest(http.MethodPost, e.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503", resp.StatusCode)
	}
}

func TestShutdownClosesSessions(t *testing.T) {
	e := newEnv(t, envOptions{})
	cs, _ := e.connect(v2025, nil)
	callText(t, cs, "tool0")
	// Cleanup cancels Run; check here by running the shutdown explicitly.
	e.srv.closeAll(errors.New("test shutdown"))
	waitFor(t, "session close at shutdown", func() bool { return e.rec.closeCount() == 1 })
}

func TestAggregateEndToEnd(t *testing.T) {
	e := newEnv(t, envOptions{aggregate: true})
	aggURL := e.base + "/mcp/all"
	cs, _ := e.connectTo(aggURL, e.tokenFor(aggResource, nil), v2025, nil)
	if got := cs.InitializeResult().ServerInfo.Name; got != "all" {
		t.Errorf("serverInfo.name = %q", got)
	}

	// The aggregate is its own protected resource (D20).
	hc, _ := e.httpClient(e.token(nil)) // token for /mcp/fs
	resp, err := hc.Post(aggURL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("token of another route: status %d", resp.StatusCode)
	}
	resp, err = hc.Get(e.base + "/.well-known/oauth-protected-resource/mcp/all")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	resp.Body.Close()
	if m["resource"] != aggResource {
		t.Errorf("metadata %v", m)
	}
	// Members without expose.path have no endpoint of their own.
	resp, err = hc.Get(e.base + "/mcp/git")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("/mcp/git: status %d", resp.StatusCode)
	}

	cs.Close()
	waitFor(t, "session close after DELETE", func() bool { return e.rec.closeCount() == 1 })
}

// TestAggregateMixedVersions runs both client generations against an
// aggregate of a dual-version, a new-only and an old-only member, with
// either version preferred (D42, D45).
func TestAggregateMixedVersions(t *testing.T) {
	for _, tc := range []struct {
		preferred, client, negotiated string
	}{
		{v2025, v2025, v2025},
		{v2025, v2026, v2025}, // steered to a session (D45)
		{v2026, v2026, v2026}, // stateless; old member spoken to in 2025-11-25
		{v2026, v2025, v2025}, // session; new member inside it
	} {
		t.Run("preferred "+tc.preferred+" client "+tc.client, func(t *testing.T) {
			e := newEnv(t, envOptions{aggregate: true, preferred: tc.preferred})
			cs, _ := e.connectTo(e.base+"/mcp/all", e.tokenFor(aggResource, nil), tc.client, nil)
			if got := cs.InitializeResult().ProtocolVersion; got != tc.negotiated {
				t.Errorf("negotiated %q, want %q", got, tc.negotiated)
			}
			if got := cs.InitializeResult().Instructions; !strings.Contains(got, "## git (testbackend 1.0.0)") {
				t.Errorf("instructions = %q", got)
			}
			res, err := cs.ListTools(context.Background(), nil)
			if err != nil || len(res.Tools) != 9 {
				t.Fatalf("ListTools: %v", err)
			}
			for _, tool := range []string{"fs.tool0", "git.tool1", "old.tool0"} {
				if got, want := callText(t, cs, tool), tool[strings.Index(tool, ".")+1:]+" called"; got != want {
					t.Errorf("%s = %q", tool, got)
				}
			}
			if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "file:///etc/test.conf"}); err != nil {
				t.Errorf("resources/read: %v", err)
			}
		})
	}
}

// discover sends a raw server/discover request with 2026-07-28, as a client
// that only speaks that version does, and returns the JSON-RPC response.
func discover(t *testing.T, hc *http.Client, url string) map[string]any {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{` +
		`"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientInfo":{"name":"e2e-client","version":"1.0"},` +
		`"io.modelcontextprotocol/clientCapabilities":{}}}}`
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", v2026)
	req.Header.Set("Mcp-Method", "server/discover")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	// The response may come as JSON or as one SSE event.
	if i := strings.Index(string(data), "{"); i >= 0 {
		data = data[i:]
	}
	if i := strings.LastIndex(string(data), "}"); i >= 0 {
		data = data[:i+1]
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("discover response %q: %v", data, err)
	}
	return m
}

func TestInsistDetection(t *testing.T) {
	e := newEnv(t, envOptions{}) // fs speaks both versions; 2025-11-25 preferred
	hc, _ := e.httpClient(e.token(nil))

	// A client that only speaks 2026-07-28 is rejected at first ...
	m := discover(t, hc, e.url)
	if errObj, _ := m["error"].(map[string]any); errObj == nil || errObj["code"] != float64(mcp.CodeUnsupportedProtocolVersion) {
		t.Fatalf("first discover: %v, want an unsupported-version error", m)
	}
	// ... and recognised as insisting when it retries (D45).
	m = discover(t, hc, e.url)
	res, _ := m["result"].(map[string]any)
	if res == nil || !slices.Contains(res["supportedVersions"].([]any), any(v2026)) {
		t.Fatalf("retry not served with 2026-07-28: %v", m)
	}
	// From then on the client (identity + clientInfo.name) is offered it.
	cs, _ := e.connect(v2026, nil)
	if got := cs.InitializeResult().ProtocolVersion; got != v2026 {
		t.Errorf("insisting client negotiated %q", got)
	}
	if got := callText(t, cs, "tool0"); got != "tool0 called" {
		t.Errorf("tool0 = %q", got)
	}
}

func TestDualClientFallsBack(t *testing.T) {
	// A client that speaks both versions falls back to 2025-11-25 and is not
	// treated as insisting on its next connection.
	e := newEnv(t, envOptions{})
	for range 2 {
		cs, _ := e.connect(v2026, nil)
		if got := cs.InitializeResult().ProtocolVersion; got != v2025 {
			t.Fatalf("dual client negotiated %q, want the preferred %q", got, v2025)
		}
		cs.Close()
	}
}

func TestSessionlessOldClient(t *testing.T) {
	// An aggregate whose only member speaks 2026-07-28 serves old clients
	// without a session (D62, §4.8.4).
	e := newEnv(t, envOptions{aggregate: true, aggMembers: []string{"git"}})
	cs, _ := e.connectTo(e.base+"/mcp/all", e.tokenFor(aggResource, nil), v2025, nil)
	init := cs.InitializeResult()
	if init.ProtocolVersion != v2025 || cs.ID() != "" {
		t.Errorf("negotiated %q, session %q; want 2025-11-25 without a session", init.ProtocolVersion, cs.ID())
	}
	if init.Capabilities.Tools == nil || init.Capabilities.Tools.ListChanged {
		t.Errorf("tools capability %+v: listChanged must not be announced without a session", init.Capabilities.Tools)
	}
	if got := callText(t, cs, "git.tool1"); got != "tool1 called" {
		t.Errorf("git.tool1 = %q", got)
	}
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil || len(res.Tools) != 3 {
		t.Errorf("ListTools: %v", err)
	}
}

// TestRebuildKeepsSessions: rebuilding the routing table — on SIGHUP, or on
// every catalog update (list_changed, cache_ttl) — must not lose the
// sessions held by the SDK's HTTP handler.
func TestRebuildKeepsSessions(t *testing.T) {
	e := newEnv(t, envOptions{aggregate: true})
	cs, _ := e.connect(v2025, nil)
	agg, _ := e.connectTo(e.base+"/mcp/all", e.tokenFor(aggResource, nil), v2025, nil)

	if err := e.srv.Reload(e.srv.config()); err != nil {
		t.Fatal(err)
	}
	e.srv.rebuild() // as on a cache update
	if got := callText(t, cs, "tool0"); got != "tool0 called" {
		t.Errorf("route session after rebuild: %q", got)
	}
	if got := callText(t, agg, "fs.tool1"); got != "tool1 called" {
		t.Errorf("aggregate session after rebuild: %q", got)
	}
}
