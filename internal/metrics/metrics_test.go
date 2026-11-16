// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package metrics

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
)

func TestTextFormat(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("x_total", "Some\nhelp.", "a", "b")
	c.Inc("2", `q"\`)
	c.Add(2.5, "1", "v")
	c.Add(-1, "1", "v") // ignored
	g := r.NewGauge("y", "A gauge.")
	g.Set(3)
	g.Dec()
	r.NewGaugeFunc("z", "A function.", func() float64 { return 7 })
	var b strings.Builder
	r.Write(&b)
	want := `# HELP x_total Some\nhelp.
# TYPE x_total counter
x_total{a="1",b="v"} 2.5
x_total{a="2",b="q\"\\"} 1
# HELP y A gauge.
# TYPE y gauge
y 2
# HELP z A function.
# TYPE z gauge
z 7
`
	if b.String() != want {
		t.Errorf("output =\n%s\nwant\n%s", b.String(), want)
	}
}

type fakeSession struct{ route, version string }

func (f *fakeSession) ID() string                             { return "s" }
func (f *fakeSession) Route() string                          { return f.route }
func (f *fakeSession) Auth() *authz.Info                      { return nil }
func (f *fakeSession) ClientInfo() (string, string)           { return "", "" }
func (f *fakeSession) ProtocolVersion() string                { return f.version }
func (f *fakeSession) Values() *sync.Map                      { return &sync.Map{} }
func (f *fakeSession) VisibleCatalog(string) *inspect.Catalog { return nil }
func (f *fakeSession) Terminate(error)                        {}

type denyCalls struct{ inspect.PassThrough }

func (denyCalls) Inspect(_ context.Context, _ inspect.SessionContext, m *inspect.Message) (inspect.Verdict, error) {
	if m.Method == "tools/call" {
		return inspect.DenyWith("no"), nil
	}
	return inspect.Allowed, nil
}

func TestObserver(t *testing.T) {
	p := NewProxy("1.2.3")
	ins := p.Inspector(denyCalls{}, func(err error) string { return err.Error() })
	ctx := context.Background()
	s := &fakeSession{route: "all", version: "2025-11-25"}
	ins.OnSessionOpen(ctx, s)
	ins.Inspect(ctx, s, &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Request, Method: "tools/call", Backend: "fs"})
	ins.Inspect(ctx, s, &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Request, Method: "tools/list", Backend: "fs"})
	ins.Inspect(ctx, s, &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response, Method: "tools/list", Backend: "git", Synthetic: true})
	ins.Inspect(ctx, s, &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response, Method: "prompts/get", Backend: "git", Error: &inspect.RPCError{Code: -1}})
	ins.OnBackendEvent(ctx, "fs", inspect.BackendEvent{Kind: inspect.InstanceStarted})
	var b strings.Builder
	p.Registry.Write(&b)
	open := b.String()
	ins.OnSessionClose(ctx, s, errors.New("grace"))
	b.Reset()
	p.Registry.Write(&b)
	closed := b.String()

	for _, want := range []string{
		`mcp_secproxy_build_info{version="1.2.3"} 1`,
		`mcp_secproxy_sessions{route="all",protocol_version="2025-11-25"} 1`,
		`mcp_secproxy_requests_total{route="all",backend="fs",method="tools/call"} 1`,
		`mcp_secproxy_requests_total{route="all",backend="fs",method="tools/list"} 1`,
		`mcp_secproxy_inspector_verdicts_total{route="all",backend="fs",method="tools/call",action="deny"} 1`,
		`mcp_secproxy_synthetic_inspections_total{route="all"} 1`,
		`mcp_secproxy_error_responses_total{route="all",backend="git",method="prompts/get"} 1`,
		`mcp_secproxy_backend_events_total{backend="fs",event="instance-started"} 1`,
	} {
		if !strings.Contains(open, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	for _, want := range []string{
		`mcp_secproxy_sessions{route="all",protocol_version="2025-11-25"} 0`,
		`mcp_secproxy_sessions_closed_total{route="all",reason="grace"} 1`,
	} {
		if !strings.Contains(closed, want+"\n") {
			t.Errorf("missing after close: %s", want)
		}
	}
	if strings.Contains(open, `method="tools/list",action=`) {
		t.Error("synthetic or allowed message counted as a verdict")
	}
}
