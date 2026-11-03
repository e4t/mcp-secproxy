// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

func TestMain(m *testing.M) {
	testbackend.MaybeRun()
	os.Exit(m.Run())
}

var bothVersions = []string{config.ProtocolVersion20260728, config.ProtocolVersion20251125}

// testBackend returns the configuration of a test back end (this test
// binary) with the given test-back-end settings.
func testBackend(name string, settings map[string]string) *config.Backend {
	return &config.Backend{
		Name:   name,
		Expose: config.Expose{Path: true},
		Process: config.Process{
			Type:           "stdio",
			Command:        os.Args[0],
			Env:            testbackend.Env(settings),
			TerminateAfter: 2 * time.Second,
			Stderr:         config.StderrDiscard,
		},
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// eventRecorder is an inspector that records back-end events and catalogs.
type eventRecorder struct {
	inspect.PassThrough
	mu       sync.Mutex
	events   []string // "backend:kind"
	catalogs []string // "backend:version"
}

func (r *eventRecorder) OnBackendEvent(_ context.Context, backend string, e inspect.BackendEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, backend+":"+e.Kind.String())
}

func (r *eventRecorder) OnCatalog(_ context.Context, backend string, c *inspect.Catalog) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.catalogs = append(r.catalogs, backend+":"+c.ProtocolVersion)
}

func (r *eventRecorder) has(list *[]string, s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(*list, s)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func callText(t *testing.T, inst *Instance, tool string) string {
	t.Helper()
	res, err := inst.Session().CallTool(context.Background(), &mcp.CallToolParams{Name: tool})
	if err != nil {
		t.Fatalf("calling %s: %v", tool, err)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func TestOpenCallClose(t *testing.T) {
	rec := &eventRecorder{}
	b := New(testBackend("fs", nil), Options{Logger: quietLogger(), Events: func(e inspect.BackendEvent) {
		rec.OnBackendEvent(context.Background(), "fs", e)
	}})
	for _, v := range bothVersions {
		inst, err := b.Open(context.Background(), OpenOptions{ProtocolVersion: v})
		if err != nil {
			t.Fatalf("Open(%s): %v", v, err)
		}
		if inst.ProtocolVersion() != v {
			t.Errorf("negotiated %q, want %q", inst.ProtocolVersion(), v)
		}
		if got := callText(t, inst, "tool0"); got != "tool0 called" {
			t.Errorf("tool0 returned %q", got)
		}
		if err := inst.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		select {
		case <-inst.Done():
		default:
			t.Error("Done not closed after Close")
		}
		inst.Close() // repeated Close is harmless
	}
	waitFor(t, "exit event", func() bool { return rec.has(&rec.events, "fs:instance-exited") })
	if !rec.has(&rec.events, "fs:instance-started") {
		t.Errorf("events = %v", rec.events)
	}
}

func TestEnvironmentNotInherited(t *testing.T) {
	t.Setenv("SECPROXY_TEST_SECRET", "leak")
	b := New(testBackend("fs", map[string]string{testbackend.EnvName: "envtest"}), Options{Logger: quietLogger()})
	inst, err := b.Open(context.Background(), OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	env := strings.Split(callText(t, inst, "env"), "\n")
	if slices.ContainsFunc(env, func(s string) bool { return strings.HasPrefix(s, "SECPROXY_TEST_SECRET=") }) {
		t.Error("parent environment leaked into the back end")
	}
	if !slices.Contains(env, testbackend.EnvName+"=envtest") {
		t.Errorf("configured variable missing; environment: %v", env)
	}
}

func TestStderrLogged(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	cfg := testBackend("fs", map[string]string{testbackend.EnvStderr: "hello from stderr"})
	cfg.Process.Stderr = config.StderrLog
	inst, err := New(cfg, Options{Logger: logger}).Open(context.Background(), OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inst.Close()
	waitFor(t, "stderr line", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(buf.String(), "hello from stderr") && strings.Contains(buf.String(), "backend=fs")
	})
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestLineLoggerSplitsLongLines(t *testing.T) {
	var buf bytes.Buffer
	l := &lineLogger{logger: slog.New(slog.NewTextHandler(&buf, nil)), backend: "x"}
	l.Write([]byte("partial"))
	l.Write([]byte(" line\nnext\r\n"))
	l.Write([]byte(strings.Repeat("a", maxStderrLine+10)))
	out := buf.String()
	if !strings.Contains(out, `line="partial line"`) || !strings.Contains(out, "line=next") {
		t.Errorf("unexpected output:\n%s", out)
	}
	if strings.Count(out, "back-end stderr") != 3 {
		t.Errorf("want 3 log lines (two plus one split long line), got:\n%s", out)
	}
}

func TestProcessExitClosesDone(t *testing.T) {
	b := New(testBackend("fs", map[string]string{testbackend.EnvExitAfter: "200ms"}), Options{Logger: quietLogger()})
	inst, err := b.Open(context.Background(), OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inst.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("Done not closed after the process exited")
	}
}

func TestProbeVersions(t *testing.T) {
	for _, tc := range []struct {
		server  string
		allowed []string
		want    []string
	}{
		{"2026-07-28,2025-11-25", bothVersions, bothVersions},
		{"2025-11-25", bothVersions, []string{config.ProtocolVersion20251125}},
		{"2026-07-28", bothVersions, []string{config.ProtocolVersion20260728}},
		{"2026-07-28,2025-11-25", []string{config.ProtocolVersion20251125}, []string{config.ProtocolVersion20251125}},
		{"2026-07-28", []string{config.ProtocolVersion20251125}, nil},
	} {
		t.Run(tc.server+"/"+strings.Join(tc.allowed, ","), func(t *testing.T) {
			b := New(testBackend("fs", map[string]string{testbackend.EnvVersions: tc.server}), Options{Logger: quietLogger()})
			res, err := b.Probe(context.Background(), tc.allowed)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("Probe succeeded with %v, want error", res.Supported)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(res.Supported, tc.want) {
				t.Errorf("Supported = %v, want %v", res.Supported, tc.want)
			}
			for _, v := range tc.want {
				c := res.Catalogs[v]
				if c == nil || c.ProtocolVersion != v {
					t.Fatalf("catalog for %s: %+v", v, c)
				}
				if len(c.Tools) != 3 || len(c.Prompts) != 1 || len(c.Resources) != 1 {
					t.Errorf("%s: %d tools, %d prompts, %d resources; want 3, 1, 1", v, len(c.Tools), len(c.Prompts), len(c.Resources))
				}
				if c.Instructions != "Use `tool0` first." || c.ServerInfo.Name != "testbackend" {
					t.Errorf("%s: instructions %q, server %+v", v, c.Instructions, c.ServerInfo)
				}
			}
			if res.ServerName() != "testbackend" {
				t.Errorf("ServerName = %q", res.ServerName())
			}
		})
	}
}

func TestProbeInvalidToolAndTasks(t *testing.T) {
	b := New(testBackend("fs", map[string]string{testbackend.EnvBadTool: "1", testbackend.EnvTasks: "1"}), Options{Logger: quietLogger()})
	res, err := b.Probe(context.Background(), []string{config.ProtocolVersion20251125})
	if err != nil {
		t.Fatal(err)
	}
	c := res.Catalogs[config.ProtocolVersion20251125]
	if _, ok := c.InvalidTools["bad"]; !ok {
		t.Errorf("invalid tool not detected: %v", c.InvalidTools)
	}
	if slices.ContainsFunc(c.Tools, func(t *mcp.Tool) bool { return t.Name == "bad" }) {
		t.Error("invalid tool kept in the catalog")
	}
	if _, ok := c.Capabilities.Extensions[tasksExtension]; ok {
		t.Error("tasks extension not removed (D46)")
	}
	ic := c.Inspect("fs")
	if ic.Backend != "fs" || len(ic.Tools) != len(c.Tools) || !bytes.Contains(ic.Tools[0], []byte(`"name"`)) {
		t.Errorf("inspect catalog: %+v", ic)
	}
}

func TestProbeFailure(t *testing.T) {
	b := New(testBackend("fs", map[string]string{testbackend.EnvFail: "1"}), Options{Logger: quietLogger()})
	if _, err := b.Probe(context.Background(), bothVersions); err == nil {
		t.Error("probe of a failing back end succeeded")
	}
}

// countingLauncher counts started processes and can make them fail.
type countingLauncher struct {
	starts atomic.Int32
	fail   atomic.Bool
}

func (l *countingLauncher) Command(ctx context.Context, name string, p config.Process) (*exec.Cmd, error) {
	l.starts.Add(1)
	cmd, err := ExecLauncher{}.Command(ctx, name, p)
	if err == nil && l.fail.Load() {
		cmd.Env = append(cmd.Env, testbackend.EnvFail+"=1")
	}
	return cmd, err
}

func TestCacheNamespaces(t *testing.T) {
	rec := &eventRecorder{}
	backends := []*config.Backend{
		testBackend("a", map[string]string{testbackend.EnvName: "alpha"}),
		testBackend("b", map[string]string{testbackend.EnvName: "alpha"}),    // collides with a
		testBackend("c", map[string]string{testbackend.EnvName: "bad.name"}), // invalid
		testBackend("d", map[string]string{testbackend.EnvName: "alpha"}),
	}
	backends[3].Namespace = "delta" // explicit namespace wins
	c := NewCache(backends, CacheOptions{Allowed: bothVersions, Inspector: rec, Logger: quietLogger()})
	c.ProbeAll(context.Background())

	want := map[string]string{"a": "alpha", "b": "", "c": "", "d": "delta"}
	for name, ns := range want {
		e := c.Get(name)
		if e.Namespace != ns || e.Available() != (ns != "") {
			t.Errorf("%s: namespace %q, available %v; want %q", name, e.Namespace, e.Available(), ns)
		}
	}
	for _, ev := range []string{"b:probe-failed", "c:probe-failed"} {
		if !rec.has(&rec.events, ev) {
			t.Errorf("missing event %s in %v", ev, rec.events)
		}
	}
	if !rec.has(&rec.catalogs, "a:"+config.ProtocolVersion20260728) || !rec.has(&rec.catalogs, "a:"+config.ProtocolVersion20251125) {
		t.Errorf("catalogs = %v", rec.catalogs)
	}
	if got := len(c.Entries()); got != 4 {
		t.Errorf("Entries() returned %d entries", got)
	}
}

func TestCacheInvalidateDebounced(t *testing.T) {
	l := &countingLauncher{}
	c := NewCache([]*config.Backend{testBackend("fs", nil)}, CacheOptions{
		Allowed: bothVersions, Launcher: l, Logger: quietLogger(), Debounce: 100 * time.Millisecond,
	})
	c.Start(context.Background())
	c.ProbeAll(context.Background())
	perProbe := l.starts.Load() // one process per probed version
	if perProbe != 2 {
		t.Fatalf("initial probe started %d processes, want 2", perProbe)
	}
	first := c.Get("fs").Updated
	for i := 0; i < 5; i++ {
		c.Invalidate("fs", "tools/list_changed")
	}
	waitFor(t, "re-probe", func() bool { return c.Get("fs").Updated.After(first) })
	time.Sleep(300 * time.Millisecond) // no further probes may follow
	if got := l.starts.Load(); got != 2*perProbe {
		t.Errorf("started %d processes, want %d (one debounced re-probe)", got, 2*perProbe)
	}
}

func TestCacheKeepsStaleEntry(t *testing.T) {
	l := &countingLauncher{}
	rec := &eventRecorder{}
	c := NewCache([]*config.Backend{testBackend("fs", nil)}, CacheOptions{
		Allowed: bothVersions, Launcher: l, Inspector: rec, Logger: quietLogger(), Debounce: 10 * time.Millisecond,
	})
	c.Start(context.Background())
	c.ProbeAll(context.Background())
	if !c.Get("fs").Available() {
		t.Fatal("back end not available after the initial probe")
	}
	l.fail.Store(true)
	c.Invalidate("fs", "test")
	waitFor(t, "failed re-probe", func() bool { return c.Get("fs").Err != nil })
	e := c.Get("fs")
	if !e.Stale || !e.Available() || e.Catalog(config.ProtocolVersion20251125) == nil {
		t.Errorf("entry after failed re-probe: stale %v, available %v", e.Stale, e.Available())
	}
	if !rec.has(&rec.events, "fs:probe-failed") {
		t.Errorf("events = %v", rec.events)
	}
}

func TestCacheTTL(t *testing.T) {
	l := &countingLauncher{}
	cfg := testBackend("fs", nil)
	cfg.CacheTTL = 200 * time.Millisecond
	c := NewCache([]*config.Backend{cfg}, CacheOptions{
		Allowed: []string{config.ProtocolVersion20251125}, Launcher: l, Logger: quietLogger(), Debounce: 10 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.Start(ctx)
	c.ProbeAll(ctx)
	waitFor(t, "TTL re-probe", func() bool { return l.starts.Load() >= 2 })
}
