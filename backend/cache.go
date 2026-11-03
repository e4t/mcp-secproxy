// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// Entry is the cached probe state of one back end. Entries are immutable;
// the cache replaces them atomically.
type Entry struct {
	Backend *Backend
	// Namespace is the effective namespace (D25): configured, or the server
	// name from the first successful probe. Empty if it could not be
	// determined; the back end is then not served.
	Namespace string
	// Result is the latest successful probe result, or nil.
	Result *ProbeResult
	// Err is the error of the latest probe, if it failed.
	Err error
	// Stale is set when the latest probe failed and Result stems from an
	// earlier one.
	Stale   bool
	Updated time.Time
}

// Available reports whether the back end can be served.
func (e *Entry) Available() bool {
	return e != nil && e.Result != nil && e.Namespace != ""
}

// Catalog returns the catalog for protocol version v, or nil.
func (e *Entry) Catalog(v string) *Catalog {
	if e == nil || e.Result == nil {
		return nil
	}
	return e.Result.Catalogs[v]
}

// CacheOptions configure a Cache.
type CacheOptions struct {
	// Allowed are the allowed protocol versions, newest first (D22).
	Allowed   []string
	Inspector inspect.Inspector
	Logger    *slog.Logger
	// Debounce delays re-probes so that a burst of invalidations causes one
	// probe. Default: 2 s.
	Debounce time.Duration
	// Launcher is passed to the back ends; nil means ExecLauncher.
	Launcher Launcher
	// Parallel bounds concurrent probes in ProbeAll. Default: 4.
	Parallel int
}

// Cache holds the probe results of all back ends (§4.8.2a). It re-probes a
// back end, debounced, after Invalidate — on */list_changed, an unexpected
// protocol version, or the back end's cache_ttl — and probes all back ends on
// ProbeAll (start-up, SIGHUP). While a re-probe runs, the previous entry is
// served; a failed re-probe keeps it, marked stale.
type Cache struct {
	opts CacheOptions
	ctx  context.Context

	mu      sync.Mutex
	entries map[string]*Entry // by back-end name
	state   map[string]*probeState
	order   []string // back-end names in configuration order
	subs    map[*func(*Entry)]struct{}
}

type probeState struct {
	pending bool // a debounced re-probe is scheduled
	probing bool
	dirty   bool // invalidated while probing
	ttl     *time.Timer
}

// NewCache creates a cache for the given back ends. Call Start before use.
func NewCache(backends []*config.Backend, opts CacheOptions) *Cache {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Inspector == nil {
		opts.Inspector = inspect.PassThrough{}
	}
	if opts.Debounce <= 0 {
		opts.Debounce = 2 * time.Second
	}
	if opts.Parallel <= 0 {
		opts.Parallel = 4
	}
	c := &Cache{opts: opts, ctx: context.Background(), entries: map[string]*Entry{}, state: map[string]*probeState{},
		subs: map[*func(*Entry)]struct{}{}}
	c.setBackends(backends)
	return c
}

func (c *Cache) setBackends(backends []*config.Backend) {
	c.order = nil
	for _, cfg := range backends {
		name := cfg.Name
		b := New(cfg, Options{
			Launcher: c.opts.Launcher,
			Logger:   c.opts.Logger.With("backend", name),
			Events: func(e inspect.BackendEvent) {
				c.opts.Inspector.OnBackendEvent(c.ctx, name, e)
			},
		})
		c.entries[name] = &Entry{Backend: b}
		c.state[name] = &probeState{}
		c.order = append(c.order, name)
	}
}

// OnUpdate registers fn to be called with every new entry after a probe or
// re-probe, e.g. to propagate catalog changes to clients. It returns a
// function that removes the registration.
func (c *Cache) OnUpdate(fn func(*Entry)) (remove func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := &fn
	c.subs[key] = struct{}{}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.subs, key)
	}
}

// Start sets the context for background re-probes; they stop when it is
// cancelled.
func (c *Cache) Start(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ctx = ctx
}

// Get returns the entry of the named back end, or nil.
func (c *Cache) Get(name string) *Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[name]
}

// Entries returns all entries in configuration order.
func (c *Cache) Entries() []*Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Entry, 0, len(c.order))
	for _, n := range c.order {
		out = append(out, c.entries[n])
	}
	return out
}

// Replace switches to a new set of back ends (SIGHUP reload) and probes all
// of them. Entries of removed back ends are dropped; running instances are
// not affected (they are owned by the proxy core).
func (c *Cache) Replace(ctx context.Context, backends []*config.Backend) {
	c.mu.Lock()
	for _, st := range c.state {
		if st.ttl != nil {
			st.ttl.Stop()
		}
	}
	c.entries = map[string]*Entry{}
	c.state = map[string]*probeState{}
	c.setBackends(backends)
	c.mu.Unlock()
	c.ProbeAll(ctx)
}

// ProbeAll probes every back end, at most opts.Parallel at a time, and waits
// for the results.
func (c *Cache) ProbeAll(ctx context.Context) {
	c.mu.Lock()
	names := slices.Clone(c.order)
	c.mu.Unlock()

	events := make([][]inspect.BackendEvent, len(names))
	sem := make(chan struct{}, c.opts.Parallel)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			events[i] = c.probe(ctx, n, false)
		}()
	}
	wg.Wait()

	// Default namespaces are assigned in configuration order, so that a
	// collision always rejects the same back end.
	c.mu.Lock()
	entries := make([]*Entry, len(names))
	for i, n := range names {
		e := c.entries[n]
		if e != nil && e.Result != nil && e.Namespace == "" {
			e = c.withNamespace(e, &events[i])
			c.entries[n] = e
		}
		entries[i] = e
	}
	c.mu.Unlock()
	for i, n := range names {
		if entries[i] != nil {
			c.report(ctx, n, entries[i], events[i])
		}
	}
}

// withNamespace returns a copy of e with its default namespace resolved;
// failures are appended to events. c.mu must be held.
func (c *Cache) withNamespace(e *Entry, events *[]inspect.BackendEvent) *Entry {
	ns, err := c.resolveNamespace(e.Backend, e.Result)
	if err != nil {
		*events = append(*events, inspect.BackendEvent{Kind: inspect.ProbeFailed, Message: "back end not loaded", Err: err})
	}
	cp := *e
	cp.Namespace = ns
	return &cp
}

// Invalidate schedules a debounced re-probe of the named back end, e.g.
// after a */list_changed notification or an unexpected protocol version.
func (c *Cache) Invalidate(name, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state[name]
	if st == nil || st.pending {
		return
	}
	st.pending = true
	c.opts.Logger.Debug("back end invalidated", "backend", name, "reason", reason)
	time.AfterFunc(c.opts.Debounce, func() { c.reprobe(name) })
}

func (c *Cache) reprobe(name string) {
	c.mu.Lock()
	st := c.state[name]
	ctx := c.ctx
	if st == nil {
		c.mu.Unlock()
		return
	}
	st.pending = false
	c.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	events := c.probe(ctx, name, true)
	if e := c.Get(name); e != nil && events != nil {
		c.report(ctx, name, e, events)
	}
}

// probe probes one back end, updates its entry and returns the events to
// report (non-nil if the entry was updated). If resolve is set, a missing
// default namespace is resolved right away; ProbeAll resolves namespaces
// itself, in configuration order. If the back end is being probed already,
// the running probe is asked to repeat and nil is returned.
func (c *Cache) probe(ctx context.Context, name string, resolve bool) []inspect.BackendEvent {
	c.mu.Lock()
	st, old := c.state[name], c.entries[name]
	if st == nil || old == nil {
		c.mu.Unlock()
		return nil
	}
	if st.probing {
		st.dirty = true
		c.mu.Unlock()
		return nil
	}
	st.probing = true
	c.mu.Unlock()

	b := old.Backend
	res, err := b.Probe(ctx, c.opts.Allowed)

	c.mu.Lock()
	if c.state[name] != st {
		// Replaced by a reload meanwhile.
		c.mu.Unlock()
		return nil
	}
	st.probing = false
	again := st.dirty
	st.dirty = false
	entry := &Entry{Backend: b, Namespace: old.Namespace, Result: res, Err: err, Updated: time.Now()}
	events := []inspect.BackendEvent{}
	if err != nil {
		entry.Result, entry.Stale = old.Result, old.Result != nil
		events = append(events, inspect.BackendEvent{Kind: inspect.ProbeFailed, Message: "probe failed", Err: err})
	} else {
		if old.Result != nil && !slices.Equal(old.Result.Supported, res.Supported) {
			events = append(events, inspect.BackendEvent{Kind: inspect.VersionChanged,
				Message: fmt.Sprintf("supported versions changed from %v to %v", old.Result.Supported, res.Supported)})
		}
		for _, v := range res.Supported {
			for tool, reason := range res.Catalogs[v].InvalidTools {
				events = append(events, inspect.BackendEvent{Kind: inspect.InvalidTool, Message: "tool skipped: " + reason,
					Details: map[string]string{"tool": tool, "protocol_version": v}})
			}
		}
		if entry.Namespace == "" && resolve {
			entry = c.withNamespace(entry, &events)
		}
		if ttl := b.cfg.CacheTTL; ttl > 0 {
			if st.ttl != nil {
				st.ttl.Stop()
			}
			st.ttl = time.AfterFunc(ttl, func() { c.Invalidate(name, "cache_ttl expired") })
		}
	}
	c.entries[name] = entry
	c.mu.Unlock()

	if again {
		c.Invalidate(name, "invalidated during probe")
	}
	return events
}

// resolveNamespace determines the effective namespace (D25): the configured
// one, or the server name if it is valid and not used by another back end.
// c.mu must be held.
func (c *Cache) resolveNamespace(b *Backend, res *ProbeResult) (string, error) {
	if ns := b.cfg.Namespace; ns != "" {
		return ns, nil // validated and unique (config package)
	}
	ns := res.ServerName()
	if !config.ValidNamespace(ns) {
		return "", fmt.Errorf("server name %q is not a valid namespace; set namespace in %s", ns, b.cfg.File)
	}
	for name, e := range c.entries {
		if name == b.cfg.Name {
			continue
		}
		if e.Namespace == ns || e.Backend.cfg.Namespace == ns {
			return "", fmt.Errorf("server name %q collides with the namespace of back end %q; set namespace in %s", ns, name, b.cfg.File)
		}
	}
	return ns, nil
}

// report logs the outcome and informs the inspector.
func (c *Cache) report(ctx context.Context, name string, e *Entry, events []inspect.BackendEvent) {
	log := c.opts.Logger.With("backend", name)
	switch {
	case e.Err != nil && e.Stale:
		log.Warn("re-probe failed, keeping the previous catalog", "error", e.Err)
	case e.Err != nil:
		log.Error("probe failed, back end not available", "error", e.Err)
	case !e.Available():
		log.Error("back end not loaded: no valid namespace")
	default:
		log.Info("back end probed", "namespace", e.Namespace, "versions", e.Result.Supported)
	}
	for _, ev := range events {
		c.opts.Inspector.OnBackendEvent(ctx, name, ev)
	}
	if e.Err == nil && e.Result != nil {
		for _, v := range e.Result.Supported {
			c.opts.Inspector.OnCatalog(ctx, name, e.Result.Catalogs[v].Inspect(name))
		}
	}
	c.mu.Lock()
	subs := make([]func(*Entry), 0, len(c.subs))
	for fn := range c.subs {
		subs = append(subs, *fn)
	}
	c.mu.Unlock()
	for _, fn := range subs {
		fn(e)
	}
}
