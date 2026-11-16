// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
)

// mirror keeps the per-session front server's tools, prompts, resources and
// resource templates in line with the back-end instance (D10, §4.6). The
// mirror determines the capabilities the SDK announces and lets the SDK emit
// */list_changed to exactly this session when it changes. Requests are
// answered by the forwarding middleware, never by the mirror's handlers.
//
// The mirror holds what the client may see (§5 point 6): either it is given
// visible catalogs, or its filter turns the catalog into the visible one.
// Re-syncing after a claim change thus makes the SDK announce exactly the
// changes in visibility.
type mirror struct {
	srv    *mcp.Server
	cs     *mcp.ClientSession
	logger *slog.Logger
	// filter, if set, returns the part of a catalog visible to the client.
	filter func(context.Context, *backend.Catalog) *backend.Catalog

	syncMu sync.Mutex       // serializes updates
	source *backend.Catalog // the catalog last applied, before filtering

	mu        sync.Mutex
	tools     map[string]string // name → JSON definition
	prompts   map[string]string
	resources map[string]string // URI → JSON definition
	templates map[string]string // URI template → JSON definition
}

func (m *mirror) init(srv *mcp.Server, cs *mcp.ClientSession, logger *slog.Logger) {
	m.srv, m.cs, m.logger = srv, cs, logger
	m.tools, m.prompts = map[string]string{}, map[string]string{}
	m.resources, m.templates = map[string]string{}, map[string]string{}
}

// sync re-lists everything from the back-end instance (stateful sessions)
// and applies the differences to the front server.
func (m *mirror) sync(ctx context.Context) error {
	cat, err := liveCatalog(ctx, m.cs)
	if err != nil {
		return err
	}
	m.update(ctx, cat)
	return nil
}

// update applies cat, through the filter if one is set.
func (m *mirror) update(ctx context.Context, cat *backend.Catalog) {
	if cat == nil {
		return
	}
	m.syncMu.Lock()
	defer m.syncMu.Unlock()
	m.source = cat
	if m.filter != nil {
		cat = m.filter(ctx, cat)
	}
	m.apply(cat)
}

// refilter applies the last catalog again, e.g. after the client's claims
// changed (§5 point 6).
func (m *mirror) refilter(ctx context.Context) {
	m.syncMu.Lock()
	src := m.source
	m.syncMu.Unlock()
	m.update(ctx, src)
}

// liveCatalog lists the catalog of a back-end instance.
func liveCatalog(ctx context.Context, cs *mcp.ClientSession) (*backend.Catalog, error) {
	caps := cs.InitializeResult().Capabilities
	if caps == nil {
		caps = &mcp.ServerCapabilities{}
	}
	cat := &backend.Catalog{Capabilities: caps}
	if caps.Tools != nil {
		for t, err := range cs.Tools(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing tools: %w", err)
			}
			if backend.ValidateTool(t) == "" {
				cat.Tools = append(cat.Tools, t)
			}
		}
	}
	if caps.Prompts != nil {
		for p, err := range cs.Prompts(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing prompts: %w", err)
			}
			cat.Prompts = append(cat.Prompts, p)
		}
	}
	if caps.Resources != nil {
		for r, err := range cs.Resources(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing resources: %w", err)
			}
			cat.Resources = append(cat.Resources, r)
		}
		for r, err := range cs.ResourceTemplates(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing resource templates: %w", err)
			}
			cat.ResourceTemplates = append(cat.ResourceTemplates, r)
		}
	}
	return cat, nil
}

// syncCatalog applies cat to the front server. Stateless listen streams and
// aggregated sessions are synced from the catalog cache (§4.7.2, D58).
func (m *mirror) syncCatalog(cat *backend.Catalog) { m.update(context.Background(), cat) }

// apply applies the differences between the mirror and cat to the front
// server.
func (m *mirror) apply(cat *backend.Catalog) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cat == nil {
		return
	}
	tools := map[string]*mcp.Tool{}
	for _, t := range cat.Tools {
		tools[t.Name] = t
	}
	apply(m.tools, tools, func(t *mcp.Tool) error {
		return guard(func() { m.srv.AddTool(t, unreachableTool) })
	}, func(names ...string) { m.srv.RemoveTools(names...) }, m.logger)

	prompts := map[string]*mcp.Prompt{}
	for _, p := range cat.Prompts {
		prompts[p.Name] = p
	}
	apply(m.prompts, prompts, func(p *mcp.Prompt) error {
		return guard(func() { m.srv.AddPrompt(p, unreachablePrompt) })
	}, func(names ...string) { m.srv.RemovePrompts(names...) }, m.logger)

	resources := map[string]*mcp.Resource{}
	for _, r := range cat.Resources {
		resources[r.URI] = r
	}
	apply(m.resources, resources, func(r *mcp.Resource) error {
		return guard(func() { m.srv.AddResource(r, unreachableResource) })
	}, func(uris ...string) { m.srv.RemoveResources(uris...) }, m.logger)

	templates := map[string]*mcp.ResourceTemplate{}
	for _, r := range cat.ResourceTemplates {
		templates[r.URITemplate] = r
	}
	apply(m.templates, templates, func(r *mcp.ResourceTemplate) error {
		return guard(func() { m.srv.AddResourceTemplate(r, unreachableResource) })
	}, func(uris ...string) { m.srv.RemoveResourceTemplates(uris...) }, m.logger)
}

// apply brings the mirrored set have in line with want: entries that are
// new or changed are (re-)added, entries that disappeared are removed.
// Unchanged entries are left alone, so that the SDK does not announce
// spurious changes.
func apply[T any](have map[string]string, want map[string]T, add func(T) error, remove func(...string), logger *slog.Logger) {
	var gone []string
	for k := range have {
		if _, ok := want[k]; !ok {
			gone = append(gone, k)
		}
	}
	if len(gone) > 0 {
		remove(gone...)
		for _, k := range gone {
			delete(have, k)
		}
	}
	for k, v := range want {
		def, _ := json.Marshal(v)
		if have[k] == string(def) {
			continue
		}
		if err := add(v); err != nil {
			logger.Warn("cannot mirror entry", "key", k, "error", err)
			continue
		}
		have[k] = string(def)
	}
}

// guard turns a panic of the SDK's Add* methods (invalid definitions) into
// an error.
// SDK workaround S2 (go-sdk c15e86b, docs/sdk-notes.md).
func guard(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	f()
	return nil
}

var errUnreachable = fmt.Errorf("proxy: mirror handler called; requests are answered by the forwarding middleware")

func unreachableTool(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return nil, errUnreachable
}

func unreachablePrompt(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	return nil, errUnreachable
}

func unreachableResource(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	return nil, errUnreachable
}
