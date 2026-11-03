// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
)

// mirror keeps the per-session front server's tools, prompts, resources and
// resource templates in line with the back-end instance (D10, §4.6). The
// mirror determines the capabilities the SDK announces and lets the SDK emit
// */list_changed to exactly this session when it changes. Requests are
// answered by the forwarding middleware, never by the mirror's handlers.
type mirror struct {
	s *Session

	mu        sync.Mutex
	tools     map[string]string // name → JSON definition
	prompts   map[string]string
	resources map[string]string // URI → JSON definition
	templates map[string]string // URI template → JSON definition
}

func (m *mirror) init(s *Session) {
	m.s = s
	m.tools, m.prompts = map[string]string{}, map[string]string{}
	m.resources, m.templates = map[string]string{}, map[string]string{}
}

// sync re-lists everything from the back-end instance and applies the
// differences to the front server.
func (m *mirror) sync(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.s
	cs := s.inst.Session()
	caps := cs.InitializeResult().Capabilities
	if caps == nil {
		caps = &mcp.ServerCapabilities{}
	}

	if caps.Tools != nil {
		want := map[string]*mcp.Tool{}
		for t, err := range cs.Tools(ctx, nil) {
			if err != nil {
				return fmt.Errorf("listing tools: %w", err)
			}
			if reason := backend.ValidateTool(t); reason != "" {
				s.logger.Warn("skipping invalid tool", "tool", t.Name, "reason", reason)
				continue
			}
			want[t.Name] = t
		}
		apply(m.tools, want, func(t *mcp.Tool) error {
			return guard(func() { s.srv.AddTool(t, unreachableTool) })
		}, func(names ...string) { s.srv.RemoveTools(names...) }, s)
	}
	if caps.Prompts != nil {
		want := map[string]*mcp.Prompt{}
		for p, err := range cs.Prompts(ctx, nil) {
			if err != nil {
				return fmt.Errorf("listing prompts: %w", err)
			}
			want[p.Name] = p
		}
		apply(m.prompts, want, func(p *mcp.Prompt) error {
			return guard(func() { s.srv.AddPrompt(p, unreachablePrompt) })
		}, func(names ...string) { s.srv.RemovePrompts(names...) }, s)
	}
	if caps.Resources != nil {
		want := map[string]*mcp.Resource{}
		for r, err := range cs.Resources(ctx, nil) {
			if err != nil {
				return fmt.Errorf("listing resources: %w", err)
			}
			want[r.URI] = r
		}
		apply(m.resources, want, func(r *mcp.Resource) error {
			return guard(func() { s.srv.AddResource(r, unreachableResource) })
		}, func(uris ...string) { s.srv.RemoveResources(uris...) }, s)

		wantT := map[string]*mcp.ResourceTemplate{}
		for r, err := range cs.ResourceTemplates(ctx, nil) {
			if err != nil {
				return fmt.Errorf("listing resource templates: %w", err)
			}
			wantT[r.URITemplate] = r
		}
		apply(m.templates, wantT, func(r *mcp.ResourceTemplate) error {
			return guard(func() { s.srv.AddResourceTemplate(r, unreachableResource) })
		}, func(uris ...string) { s.srv.RemoveResourceTemplates(uris...) }, s)
	}
	return nil
}

// apply brings the mirrored set have in line with want: entries that are
// new or changed are (re-)added, entries that disappeared are removed.
// Unchanged entries are left alone, so that the SDK does not announce
// spurious changes.
func apply[T any](have map[string]string, want map[string]T, add func(T) error, remove func(...string), s *Session) {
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
			s.logger.Warn("cannot mirror entry", "key", k, "error", err)
			continue
		}
		have[k] = string(def)
	}
}

// guard turns a panic of the SDK's Add* methods (invalid definitions) into
// an error.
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
