// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/inspect"
)

// tasksExtension is the tasks extension, which the proxy does not support
// (D46).
const tasksExtension = "io.modelcontextprotocol/tasks"

// Catalog is what a back end offers under one protocol version (§4.8.2a).
type Catalog struct {
	ProtocolVersion   string
	ServerInfo        *mcp.Implementation
	Capabilities      *mcp.ServerCapabilities
	Instructions      string
	Tools             []*mcp.Tool
	Prompts           []*mcp.Prompt
	Resources         []*mcp.Resource
	ResourceTemplates []*mcp.ResourceTemplate
	// InvalidTools lists tools that were skipped, with the reason (G11).
	InvalidTools map[string]string
	Probed       time.Time
}

// ProbeResult is the outcome of probing a back end.
type ProbeResult struct {
	// Supported lists the allowed protocol versions the back end supports,
	// newest first.
	Supported []string
	// Catalogs holds the catalog for each supported version.
	Catalogs map[string]*Catalog
}

// ServerName returns the server name reported by the back end (for the
// default namespace, D25), taken from the newest supported version.
func (r *ProbeResult) ServerName() string {
	for _, v := range r.Supported {
		if c := r.Catalogs[v]; c != nil && c.ServerInfo != nil {
			return c.ServerInfo.Name
		}
	}
	return ""
}

// probeStepTimeout bounds each probe step (one process).
const probeStepTimeout = 30 * time.Second

// Probe determines which of the allowed protocol versions the back end
// supports and lists its catalog for each of them (§4.8.2). Each step uses a
// short-lived process without client data. allowed must be ordered newest
// first.
func (b *Backend) Probe(ctx context.Context, allowed []string) (*ProbeResult, error) {
	res := &ProbeResult{Catalogs: map[string]*Catalog{}}
	tried := map[string]bool{}
	var errs []error
	for _, v := range allowed {
		if tried[v] {
			continue
		}
		tried[v] = true
		cat, err := b.probeVersion(ctx, v)
		if err != nil {
			errs = append(errs, fmt.Errorf("version %s: %w", v, err))
			continue
		}
		// The back end may have negotiated a different version (e.g. the
		// SDK falls back from server/discover to initialize); that version
		// is then known as well and need not be probed separately.
		got := cat.ProtocolVersion
		tried[got] = true
		if slices.Contains(allowed, got) && res.Catalogs[got] == nil {
			res.Catalogs[got] = cat
		}
	}
	for _, v := range allowed {
		if res.Catalogs[v] != nil {
			res.Supported = append(res.Supported, v)
		}
	}
	if len(res.Supported) == 0 {
		if len(errs) > 0 {
			return nil, fmt.Errorf("back end %s: no usable protocol version: %w", b.cfg.Name, errors.Join(errs...))
		}
		return nil, fmt.Errorf("back end %s: supports none of the allowed protocol versions %v", b.cfg.Name, allowed)
	}
	return res, nil
}

// probeVersion starts an instance requesting version v and lists its
// catalog.
func (b *Backend) probeVersion(ctx context.Context, v string) (*Catalog, error) {
	ctx, cancel := context.WithTimeout(ctx, probeStepTimeout)
	defer cancel()
	quiet := *b
	quiet.events = nil // probe processes are not reported as instances
	inst, err := quiet.Open(ctx, OpenOptions{ProtocolVersion: v})
	if err != nil {
		return nil, err
	}
	defer inst.Close()

	init := inst.InitializeResult()
	cat := &Catalog{
		ProtocolVersion: init.ProtocolVersion,
		ServerInfo:      init.ServerInfo,
		Capabilities:    stripUnsupported(init.Capabilities),
		Instructions:    init.Instructions,
		InvalidTools:    map[string]string{},
		Probed:          time.Now(),
	}
	s := inst.Session()
	caps := cat.Capabilities
	if caps.Tools != nil {
		for t, err := range s.Tools(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing tools: %w", err)
			}
			if reason := ValidateTool(t); reason != "" {
				cat.InvalidTools[t.Name] = reason
				continue
			}
			cat.Tools = append(cat.Tools, t)
		}
	}
	if caps.Prompts != nil {
		for p, err := range s.Prompts(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing prompts: %w", err)
			}
			cat.Prompts = append(cat.Prompts, p)
		}
	}
	if caps.Resources != nil {
		for r, err := range s.Resources(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing resources: %w", err)
			}
			cat.Resources = append(cat.Resources, r)
		}
		for r, err := range s.ResourceTemplates(ctx, nil) {
			if err != nil {
				return nil, fmt.Errorf("listing resource templates: %w", err)
			}
			cat.ResourceTemplates = append(cat.ResourceTemplates, r)
		}
	}
	return cat, nil
}

// stripUnsupported returns a copy of caps without the tasks extension (D46).
// A nil caps becomes an empty one.
func stripUnsupported(caps *mcp.ServerCapabilities) *mcp.ServerCapabilities {
	if caps == nil {
		return &mcp.ServerCapabilities{}
	}
	c := *caps
	if _, ok := c.Extensions[tasksExtension]; ok {
		ext := make(map[string]any, len(c.Extensions))
		for k, v := range c.Extensions {
			if k != tasksExtension {
				ext[k] = v
			}
		}
		if len(ext) == 0 {
			ext = nil
		}
		c.Extensions = ext
	}
	return &c
}

// ValidateTool reports why a tool cannot be offered, or "" if it can. It
// registers the tool on a throw-away server: the SDK's AddTool panics on
// invalid schemas (G11), so this catches exactly the cases that would crash
// the proxy when mirroring the tool later.
// SDK workaround S2 (go-sdk c15e86b, docs/sdk-notes.md).
func ValidateTool(t *mcp.Tool) (reason string) {
	defer func() {
		if r := recover(); r != nil {
			reason = fmt.Sprint(r)
		}
	}()
	scratch := mcp.NewServer(&mcp.Implementation{Name: "validate"}, nil)
	scratch.AddTool(t, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
	return ""
}

// Inspect converts the catalog to the inspector's SDK-independent form.
func (c *Catalog) Inspect(backend string) *inspect.Catalog {
	out := &inspect.Catalog{
		Backend:         backend,
		ProtocolVersion: c.ProtocolVersion,
		ServerInfo:      mustJSON(c.ServerInfo),
		Capabilities:    mustJSON(c.Capabilities),
		Instructions:    c.Instructions,
		Probed:          c.Probed,
	}
	for _, t := range c.Tools {
		out.Tools = append(out.Tools, mustJSON(t))
	}
	for _, p := range c.Prompts {
		out.Prompts = append(out.Prompts, mustJSON(p))
	}
	for _, r := range c.Resources {
		out.Resources = append(out.Resources, mustJSON(r))
	}
	for _, r := range c.ResourceTemplates {
		out.ResourceTemplates = append(out.ResourceTemplates, mustJSON(r))
	}
	return out
}

func mustJSON(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		// Values come from decoded MCP messages and always marshal.
		panic(fmt.Sprintf("backend: marshalling %T: %v", v, err))
	}
	return data
}
