// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
)

// visibleEntry memoizes the catalog of a back end as visible to a peer's
// client: the result of the inspector's list filtering for the token
// current at the time (D50).
type visibleEntry struct {
	source *backend.Catalog
	auth   *authz.Info
	vis    *backend.Catalog // set before done is closed
	done   chan struct{}    // closed when vis is computed
}

// visibleCatalog returns back end be's catalog after the inspector's list
// filtering for this client. The proxy runs the catalog's lists through the
// inspector as synthetic list responses (Message.Synthetic); the result is
// memoized until the catalog or the client's token changes. If another
// goroutine is computing it, visibleCatalog waits for the result. Do not
// call it from within an inspector evaluation; see inspectorVisible.
func (p *peer) visibleCatalog(ctx context.Context, be string) *backend.Catalog {
	return p.visible(ctx, be, true)
}

// inspectorVisible is visibleCatalog for the inspector
// (SessionContext.VisibleCatalog), which may ask while the proxy has it
// filter the lists for that very computation: it never waits, and returns
// the last completed result — or, before the first one, the unfiltered
// catalog.
func (p *peer) inspectorVisible(be string) *backend.Catalog {
	return p.visible(context.Background(), be, false)
}

func (p *peer) visible(ctx context.Context, be string, wait bool) *backend.Catalog {
	c := p.catalogFor(be)
	if c == nil {
		return nil
	}
	auth := p.auth.Load()
	p.visMu.Lock()
	if e := p.vis[be]; e != nil && e.source == c && e.auth == auth {
		last := p.visLast[be]
		p.visMu.Unlock()
		select {
		case <-e.done:
			return e.vis
		default:
		}
		if !wait {
			if last != nil {
				return last
			}
			return c
		}
		select {
		case <-e.done:
			return e.vis
		case <-ctx.Done():
			return c
		}
	}
	if p.vis == nil {
		p.vis, p.visLast = map[string]*visibleEntry{}, map[string]*backend.Catalog{}
	}
	e := &visibleEntry{source: c, auth: auth, done: make(chan struct{})}
	p.vis[be] = e
	p.visMu.Unlock()

	e.vis = p.computeVisible(ctx, be, c)
	close(e.done)
	p.visMu.Lock()
	p.visLast[be] = e.vis
	p.visMu.Unlock()
	return e.vis
}

// computeVisible runs the lists of c through the inspector. A list the
// inspector denies is empty.
func (p *peer) computeVisible(ctx context.Context, be string, c *backend.Catalog) *backend.Catalog {
	out := &backend.Catalog{ProtocolVersion: c.ProtocolVersion, ServerInfo: c.ServerInfo,
		Capabilities: c.Capabilities, Instructions: c.Instructions, Probed: c.Probed}
	for _, method := range []string{"tools/list", "prompts/list", "resources/list", "resources/templates/list"} {
		res := listResult(method, c)
		if listLen(res) == 0 {
			continue
		}
		m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response,
			Method: method, Backend: be, Synthetic: true}
		v, err := p.inspectValue(ctx, m, res)
		if err != nil {
			continue
		}
		switch r := v.(type) {
		case *mcp.ListToolsResult:
			out.Tools = r.Tools
		case *mcp.ListPromptsResult:
			out.Prompts = r.Prompts
		case *mcp.ListResourcesResult:
			out.Resources = r.Resources
		case *mcp.ListResourceTemplatesResult:
			out.ResourceTemplates = r.ResourceTemplates
		}
	}
	return out
}

func listLen(res mcp.Result) int {
	switch r := res.(type) {
	case *mcp.ListToolsResult:
		return len(r.Tools)
	case *mcp.ListPromptsResult:
		return len(r.Prompts)
	case *mcp.ListResourcesResult:
		return len(r.Resources)
	case *mcp.ListResourceTemplatesResult:
		return len(r.ResourceTemplates)
	}
	return 0
}

// visibleMerged merges the members' visible catalogs (D40, D50): what an
// aggregate's mirror shows the client. Resources whose URI the aggregate
// routes to another member are left out, as in lists (D39).
func (p *peer) visibleMerged(ctx context.Context, ident aggregateIdentity, full *aggregateCatalog) *aggregateCatalog {
	parts := make([]memberCatalog, 0, len(full.members))
	for _, mc := range full.members {
		if mc.Catalog != nil {
			vis := p.visibleCatalog(ctx, mc.Name)
			if vis == nil {
				vis = &backend.Catalog{}
			}
			c := *vis
			c.Resources = ownResources(full, mc.Name, vis.Resources)
			mc.Catalog = &c
		}
		parts = append(parts, mc)
	}
	return buildAggregateCatalog(ident, parts)
}

// hasEntries reports whether a catalog offers anything.
func hasEntries(c *backend.Catalog) bool {
	return c != nil && len(c.Tools)+len(c.Prompts)+len(c.Resources)+len(c.ResourceTemplates) > 0
}

// hiddenNames returns the tools and prompts of be that this client cannot
// see, if be has filter_hidden_mentions enabled; nil otherwise (D50).
func (p *peer) hiddenNames(ctx context.Context, be string) map[string]bool {
	if p.filterHidden == nil || !p.filterHidden(be) {
		return nil
	}
	c := p.catalogFor(be)
	vis := p.visibleCatalog(ctx, be)
	if c == nil || vis == nil {
		return nil
	}
	visible := map[string]bool{}
	for _, t := range vis.Tools {
		visible[t.Name] = true
	}
	for _, pr := range vis.Prompts {
		visible[pr.Name] = true
	}
	hidden := map[string]bool{}
	for _, t := range c.Tools {
		if !visible[t.Name] {
			hidden[t.Name] = true
		}
	}
	for _, pr := range c.Prompts {
		if !visible[pr.Name] {
			hidden[pr.Name] = true
		}
	}
	return hidden
}

// filterInstructions applies the mechanical filter to be's instructions.
func (p *peer) filterInstructions(ctx context.Context, be, text string) string {
	if text == "" {
		return text
	}
	if hidden := p.hiddenNames(ctx, be); len(hidden) > 0 {
		return filterParagraphs(text, hidden)
	}
	return text
}

// filterDescriptions applies the mechanical filter to the tool and prompt
// descriptions of a list result of be, before the inspector sees it (D50).
func (p *peer) filterDescriptions(ctx context.Context, be string, res mcp.Result) mcp.Result {
	hidden := p.hiddenNames(ctx, be)
	if len(hidden) == 0 {
		return res
	}
	switch r := res.(type) {
	case *mcp.ListToolsResult:
		out := &mcp.ListToolsResult{Meta: r.Meta, NextCursor: r.NextCursor}
		for _, t := range r.Tools {
			if d := filterSentences(t.Description, hidden); d != t.Description {
				cp := *t
				cp.Description = d
				t = &cp
			}
			out.Tools = append(out.Tools, t)
		}
		return out
	case *mcp.ListPromptsResult:
		out := &mcp.ListPromptsResult{Meta: r.Meta, NextCursor: r.NextCursor}
		for _, pr := range r.Prompts {
			if d := filterSentences(pr.Description, hidden); d != pr.Description {
				cp := *pr
				cp.Description = d
				pr = &cp
			}
			out.Prompts = append(out.Prompts, pr)
		}
		return out
	}
	return res
}

// memberSection returns the hook that turns a member's configured
// instructions into its section of the aggregated instructions: mechanical
// filter, then the inspector as part of a synthetic initialize or
// server/discover result of the member (D50, §5 point 7). A denied section
// is dropped.
func (p *peer) memberSection(ctx context.Context, name string, c *backend.Catalog, method string) func(string) string {
	return func(text string) string {
		if text = p.filterInstructions(ctx, name, text); text == "" {
			return ""
		}
		var res mcp.Result
		if method == "server/discover" {
			res = &mcp.DiscoverResult{SupportedVersions: []string{c.ProtocolVersion}, Capabilities: c.Capabilities, Instructions: text}
		} else {
			res = &mcp.InitializeResult{ProtocolVersion: c.ProtocolVersion, ServerInfo: c.ServerInfo, Capabilities: c.Capabilities, Instructions: text}
		}
		m := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Response,
			Method: method, Backend: name, Synthetic: true}
		v, err := p.inspectValue(ctx, m, res)
		if err != nil {
			return ""
		}
		switch r := v.(type) {
		case *mcp.DiscoverResult:
			return r.Instructions
		case *mcp.InitializeResult:
			return r.Instructions
		}
		return ""
	}
}

// presentMembers prepares members for the client-facing parts of an
// aggregated catalog — instructions sections and the member list in
// serverInfo.description, which names only members with visible entries
// (D50, §4.8.3). method is "initialize" or "server/discover".
func (p *peer) presentMembers(ctx context.Context, members []memberCatalog, method string) []memberCatalog {
	out := make([]memberCatalog, len(members))
	for i, mc := range members {
		if mc.Catalog != nil {
			mc.Section = p.memberSection(ctx, mc.Name, mc.Catalog, method)
			mc.Invisible = !hasEntries(p.visibleCatalog(ctx, mc.Name))
		}
		out[i] = mc
	}
	return out
}
