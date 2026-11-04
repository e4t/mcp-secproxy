// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/yosida95/uritemplate/v3"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/version"
)

// maxToolName is the longest tool name the SDK accepts.
const maxToolName = 128

// memberCatalog is one member of an aggregated route with the catalog used
// for it (§4.8.3).
type memberCatalog struct {
	Name         string // back-end name
	Namespace    string
	Instructions config.Instructions
	// Catalog is nil if the member is not available; it is then omitted.
	Catalog *backend.Catalog
	// Section, if set, turns the member's configured instructions into its
	// section (filters and inspector, D50); "" drops the section.
	Section func(text string) string
	// Invisible members have no entries visible to the client and are not
	// listed in serverInfo.description (D50).
	Invisible bool
}

// memberEvent is a back-end event found while aggregating.
type memberEvent struct {
	Member string
	Event  inspect.BackendEvent
}

// aggregateCatalog is the merged, namespaced view of an aggregated route's
// members (D37, D39, D28, D60), plus what is needed to resolve requests back
// to members.
type aggregateCatalog struct {
	Tools             []*mcp.Tool
	Prompts           []*mcp.Prompt
	Resources         []*mcp.Resource
	ResourceTemplates []*mcp.ResourceTemplate
	Capabilities      *mcp.ServerCapabilities
	ServerInfo        *mcp.Implementation
	Instructions      string
	Events            []memberEvent

	members     []memberCatalog // in configuration order
	byNamespace map[string]*memberCatalog
	byName      map[string]*memberCatalog
	uriOwner    map[string]string // resource URI → member (first match, D39)
	templates   []templateOwner   // in members order
}

type templateOwner struct {
	member   string
	template string
	match    func(string) bool
}

// aggregateIdentity configures the aggregate's serverInfo (D60).
type aggregateIdentity struct {
	Name, Title, Description string
}

// buildAggregateCatalog merges the members' catalogs. Members are given in
// configuration order, which decides conflicting resource URIs (D39).
func buildAggregateCatalog(id aggregateIdentity, members []memberCatalog) *aggregateCatalog {
	a := &aggregateCatalog{
		members:     members,
		byNamespace: map[string]*memberCatalog{},
		byName:      map[string]*memberCatalog{},
		uriOwner:    map[string]string{},
	}
	var caps []*mcp.ServerCapabilities
	var sections, memberList []string
	type prefixOwner struct{ prefix, member string }
	var templatePrefixes []prefixOwner // literal prefixes, in members order

	for i := range members {
		m := &members[i]
		a.byNamespace[m.Namespace] = m
		a.byName[m.Name] = m
		c := m.Catalog
		if c == nil {
			continue // omitted (§4.8.2)
		}
		caps = append(caps, c.Capabilities)
		rename := map[string]string{}

		for _, t := range c.Tools {
			name := namespaced(m.Namespace, t.Name)
			if len(name) > maxToolName {
				a.event(m.Name, inspect.InvalidTool, "prefixed tool name exceeds 128 characters", map[string]string{"tool": t.Name})
				continue
			}
			cp := *t
			cp.Name = name
			a.Tools = append(a.Tools, &cp)
			rename[t.Name] = name
		}
		for _, p := range c.Prompts {
			cp := *p
			cp.Name = namespaced(m.Namespace, p.Name)
			a.Prompts = append(a.Prompts, &cp)
			rename[p.Name] = cp.Name
		}
		for _, r := range c.Resources {
			if owner, dup := a.uriOwner[r.URI]; dup {
				a.event(m.Name, inspect.DuplicateURI, fmt.Sprintf("resource URI is also offered by %s, which takes precedence", owner),
					map[string]string{"uri": r.URI})
				continue
			}
			a.uriOwner[r.URI] = m.Name
			cp := *r
			cp.Name = namespaced(m.Namespace, r.Name)
			a.Resources = append(a.Resources, &cp)
		}
		for _, rt := range c.ResourceTemplates {
			prefix := literalPrefix(rt.URITemplate)
			// Overlap of templates is undecidable in general; templates whose
			// literal prefixes are prefixes of each other are reported.
			for _, p := range templatePrefixes {
				if p.member != m.Name && (strings.HasPrefix(p.prefix, prefix) || strings.HasPrefix(prefix, p.prefix)) {
					a.event(m.Name, inspect.DuplicateURI, fmt.Sprintf("resource template may match the same URIs as one of %s, which takes precedence", p.member),
						map[string]string{"uri_template": rt.URITemplate})
					break
				}
			}
			templatePrefixes = append(templatePrefixes, prefixOwner{prefix, m.Name})
			if tmpl, err := uritemplate.New(rt.URITemplate); err == nil {
				re := tmpl.Regexp()
				a.templates = append(a.templates, templateOwner{member: m.Name, template: rt.URITemplate, match: re.MatchString})
			}
			cp := *rt
			cp.Name = namespaced(m.Namespace, rt.Name)
			a.ResourceTemplates = append(a.ResourceTemplates, &cp)
		}

		text := instructions(m.Instructions, c.Instructions)
		if m.Section != nil && text != "" {
			text = m.Section(text)
		}
		if text != "" {
			sections = append(sections, fmt.Sprintf("## %s (%s)\n%s", m.Namespace, serverLabel(c), rewriteCodeNames(text, rename)))
		}
		if !m.Invisible {
			memberList = append(memberList, fmt.Sprintf("%s: %s", m.Namespace, serverLabel(c)))
		}
	}

	a.Capabilities = mergeCapabilities(caps)
	a.Instructions = strings.Join(sections, "\n\n")
	a.ServerInfo = &mcp.Implementation{Name: id.Name, Title: id.Title, Version: version.Version, Description: id.Description}
	if a.ServerInfo.Description == "" && len(memberList) > 0 {
		a.ServerInfo.Description = "Members: " + strings.Join(memberList, ", ")
	}
	return a
}

func (a *aggregateCatalog) event(member string, kind inspect.BackendEventKind, msg string, details map[string]string) {
	a.Events = append(a.Events, memberEvent{Member: member, Event: inspect.BackendEvent{Kind: kind, Message: msg, Details: details}})
}

// serverLabel is "<name> <version>" of a member's server.
func serverLabel(c *backend.Catalog) string {
	if c.ServerInfo == nil {
		return "unknown"
	}
	return strings.TrimSpace(c.ServerInfo.Name + " " + c.ServerInfo.Version)
}

func namespaced(ns, name string) string { return ns + "." + name }

// splitNamespaced splits a prefixed name at the first "." (D37).
func splitNamespaced(s string) (ns, name string, ok bool) {
	i := strings.IndexByte(s, '.')
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// member returns the member with the given namespace, if it is available.
func (a *aggregateCatalog) member(ns string) (*memberCatalog, bool) {
	m, ok := a.byNamespace[ns]
	if !ok || m.Catalog == nil {
		return nil, false
	}
	return m, true
}

// resolveName resolves a prefixed tool or prompt name to its member and the
// original name.
func (a *aggregateCatalog) resolveName(prefixed string) (*memberCatalog, string, bool) {
	ns, name, ok := splitNamespaced(prefixed)
	if !ok {
		return nil, "", false
	}
	m, ok := a.member(ns)
	return m, name, ok
}

// resolveURI returns the member that serves a resource URI: an exact
// resource first, then templates, both in members order (D39).
func (a *aggregateCatalog) resolveURI(uri string) (*memberCatalog, bool) {
	name, ok := a.uriOwner[uri]
	if !ok {
		for _, t := range a.templates {
			if t.match(uri) {
				name, ok = t.member, true
				break
			}
		}
	}
	if !ok {
		return nil, false
	}
	m := a.byName[name]
	return m, m != nil && m.Catalog != nil
}

// resolveTemplate returns the member that offers a resource template (a
// completion reference, which names the template itself), or else the
// member serving the URI.
func (a *aggregateCatalog) resolveTemplate(uri string) (*memberCatalog, bool) {
	for _, t := range a.templates {
		if t.template == uri {
			m := a.byName[t.member]
			return m, m != nil && m.Catalog != nil
		}
	}
	return a.resolveURI(uri)
}

// literalPrefix is the part of a URI template before its first expression.
func literalPrefix(tmpl string) string {
	if i := strings.IndexByte(tmpl, '{'); i >= 0 {
		return tmpl[:i]
	}
	return tmpl
}

// mergeCapabilities returns the union of the members' capabilities, without
// the tasks extension (D46).
func mergeCapabilities(all []*mcp.ServerCapabilities) *mcp.ServerCapabilities {
	out := &mcp.ServerCapabilities{}
	for _, c := range all {
		if c == nil {
			continue
		}
		if c.Tools != nil {
			if out.Tools == nil {
				out.Tools = &mcp.ToolCapabilities{}
			}
			out.Tools.ListChanged = out.Tools.ListChanged || c.Tools.ListChanged
		}
		if c.Prompts != nil {
			if out.Prompts == nil {
				out.Prompts = &mcp.PromptCapabilities{}
			}
			out.Prompts.ListChanged = out.Prompts.ListChanged || c.Prompts.ListChanged
		}
		if c.Resources != nil {
			if out.Resources == nil {
				out.Resources = &mcp.ResourceCapabilities{}
			}
			out.Resources.ListChanged = out.Resources.ListChanged || c.Resources.ListChanged
			out.Resources.Subscribe = out.Resources.Subscribe || c.Resources.Subscribe
		}
		if c.Completions != nil {
			out.Completions = &mcp.CompletionCapabilities{}
		}
		if c.Logging != nil {
			out.Logging = &mcp.LoggingCapabilities{}
		}
		for k, v := range c.Experimental {
			if out.Experimental == nil {
				out.Experimental = map[string]any{}
			}
			if _, ok := out.Experimental[k]; !ok {
				out.Experimental[k] = v
			}
		}
		for k, v := range c.Extensions {
			if k == "io.modelcontextprotocol/tasks" {
				continue
			}
			if out.Extensions == nil {
				out.Extensions = map[string]any{}
			}
			if _, ok := out.Extensions[k]; !ok {
				out.Extensions[k] = v
			}
		}
	}
	return out
}

// rewriteCodeNames replaces names in inline code spans (between backquotes)
// with their prefixed form; only whole-word matches are replaced (D28, D37).
// Text outside backquotes is left untouched.
func rewriteCodeNames(text string, rename map[string]string) string {
	if len(rename) == 0 {
		return text
	}
	parts := strings.Split(text, "`")
	for i := 1; i < len(parts); i += 2 { // odd parts are inside backquotes
		parts[i] = replaceWords(parts[i], rename)
	}
	return strings.Join(parts, "`")
}

// isNameChar reports whether c can be part of a tool or prompt name.
func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

// replaceWords replaces whole words of s found in rename.
func replaceWords(s string, rename map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if !isNameChar(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && isNameChar(s[j]) {
			j++
		}
		word := s[i:j]
		if r, ok := rename[word]; ok {
			word = r
		}
		b.WriteString(word)
		i = j
	}
	return b.String()
}
