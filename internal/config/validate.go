// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// namespaceRE is the character set allowed in back-end names and namespaces:
// valid in paths and tool names, and without "." so that the first "." of a
// prefixed name ends the namespace (D25, D37).
var namespaceRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// allowedAlgorithms are the JWS algorithms the reference verifier may accept
// (D53); "none" and symmetric HS* are never allowed.
var allowedAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// ValidNamespace reports whether s may be used as a back-end name or namespace.
func ValidNamespace(s string) bool {
	return namespaceRE.MatchString(s)
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}
	warn := func(format string, args ...any) {
		c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
	}

	// Listener and start-up safety net (D48).
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		fail("listen: %v", err)
	} else if (!c.TLS.Enabled || !c.Auth.Enabled) && !isLoopback(host) {
		fail("listen: TLS and auth must be enabled on the non-loopback address %q", c.Listen)
	}

	if c.TLS.Enabled {
		if c.TLS.Cert == "" || c.TLS.Key == "" {
			fail("tls: cert and key are required when TLS is enabled")
		}
		if c.TLS.MinVersion != "1.2" && c.TLS.MinVersion != "1.3" {
			fail("tls.min_version: must be \"1.2\" or \"1.3\", got %q", c.TLS.MinVersion)
		}
	} else {
		warn("TLS is DISABLED (debugging only)")
	}

	if c.Auth.Enabled {
		c.validateAuth(fail)
	} else {
		warn("authorization is DISABLED (debugging only)")
	}

	if c.Metrics.Enabled() {
		c.validateMetrics(fail, warn)
	}

	if c.RequestState.MaxAge <= 0 {
		fail("request_state.max_age: must be positive")
	} else if c.RequestState.KeyLifetime < 2*c.RequestState.MaxAge {
		fail("request_state.key_lifetime: must be at least twice max_age (%v)", 2*c.RequestState.MaxAge)
	}

	c.validateHTTP(fail)

	if c.Inspector.Type == "" {
		fail("inspector.type: must not be empty")
	}

	c.validateBackends(fail, warn)
	c.validateAggregates(fail, warn)
	return errors.Join(errs...)
}

func (c *Config) validateAuth(fail func(string, ...any)) {
	a := &c.Auth
	if a.Issuer == "" {
		fail("auth.issuer: required when auth is enabled")
	} else if u, err := url.Parse(a.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
		fail("auth.issuer: must be an absolute https URL, got %q", a.Issuer)
	}
	if a.JWKSURI != "" {
		if u, err := url.Parse(a.JWKSURI); err != nil || u.Scheme != "https" || u.Host == "" {
			fail("auth.jwks_uri: must be an absolute https URL, got %q", a.JWKSURI)
		}
	}
	if len(a.Algorithms) == 0 {
		fail("auth.algorithms: at least one algorithm is required")
	}
	for _, alg := range a.Algorithms {
		if !slices.Contains(allowedAlgorithms, alg) {
			fail("auth.algorithms: %q is not allowed (allowed: %s)", alg, strings.Join(allowedAlgorithms, ", "))
		}
	}
	if a.CloseMargin < 0 {
		fail("auth.close_margin: must not be negative")
	}
	if a.JWKSRefresh <= 0 {
		fail("auth.jwks_refresh: must be positive")
	}
	if a.ClockSkew < 0 {
		fail("auth.clock_skew: must not be negative")
	}
}

func (c *Config) validateHTTP(fail func(string, ...any)) {
	h := &c.HTTP
	for _, d := range []struct {
		name string
		v    time.Duration
	}{
		{"grace_period", h.GracePeriod},
		{"idle_timeout", h.IdleTimeout},
		{"read_header_timeout", h.ReadHeaderTimeout},
		{"read_timeout", h.ReadTimeout},
	} {
		if d.v <= 0 {
			fail("http.%s: must be positive", d.name)
		}
	}
	if h.TCPKeepAlive.Idle < 0 || h.TCPKeepAlive.Interval < 0 || h.TCPKeepAlive.Count < 0 {
		fail("http.tcp_keepalive: values must not be negative")
	}
	if h.MaxRequestBody <= 0 {
		fail("http.max_request_body: must be positive")
	}

	if len(h.SupportedProtocolVersions) == 0 {
		fail("http.supported_protocol_versions: at least one version is required")
	}
	sdk := mcp.SupportedProtocolVersions()
	for _, v := range h.SupportedProtocolVersions {
		switch {
		case !slices.Contains(KnownProtocolVersions, v):
			fail("http.supported_protocol_versions: %q is not supported (supported: %s)", v, strings.Join(KnownProtocolVersions, ", "))
		case !slices.Contains(sdk, v):
			fail("http.supported_protocol_versions: %q is not supported by the MCP SDK", v)
		}
	}
	if !slices.Contains(h.SupportedProtocolVersions, h.PreferredProtocolVersion) {
		fail("http.preferred_protocol_version: %q is not in supported_protocol_versions", h.PreferredProtocolVersion)
	}
	if h.InsistDetection.RetryWindow <= 0 || h.InsistDetection.Remember <= 0 || h.InsistDetection.MaxEntries <= 0 {
		fail("http.insist_detection: retry_window, remember and max_entries must be positive")
	}
}

func (c *Config) validateBackends(fail, warn func(string, ...any)) {
	if len(c.Backends) == 0 {
		warn("no back ends configured")
	}
	names := map[string]string{}
	namespaces := map[string]string{}
	for _, b := range c.Backends {
		where := b.File
		if !ValidNamespace(b.Name) {
			fail("%s: name %q: only A-Z, a-z, 0-9, '_' and '-' are allowed", where, b.Name)
		} else if other, dup := names[b.Name]; dup {
			fail("%s: name %q is already used by %s", where, b.Name, other)
		} else {
			names[b.Name] = where
		}
		if b.Namespace != "" {
			if !ValidNamespace(b.Namespace) {
				fail("%s: namespace %q: only A-Z, a-z, 0-9, '_' and '-' are allowed", where, b.Namespace)
			} else if other, dup := namespaces[b.Namespace]; dup {
				fail("%s: namespace %q is already used by %s", where, b.Namespace, other)
			} else {
				namespaces[b.Namespace] = where
			}
		}

		switch b.Probe {
		case "eager":
		case "lazy":
			fail("%s: probe: lazy probing is not supported yet", where)
		default:
			fail("%s: probe: must be \"eager\", got %q", where, b.Probe)
		}
		if b.CacheTTL < 0 {
			fail("%s: cache_ttl: must not be negative", where)
		}

		switch b.Instructions.Mode {
		case InstructionsPassthrough, InstructionsDrop:
		case InstructionsReplace, InstructionsAppend:
			if b.Instructions.Text == "" {
				fail("%s: instructions.text: required for mode %q", where, b.Instructions.Mode)
			}
		default:
			fail("%s: instructions.mode: must be passthrough, replace, append or drop, got %q", where, b.Instructions.Mode)
		}

		if b.ElicitationReplay.Enabled && !c.isMember(b.Name) {
			warn("%s: elicitation_replay only takes effect for members of aggregates (2026-07-28 clients)", where)
		}
		if slices.Contains(b.ElicitationReplay.Tools, "") {
			fail("%s: elicitation_replay.tools: empty tool name", where)
		}
		if !b.Expose.Path && !c.isMember(b.Name) {
			warn("%s: expose.path is false and back end %q is no member of an aggregate, so it is not reachable", where, b.Name)
		}

		c.validateProcess(b, fail)
		if b.Expose.Path && c.Auth.Enabled {
			c.validateRouteAuth(&b.Auth, b.RoutePath(), b.File, fail, warn)
		}
	}
}

func (c *Config) validateProcess(b *Backend, fail func(string, ...any)) {
	p := &b.Process
	if p.Type != "stdio" {
		fail("%s: backend.type: must be \"stdio\", got %q", b.File, p.Type)
	}
	if p.Command == "" {
		fail("%s: backend.command: required", b.File)
	}
	if p.TerminateAfter <= 0 {
		fail("%s: backend.terminate_after: must be positive", b.File)
	}
	if p.MaxLineLength < 0 {
		fail("%s: backend.max_line_length: must not be negative", b.File)
	}
	if p.Stderr != StderrLog && p.Stderr != StderrDiscard {
		fail("%s: backend.stderr: must be \"log\" or \"discard\", got %q", b.File, p.Stderr)
	}
}

func (c *Config) isMember(backend string) bool {
	for _, a := range c.Aggregates {
		if slices.Contains(a.Members, backend) {
			return true
		}
	}
	return false
}

// validateAggregates checks the aggregated routes (D23, D41).
func (c *Config) validateAggregates(fail, warn func(string, ...any)) {
	backends := map[string]*Backend{}
	paths := map[string]string{}
	for _, b := range c.Backends {
		backends[b.Name] = b
		if p := b.RoutePath(); p != "" && b.Expose.Path {
			paths[p] = "back end " + b.Name
		}
	}
	names := map[string]bool{}
	for i := range c.Aggregates {
		a := &c.Aggregates[i]
		where := fmt.Sprintf("aggregates[%d]", i)
		if !ValidNamespace(a.Name) {
			fail("%s: name %q: only A-Z, a-z, 0-9, '_' and '-' are allowed", where, a.Name)
		} else if names[a.Name] {
			fail("%s: name %q is used twice", where, a.Name)
		}
		names[a.Name] = true
		if !strings.HasPrefix(a.Path, "/") || strings.ContainsAny(a.Path, "?#") {
			fail("%s: path %q: must be an absolute URL path", where, a.Path)
		} else if other, dup := paths[a.Path]; dup {
			fail("%s: path %q is already used by %s", where, a.Path, other)
		} else {
			paths[a.Path] = "aggregate " + a.Name
		}
		if len(a.Members) == 0 {
			fail("%s: members: at least one back end is required", where)
		}
		seen := map[string]bool{}
		for _, m := range a.Members {
			if backends[m] == nil {
				fail("%s: member %q is not a configured back end", where, m)
			} else if seen[m] {
				fail("%s: member %q is listed twice", where, m)
			}
			seen[m] = true
		}
		if c.Auth.Enabled {
			c.validateRouteAuth(&a.Auth, a.Path, where, fail, warn)
		}
	}
}

// validateRouteAuth checks the per-route protected-resource settings (D20)
// and derives the default RFC 9728 metadata URL. routePath may be "" if not
// known yet (default namespace).
func (c *Config) validateRouteAuth(a *RouteAuth, routePath, where string, fail, warn func(string, ...any)) {
	if a.Resource == "" {
		fail("%s: auth.resource: required when auth is enabled", where)
		return
	}
	u, err := url.Parse(a.Resource)
	wantScheme := "https"
	if !c.TLS.Enabled {
		wantScheme = "http"
	}
	if err != nil || u.Host == "" || u.Fragment != "" || u.Scheme != wantScheme {
		fail("%s: auth.resource: must be an absolute %s URL without fragment, got %q", where, wantScheme, a.Resource)
		return
	}
	if routePath != "" && strings.TrimSuffix(u.Path, "/") != routePath {
		warn("%s: auth.resource path %q differs from the route path %q", where, u.Path, routePath)
	}
	if a.ResourceMetadataURL == "" {
		a.ResourceMetadataURL = u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path
	} else if m, err := url.Parse(a.ResourceMetadataURL); err != nil || m.Host == "" || m.Scheme != wantScheme {
		fail("%s: auth.resource_metadata_url: must be an absolute %s URL, got %q", where, wantScheme, a.ResourceMetadataURL)
	}
}

// validateMetrics checks the metrics endpoint (D63). Certificate and key
// default to the main listener's.
func (c *Config) validateMetrics(fail, warn func(string, ...any)) {
	m := &c.Metrics
	host, _, err := net.SplitHostPort(m.Listen)
	if err != nil {
		fail("metrics.listen: %v", err)
		return
	}
	if _, port, _ := net.SplitHostPort(m.Listen); m.Listen == c.Listen && port != "0" {
		fail("metrics.listen: must differ from listen")
	}
	if m.TLS.Enabled {
		if m.TLS.Cert == "" && m.TLS.Key == "" {
			m.TLS.Cert, m.TLS.Key = c.TLS.Cert, c.TLS.Key
		}
		if m.TLS.Cert == "" || m.TLS.Key == "" {
			fail("metrics.tls: cert and key are required (the main listener has none)")
		}
	}
	hasAuth := m.Auth.ClientCA != "" || m.Auth.Bearer.Resource != ""
	if m.Auth.ClientCA != "" && !m.TLS.Enabled {
		fail("metrics.auth.client_ca: requires metrics.tls.enabled")
	}
	if b := m.Auth.Bearer; b.Resource != "" {
		if !c.Auth.Enabled {
			fail("metrics.auth.bearer: requires auth to be enabled (issuer and keys)")
		}
		if u, err := url.Parse(b.Resource); err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
			fail("metrics.auth.bearer.resource: must be an absolute URL without fragment, got %q", b.Resource)
		}
	}
	// Start-up safety net, as for the main listener (D48).
	if !isLoopback(host) && (!m.TLS.Enabled || !hasAuth) {
		fail("metrics.listen: TLS and client certificates or bearer tokens are required on the non-loopback address %q", m.Listen)
	} else if !hasAuth {
		warn("metrics endpoint %s has no authorization (loopback only)", m.Listen)
	}
}

// isLoopback reports whether host (from a listen address) is a loopback
// address. An empty host means all interfaces. Host names other than
// "localhost" are treated as non-loopback.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
