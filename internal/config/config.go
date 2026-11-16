// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package config loads and validates the mcp-secproxy configuration: a main
// file with global settings plus one file per back end in a configuration
// directory (DESIGN.md §7, D24).
package config

import (
	"time"
)

// Protocol versions the proxy understands (D22, D45). Older versions are
// rejected.
const (
	ProtocolVersion20251125 = "2025-11-25"
	ProtocolVersion20260728 = "2026-07-28"
)

// KnownProtocolVersions lists the protocol versions the proxy understands,
// newest first.
var KnownProtocolVersions = []string{ProtocolVersion20260728, ProtocolVersion20251125}

// Config is the complete, validated configuration.
type Config struct {
	Listen       string       `yaml:"listen"`
	TLS          TLS          `yaml:"tls"`
	Auth         Auth         `yaml:"auth"`
	RequestState RequestState `yaml:"request_state"`
	HTTP         HTTP         `yaml:"http"`
	BackendsDir  string       `yaml:"backends_dir"`
	Aggregates   []Aggregate  `yaml:"aggregates"`
	Inspector    Inspector    `yaml:"inspector"`
	Metrics      Metrics      `yaml:"metrics"`

	// Path is the main configuration file the configuration was loaded from.
	Path string `yaml:"-"`
	// Backends holds the back ends loaded from BackendsDir, sorted by name.
	Backends []*Backend `yaml:"-"`
	// Warnings collects non-fatal findings for the caller to log.
	Warnings []string `yaml:"-"`
}

// TLS configures the HTTP front end's TLS (default on, D6).
type TLS struct {
	Enabled    bool   `yaml:"enabled"`
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	MinVersion string `yaml:"min_version"`
}

// Auth configures OAuth2 bearer-token authorization (default on, D6) and the
// reference JWT verifier (D53). Resource settings are per route.
type Auth struct {
	Enabled bool `yaml:"enabled"`
	// CloseMargin: streams and sessions are closed this long before their
	// token expires (§6.1, D32).
	CloseMargin time.Duration `yaml:"close_margin"`
	Issuer      string        `yaml:"issuer"`
	// JWKSURI is optional; by default it is discovered from the issuer's
	// RFC 8414 / OIDC metadata.
	JWKSURI     string        `yaml:"jwks_uri"`
	Algorithms  []string      `yaml:"algorithms"`
	JWKSRefresh time.Duration `yaml:"jwks_refresh"`
	ClockSkew   time.Duration `yaml:"clock_skew"`
}

// RequestState configures cancel and replay tokens (D47, D49).
type RequestState struct {
	// MaxAge is the validity of a requestState token (E).
	MaxAge time.Duration `yaml:"max_age"`
	// KeyLifetime is the lifetime of a signing key (L); must be >= 2*MaxAge.
	KeyLifetime time.Duration `yaml:"key_lifetime"`
}

// HTTP configures the HTTP front end (§7, §7.1).
type HTTP struct {
	GracePeriod                  time.Duration   `yaml:"grace_period"`
	IdleTimeout                  time.Duration   `yaml:"idle_timeout"`
	ReadHeaderTimeout            time.Duration   `yaml:"read_header_timeout"`
	ReadTimeout                  time.Duration   `yaml:"read_timeout"`
	TCPKeepAlive                 TCPKeepAlive    `yaml:"tcp_keepalive"`
	MaxRequestBody               ByteSize        `yaml:"max_request_body"`
	LocalhostRebindingProtection bool            `yaml:"localhost_rebinding_protection"`
	SupportedProtocolVersions    []string        `yaml:"supported_protocol_versions"`
	PreferredProtocolVersion     string          `yaml:"preferred_protocol_version"`
	InsistDetection              InsistDetection `yaml:"insist_detection"`
}

// TCPKeepAlive configures TCP keepalive probes on accepted connections.
type TCPKeepAlive struct {
	Idle     time.Duration `yaml:"idle"`
	Interval time.Duration `yaml:"interval"`
	Count    int           `yaml:"count"`
}

// InsistDetection configures recognition of clients that insist on the
// non-preferred protocol version (D45).
type InsistDetection struct {
	RetryWindow time.Duration `yaml:"retry_window"`
	Remember    time.Duration `yaml:"remember"`
	// MaxEntries bounds the tracker; when full, the oldest record is
	// evicted (D62).
	MaxEntries int `yaml:"max_entries"`
}

// Aggregate is an aggregated route: several back ends ("members") behind one
// endpoint with namespaced tools, prompts and resources (D23).
type Aggregate struct {
	Name string `yaml:"name"`
	// Path is the endpoint, e.g. /mcp/all.
	Path string `yaml:"path"`
	// Members are back-end names; their order decides conflicting resource
	// URIs (D39).
	Members []string  `yaml:"members"`
	Auth    RouteAuth `yaml:"auth"`
	// Title and Description are reported in serverInfo (D60); the default
	// description lists the members.
	Title       string `yaml:"title"`
	Description string `yaml:"description"`
}

// Metrics configures the metrics endpoint (D63): Prometheus text format at
// /metrics on a listener of its own.
type Metrics struct {
	// Listen is the address of the metrics listener; empty disables it.
	Listen string      `yaml:"listen"`
	TLS    MetricsTLS  `yaml:"tls"`
	Auth   MetricsAuth `yaml:"auth"`
}

// MetricsTLS configures TLS on the metrics listener.
type MetricsTLS struct {
	Enabled bool `yaml:"enabled"`
	// Cert and Key default to the main listener's.
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// MetricsAuth configures who may scrape. Either method suffices; without
// any, everyone may (loopback only).
type MetricsAuth struct {
	// ClientCA is a PEM file of CA certificates; a client certificate
	// verified against it grants access (mTLS, requires TLS).
	ClientCA string        `yaml:"client_ca"`
	Bearer   MetricsBearer `yaml:"bearer"`
}

// MetricsBearer configures JWT bearer tokens for scraping, verified like
// route tokens (same issuer and keys).
type MetricsBearer struct {
	// Resource is the endpoint's identifier, required in the token's aud;
	// empty disables bearer tokens.
	Resource       string   `yaml:"resource"`
	RequiredScopes []string `yaml:"required_scopes"`
}

// Enabled reports whether the metrics endpoint is enabled.
func (m *Metrics) Enabled() bool { return m.Listen != "" }

// Inspector selects the compiled-in inspector (D54).
type Inspector struct {
	Type string `yaml:"type"`
	// Settings are passed to the inspector unchanged.
	Settings map[string]any `yaml:"settings"`
}

// Backend is the configuration of one back-end MCP server, loaded from its
// own file (D24).
type Backend struct {
	Name string `yaml:"name"`
	// Namespace is the path segment and aggregation prefix (D25, D37). If
	// empty it defaults to the server name reported by the probe.
	Namespace            string            `yaml:"namespace"`
	Expose               Expose            `yaml:"expose"`
	Probe                string            `yaml:"probe"`
	CacheTTL             time.Duration     `yaml:"cache_ttl"`
	Instructions         Instructions      `yaml:"instructions"`
	FilterHiddenMentions bool              `yaml:"filter_hidden_mentions"`
	ElicitationReplay    ElicitationReplay `yaml:"elicitation_replay"`
	Auth                 RouteAuth         `yaml:"auth"`
	Process              Process           `yaml:"backend"`

	// File is the configuration file the back end was loaded from.
	File string `yaml:"-"`
}

// Expose controls how a back end is offered to clients (D41).
type Expose struct {
	// Path offers the back end on its own endpoint at /mcp/<namespace>.
	Path bool `yaml:"path"`
}

// Instruction modes (D50).
const (
	InstructionsPassthrough = "passthrough"
	InstructionsReplace     = "replace"
	InstructionsAppend      = "append"
	InstructionsDrop        = "drop"
)

// Instructions configures the base text of a back end's instructions (D50).
type Instructions struct {
	Mode string `yaml:"mode"`
	Text string `yaml:"text"`
}

// ElicitationReplay configures cancel and replay (D47, D64): elicitations of
// an old member answered by 2026-07-28 clients on aggregated routes.
type ElicitationReplay struct {
	Enabled bool `yaml:"enabled"`
	// Tools are enabled in addition to those annotated readOnlyHint or
	// idempotentHint.
	Tools []string `yaml:"tools"`
	// URLMode also replays URL-mode elicitations; form mode is always
	// replayed.
	URLMode bool `yaml:"url_mode"`
}

// RouteAuth holds the per-route OAuth protected-resource settings (D20).
type RouteAuth struct {
	// Resource is the route's canonical URI; tokens must carry it in aud.
	Resource string `yaml:"resource"`
	// ResourceMetadataURL defaults to the RFC 9728 well-known URL derived
	// from Resource.
	ResourceMetadataURL string   `yaml:"resource_metadata_url"`
	RequiredScopes      []string `yaml:"required_scopes"`
}

// Stderr handling of back-end processes.
const (
	StderrLog     = "log"
	StderrDiscard = "discard"
)

// Process describes how a back end is started (§3.2).
type Process struct {
	Type    string            `yaml:"type"`
	Command string            `yaml:"command"`
	Args    []string          `yaml:"args"`
	Env     map[string]string `yaml:"env"`
	Workdir string            `yaml:"workdir"`
	// TerminateAfter: SIGTERM this long after closing stdin.
	TerminateAfter time.Duration `yaml:"terminate_after"`
	MaxLineLength  ByteSize      `yaml:"max_line_length"`
	Stderr         string        `yaml:"stderr"`
}

// RoutePath returns the path of the back end's own endpoint (D41), or "" if
// the namespace is not known yet.
func (b *Backend) RoutePath() string {
	if b.Namespace == "" {
		return ""
	}
	return "/mcp/" + b.Namespace
}

// defaultConfig returns the main configuration with all defaults (§7).
func defaultConfig() *Config {
	return &Config{
		Listen: ":8443",
		TLS: TLS{
			Enabled:    true,
			MinVersion: "1.3",
		},
		Auth: Auth{
			Enabled:     true,
			CloseMargin: 5 * time.Second,
			Algorithms:  []string{"RS256", "ES256", "EdDSA"},
			JWKSRefresh: time.Hour,
		},
		RequestState: RequestState{
			MaxAge:      15 * time.Minute,
			KeyLifetime: time.Hour,
		},
		HTTP: HTTP{
			GracePeriod:       5 * time.Minute,
			IdleTimeout:       120 * time.Second,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			TCPKeepAlive: TCPKeepAlive{
				Idle:     30 * time.Second,
				Interval: 10 * time.Second,
				Count:    3,
			},
			MaxRequestBody:               4 << 20,
			LocalhostRebindingProtection: true,
			SupportedProtocolVersions:    []string{ProtocolVersion20260728, ProtocolVersion20251125},
			PreferredProtocolVersion:     ProtocolVersion20251125,
			InsistDetection: InsistDetection{
				RetryWindow: 60 * time.Second,
				Remember:    24 * time.Hour,
				MaxEntries:  10000,
			},
		},
		BackendsDir: "backends.d",
		Inspector:   Inspector{Type: "passthrough"},
	}
}

// defaultBackend returns a back-end configuration with all defaults (§7).
func defaultBackend() *Backend {
	return &Backend{
		Expose:       Expose{Path: true},
		Probe:        "eager",
		Instructions: Instructions{Mode: InstructionsPassthrough},
		Process: Process{
			Type:           "stdio",
			TerminateAfter: 5 * time.Second,
			Stderr:         StderrLog,
		},
	}
}
