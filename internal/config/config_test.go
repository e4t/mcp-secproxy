// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const validMain = `
listen: ":8443"
tls:
  cert: /etc/mcp-secproxy/tls.crt
  key: /etc/mcp-secproxy/tls.key
auth:
  issuer: https://auth.example/realm
`

const validBackend = `
name: fs
namespace: fs
auth:
  resource: https://proxy.example/mcp/fs
  required_scopes: [mcp]
backend:
  command: /usr/bin/some-mcp-server
  args: [--stdio]
  env: { LANG: C.UTF-8 }
  max_line_length: 16MiB
`

// writeConfig creates a main file and the given back-end files in a
// temporary directory and returns the path of the main file.
func writeConfig(t *testing.T, main string, backends map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "backends.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range backends {
		if err := os.WriteFile(filepath.Join(dir, "backends.d", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "secproxy.yaml")
	if err := os.WriteFile(path, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadValid(t *testing.T) {
	path := writeConfig(t, validMain, map[string]string{
		"fs.yaml":      validBackend,
		"fs.yaml~":     "garbage: [",
		".hidden.yaml": "garbage: [",
		"README":       "not a config",
	})
	cfg, err := Load(path, Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings)
	}

	// Defaults (§7).
	if !cfg.TLS.Enabled || !cfg.Auth.Enabled {
		t.Error("TLS and auth must be enabled by default")
	}
	if cfg.Auth.CloseMargin != 5*time.Second {
		t.Errorf("close_margin = %v, want 5s", cfg.Auth.CloseMargin)
	}
	if cfg.HTTP.IdleTimeout != 120*time.Second || cfg.HTTP.GracePeriod != 5*time.Minute {
		t.Errorf("unexpected http defaults: %+v", cfg.HTTP)
	}
	if cfg.HTTP.PreferredProtocolVersion != ProtocolVersion20251125 {
		t.Errorf("preferred version = %q", cfg.HTTP.PreferredProtocolVersion)
	}
	if cfg.HTTP.MaxRequestBody != 4<<20 {
		t.Errorf("max_request_body = %d", cfg.HTTP.MaxRequestBody)
	}
	if cfg.Inspector.Type != "passthrough" {
		t.Errorf("inspector.type = %q", cfg.Inspector.Type)
	}

	if len(cfg.Backends) != 1 {
		t.Fatalf("got %d back ends, want 1", len(cfg.Backends))
	}
	b := cfg.Backends[0]
	if b.RoutePath() != "/mcp/fs" {
		t.Errorf("route path = %q", b.RoutePath())
	}
	if !b.Expose.Path || b.Probe != "eager" || b.Instructions.Mode != InstructionsPassthrough {
		t.Errorf("unexpected back-end defaults: %+v", b)
	}
	if b.Process.MaxLineLength != 16<<20 || b.Process.TerminateAfter != 5*time.Second {
		t.Errorf("unexpected process settings: %+v", b.Process)
	}
	if want := "https://proxy.example/.well-known/oauth-protected-resource/mcp/fs"; b.Auth.ResourceMetadataURL != want {
		t.Errorf("resource_metadata_url = %q, want %q", b.Auth.ResourceMetadataURL, want)
	}
}

func TestBackendNameDefaultsToFileName(t *testing.T) {
	backend := strings.Replace(validBackend, "name: fs\n", "", 1)
	cfg, err := Load(writeConfig(t, validMain, map[string]string{"files.yml": backend}), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Backends[0].Name; got != "files" {
		t.Errorf("name = %q, want %q", got, "files")
	}
}

func TestListOverridesDefaults(t *testing.T) {
	main := validMain + "  algorithms: [ES384]\n"
	cfg, err := Load(writeConfig(t, main, map[string]string{"fs.yaml": validBackend}), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Equal(cfg.Auth.Algorithms, []string{"ES384"}) {
		t.Errorf("algorithms = %v, want [ES384]", cfg.Auth.Algorithms)
	}
}

func TestSafetyNet(t *testing.T) {
	// D48: TLS or auth disabled is only allowed on loopback addresses.
	backends := map[string]string{"fs.yaml": strings.Replace(validBackend, "https://", "http://", 1)}
	for _, tc := range []struct {
		listen string
		ov     Overrides
		ok     bool
	}{
		{":8443", Overrides{DisableTLS: true}, false},
		{"0.0.0.0:8443", Overrides{DisableAuth: true}, false},
		{"192.0.2.1:8443", Overrides{DisableTLS: true, DisableAuth: true}, false},
		{"proxy.example:8443", Overrides{DisableAuth: true}, false},
		{"127.0.0.1:8443", Overrides{DisableTLS: true}, true},
		{"[::1]:8443", Overrides{DisableTLS: true, DisableAuth: true}, true},
		{"localhost:8443", Overrides{DisableTLS: true}, true},
	} {
		main := strings.Replace(validMain, `":8443"`, `"`+tc.listen+`"`, 1)
		cfg, err := Load(writeConfig(t, main, backends), tc.ov)
		if tc.ok != (err == nil) {
			t.Errorf("listen %q, %+v: err = %v, want ok = %v", tc.listen, tc.ov, err, tc.ok)
			continue
		}
		if tc.ok && len(cfg.Warnings) == 0 {
			t.Errorf("listen %q, %+v: expected a warning about disabled security", tc.listen, tc.ov)
		}
	}
}

func TestValidationErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		main    string
		backend string
		want    string
	}{
		{"unknown key", validMain + "bogus: 1\n", validBackend, "field bogus not found"},
		{"missing cert", strings.Replace(validMain, "  cert: /etc/mcp-secproxy/tls.crt\n", "", 1), validBackend, "cert and key are required"},
		{"missing issuer", strings.Replace(validMain, "  issuer: https://auth.example/realm\n", "", 1), validBackend, "auth.issuer: required"},
		{"http issuer", strings.Replace(validMain, "https://auth.example", "http://auth.example", 1), validBackend, "absolute https URL"},
		{"forbidden algorithm", validMain + "  algorithms: [HS256]\n", validBackend, `"HS256" is not allowed`},
		{"none algorithm", validMain + "  algorithms: [none]\n", validBackend, `"none" is not allowed`},
		{"key lifetime", validMain + "request_state:\n  max_age: 40m\n", validBackend, "at least twice max_age"},
		{"old version", validMain + "http:\n  supported_protocol_versions: [\"2025-06-18\"]\n  preferred_protocol_version: \"2025-06-18\"\n", validBackend, `"2025-06-18" is not supported`},
		{"preferred not supported", validMain + "http:\n  supported_protocol_versions: [\"2026-07-28\"]\n", validBackend, "not in supported_protocol_versions"},
		{"bad size", validMain + "http:\n  max_request_body: 4XB\n", validBackend, "invalid size"},
		{"bad namespace", validMain, strings.Replace(validBackend, "namespace: fs", "namespace: f.s", 1), `namespace "f.s"`},
		{"missing command", validMain, strings.Replace(validBackend, "  command: /usr/bin/some-mcp-server\n", "", 1), "backend.command: required"},
		{"missing resource", validMain, strings.Replace(validBackend, "  resource: https://proxy.example/mcp/fs\n", "", 1), "auth.resource: required"},
		{"resource fragment", validMain, strings.Replace(validBackend, "/mcp/fs", "/mcp/fs#x", 1), "without fragment"},
		{"lazy probe", validMain, validBackend + "probe: lazy\n", "lazy probing is not supported yet"},
		{"replace without text", validMain, validBackend + "instructions:\n  mode: replace\n", "instructions.text: required"},
		{"bad stderr", validMain, strings.Replace(validBackend, "backend:\n", "backend:\n  stderr: file\n", 1), `backend.stderr`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.main, map[string]string{"fs.yaml": tc.backend}), Overrides{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestDuplicateNamespaces(t *testing.T) {
	other := strings.Replace(validBackend, "name: fs", "name: fs2", 1)
	_, err := Load(writeConfig(t, validMain, map[string]string{"fs.yaml": validBackend, "fs2.yaml": other}), Overrides{})
	if err == nil || !strings.Contains(err.Error(), `namespace "fs" is already used`) {
		t.Errorf("err = %v, want duplicate namespace error", err)
	}
}

func TestWarnings(t *testing.T) {
	backend := validBackend + "elicitation_replay:\n  enabled: true\n"
	backend = strings.Replace(backend, "/mcp/fs", "/mcp/files", 1)
	cfg, err := Load(writeConfig(t, validMain, map[string]string{"fs.yaml": backend}), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	all := strings.Join(cfg.Warnings, "\n")
	for _, want := range []string{"elicitation_replay only takes effect for members of aggregates", `differs from the route path "/mcp/fs"`} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings %q do not contain %q", all, want)
		}
	}
}

func TestParseByteSize(t *testing.T) {
	for in, want := range map[string]ByteSize{
		"0": 0, "1024": 1024, "512B": 512, "4KiB": 4096, "4 MiB": 4 << 20,
		"1GiB": 1 << 30, "2KB": 2000, "3MB": 3000000, "1GB": 1000000000,
	} {
		got, err := ParseByteSize(in)
		if err != nil || got != want {
			t.Errorf("ParseByteSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "-1", "MiB", "1.5MiB", "10TB", "99999999999GiB"} {
		if _, err := ParseByteSize(in); err == nil {
			t.Errorf("ParseByteSize(%q): expected error", in)
		}
	}
}

func TestAggregates(t *testing.T) {
	agg := func(body string) string { return validMain + "aggregates:\n" + body }
	valid := agg(`  - name: all
    path: /mcp/all
    members: [fs, git]
    title: All tools
    auth:
      resource: https://proxy.example/mcp/all
`)
	git := strings.Replace(strings.Replace(validBackend, "name: fs", "name: git", 1), "namespace: fs", "namespace: git", 1)
	git = strings.Replace(git, "/mcp/fs", "/mcp/git", 1) + "expose:\n  path: false\n"
	backends := map[string]string{"fs.yaml": validBackend, "git.yaml": git}

	cfg, err := Load(writeConfig(t, valid, backends), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings (git is reachable through the aggregate): %v", cfg.Warnings)
	}
	a := cfg.Aggregates[0]
	if a.Title != "All tools" || a.Auth.ResourceMetadataURL != "https://proxy.example/.well-known/oauth-protected-resource/mcp/all" {
		t.Errorf("aggregate: %+v", a)
	}

	for _, tc := range []struct{ name, main, want string }{
		{"unknown member", agg("  - name: all\n    path: /mcp/all\n    members: [fs, nope]\n    auth: {resource: https://proxy.example/mcp/all}\n"), `member "nope" is not a configured back end`},
		{"duplicate member", agg("  - name: all\n    path: /mcp/all\n    members: [fs, fs]\n    auth: {resource: https://proxy.example/mcp/all}\n"), `member "fs" is listed twice`},
		{"no members", agg("  - name: all\n    path: /mcp/all\n    members: []\n    auth: {resource: https://proxy.example/mcp/all}\n"), "at least one back end"},
		{"path collision", agg("  - name: all\n    path: /mcp/fs\n    members: [fs]\n    auth: {resource: https://proxy.example/mcp/fs}\n"), `path "/mcp/fs" is already used by back end fs`},
		{"relative path", agg("  - name: all\n    path: mcp/all\n    members: [fs]\n    auth: {resource: https://proxy.example/mcp/all}\n"), "must be an absolute URL path"},
		{"bad name", agg("  - name: a.b\n    path: /mcp/all\n    members: [fs]\n    auth: {resource: https://proxy.example/mcp/all}\n"), `name "a.b"`},
		{"duplicate name", agg("  - name: all\n    path: /mcp/all\n    members: [fs]\n    auth: {resource: https://proxy.example/mcp/all}\n  - name: all\n    path: /mcp/all2\n    members: [fs]\n    auth: {resource: https://proxy.example/mcp/all2}\n"), "used twice"},
		{"missing resource", agg("  - name: all\n    path: /mcp/all\n    members: [fs]\n"), "aggregates[0]: auth.resource: required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.main, backends), Overrides{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestMetricsConfig(t *testing.T) {
	backends := map[string]string{"fs.yaml": validBackend}
	loopbackMain := strings.Replace(validMain, `":8443"`, `"127.0.0.1:8443"`, 1)
	noAuthMain := "listen: \"127.0.0.1:8443\"\ntls: {cert: /etc/c.pem, key: /etc/k.pem}\nauth: {enabled: false}\n"
	for _, tc := range []struct {
		name    string
		main    string // default validMain
		metrics string
		ov      Overrides
		err     string // "" = valid
		warn    bool
	}{
		{"disabled", "", "", Overrides{}, "", false},
		{"loopback without auth", "", "metrics: {listen: 127.0.0.1:9464}", Overrides{}, "", true},
		{"non-loopback without TLS", "", "metrics: {listen: ':9464', auth: {bearer: {resource: https://proxy.example/metrics}}}", Overrides{}, "TLS and client certificates or bearer tokens", false},
		{"non-loopback without auth", "", "metrics: {listen: ':9464', tls: {enabled: true}}", Overrides{}, "TLS and client certificates or bearer tokens", false},
		{"non-loopback with TLS and bearer", "", "metrics: {listen: ':9464', tls: {enabled: true}, auth: {bearer: {resource: https://proxy.example/metrics, required_scopes: [metrics]}}}", Overrides{}, "", false},
		{"non-loopback with TLS and mTLS", "", "metrics: {listen: ':9464', tls: {enabled: true}, auth: {client_ca: /etc/ca.pem}}", Overrides{}, "", false},
		{"client_ca without TLS", "", "metrics: {listen: 127.0.0.1:9464, auth: {client_ca: /etc/ca.pem}}", Overrides{}, "requires metrics.tls.enabled", false},
		{"bearer requires auth", noAuthMain, "metrics: {listen: 127.0.0.1:9464, auth: {bearer: {resource: https://proxy.example/metrics}}}", Overrides{}, "requires auth to be enabled", false},
		{"--insecure-no-auth clears metrics auth", loopbackMain, "metrics: {listen: 127.0.0.1:9464, auth: {bearer: {resource: https://proxy.example/metrics}}}", Overrides{DisableAuth: true}, "", true},
		{"--insecure-no-tls off loopback", loopbackMain, "metrics: {listen: ':9464', tls: {enabled: true}, auth: {bearer: {resource: https://proxy.example/metrics}}}", Overrides{DisableTLS: true}, "metrics.listen: TLS and", false},
		{"bad resource", "", "metrics: {listen: 127.0.0.1:9464, auth: {bearer: {resource: metrics}}}", Overrides{}, "must be an absolute URL", false},
		{"same listener", "", "metrics: {listen: ':8443'}", Overrides{}, "must differ from listen", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := tc.main
			if main == "" {
				main = validMain
			}
			cfg, err := Load(writeConfig(t, main+tc.metrics+"\n", backends), tc.ov)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			gotWarn := slices.ContainsFunc(cfg.Warnings, func(w string) bool { return strings.Contains(w, "metrics endpoint") })
			if gotWarn != tc.warn {
				t.Errorf("warnings %v, want metrics warning = %v", cfg.Warnings, tc.warn)
			}
			if cfg.Metrics.TLS.Enabled && cfg.Metrics.TLS.Cert != "/etc/mcp-secproxy/tls.crt" {
				t.Errorf("metrics TLS cert %q, want the main listener's", cfg.Metrics.TLS.Cert)
			}
		})
	}
}
