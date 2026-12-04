// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
	"github.com/e4t/mcp-secproxy/internal/testissuer"
)

func TestMain(m *testing.M) {
	testbackend.MaybeRun()
	os.Exit(m.Run())
}

const (
	resource    = "https://proxy.test/mcp/fs"
	aggResource = "https://proxy.test/mcp/all"
	v2025       = config.ProtocolVersion20251125
	v2026       = config.ProtocolVersion20260728
)

func testLogger() *slog.Logger {
	if os.Getenv("PROXY_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// recorder is a configurable inspector recording what it sees.
type recorder struct {
	inspect.PassThrough
	mu     sync.Mutex
	closes int
	cred   func(inspect.CredentialUpdate) (inspect.Verdict, error)
	policy func(inspect.SessionContext, *inspect.Message) (inspect.Verdict, error)
}

func (r *recorder) Inspect(_ context.Context, s inspect.SessionContext, m *inspect.Message) (inspect.Verdict, error) {
	if r.policy != nil {
		return r.policy(s, m)
	}
	return inspect.Allowed, nil
}

func (r *recorder) OnCredentialUpdate(_ context.Context, _ inspect.SessionContext, u inspect.CredentialUpdate) (inspect.Verdict, error) {
	if r.cred != nil {
		return r.cred(u)
	}
	return inspect.Allowed, nil
}

func (r *recorder) OnSessionClose(context.Context, inspect.SessionContext, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closes++
}

func (r *recorder) closeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closes
}

type envOptions struct {
	settings    map[string]string // test back-end settings
	preferred   string
	closeMargin time.Duration
	// aggregate adds a new-only back end "git" and an old-only back end
	// "old" (no own endpoints), and an aggregate "all" of fs (both
	// versions), git and old at /mcp/all.
	aggregate bool
	// aggMembers overrides the aggregate's members.
	aggMembers []string
	// metrics, if set, returns the metrics section; dir is the
	// configuration directory, e.g. for a client CA file.
	metrics func(dir string) map[string]any
	// replay makes the aggregate's old member interactive, with cancel
	// and replay enabled for its tool "ask".
	replay bool
	// policy is the inspector's message policy.
	policy func(inspect.SessionContext, *inspect.Message) (inspect.Verdict, error)
}

// env is a running proxy with a test authorization server and back end.
type env struct {
	t      *testing.T
	srv    *Server
	url    string // the route's endpoint
	base   string // https://host:port
	issuer *testissuer.Issuer
	rec    *recorder
	pool   *x509.CertPool
	dir    string // configuration directory with tls.crt and tls.key
	done   chan error
}

func newEnv(t *testing.T, o envOptions) *env {
	t.Helper()
	ti := testissuer.New(t, false)
	dir := t.TempDir()
	certFile, keyFile, pool := selfSignedCert(t, dir)

	backendCfg := map[string]any{
		"name":      "fs",
		"namespace": "fs",
		"auth":      map[string]any{"resource": resource, "required_scopes": []string{"mcp"}},
		"backend": map[string]any{
			"command":         os.Args[0],
			"env":             testbackend.Env(o.settings),
			"terminate_after": "2s",
			"stderr":          "discard",
		},
	}
	preferred := o.preferred
	if preferred == "" {
		preferred = v2025
	}
	margin := o.closeMargin
	if margin == 0 {
		margin = 5 * time.Second
	}
	mainCfg := map[string]any{
		"listen": "127.0.0.1:0",
		"tls":    map[string]any{"cert": certFile, "key": keyFile},
		"auth":   map[string]any{"issuer": ti.URL(), "close_margin": margin.String()},
		"http":   map[string]any{"preferred_protocol_version": preferred, "grace_period": "1m"},
	}
	if o.metrics != nil {
		mainCfg["metrics"] = o.metrics(dir)
	}
	os.Mkdir(filepath.Join(dir, "backends.d"), 0o755)
	writeYAML(t, filepath.Join(dir, "backends.d", "fs.yaml"), backendCfg)
	if o.aggregate {
		for name, version := range map[string]string{"git": v2026, "old": v2025} {
			settings := map[string]string{testbackend.EnvVersions: version}
			member := map[string]any{
				"name":      name,
				"namespace": name,
				"expose":    map[string]any{"path": false},
			}
			if name == "old" && o.replay {
				settings[testbackend.EnvInteractive] = "1"
				member["elicitation_replay"] = map[string]any{"enabled": true, "tools": []string{"ask"}}
			}
			member["backend"] = map[string]any{
				"command":         os.Args[0],
				"env":             testbackend.Env(settings),
				"terminate_after": "2s",
				"stderr":          "discard",
			}
			writeYAML(t, filepath.Join(dir, "backends.d", name+".yaml"), member)
		}
		members := o.aggMembers
		if members == nil {
			members = []string{"fs", "git", "old"}
		}
		mainCfg["aggregates"] = []any{map[string]any{
			"name":    "all",
			"path":    "/mcp/all",
			"members": members,
			"auth":    map[string]any{"resource": aggResource, "required_scopes": []string{"mcp"}},
		}}
	}
	writeYAML(t, filepath.Join(dir, "secproxy.yaml"), mainCfg)

	cfg, err := config.Load(filepath.Join(dir, "secproxy.yaml"), config.Overrides{})
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	rec := &recorder{policy: o.policy}
	srv, err := New(cfg, rec, testLogger(), WithJWKSClient(ti.Client()))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &env{t: t, srv: srv, issuer: ti, rec: rec, pool: pool, dir: dir, done: make(chan error, 1)}
	go func() { e.done <- srv.Run(ctx) }()
	select {
	case <-srv.Ready():
	case err := <-e.done:
		t.Fatalf("Run: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("proxy did not start")
	}
	t.Cleanup(func() {
		cancel()
		<-e.done
	})
	e.base = "https://" + srv.Addr().String()
	e.url = e.base + "/mcp/fs"
	return e
}

func writeYAML(t *testing.T, path string, v any) {
	t.Helper()
	data, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// selfSignedCert writes a certificate for 127.0.0.1 and returns a pool
// trusting it.
func selfSignedCert(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mcp-secproxy test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

// token returns a signed access token for the route; mod adjusts the claims.
func (e *env) token(mod func(map[string]any)) string { return e.tokenFor(resource, mod) }

// tokenFor returns a signed access token for the resource aud.
func (e *env) tokenFor(aud string, mod func(map[string]any)) string {
	c := e.issuer.Claims(aud)
	c["jti"] = rand.Text()
	if mod != nil {
		mod(c)
	}
	return e.issuer.Sign("rsa1", "at+jwt", c)
}

// bearer is an http.RoundTripper adding a switchable bearer token.
type bearer struct {
	token atomic.Value
	base  http.RoundTripper
}

func (b *bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if tok, _ := b.token.Load().(string); tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	return b.base.RoundTrip(r)
}

// httpClient returns a client trusting the proxy, with a switchable token.
func (e *env) httpClient(token string) (*http.Client, *bearer) {
	b := &bearer{base: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool}}}
	b.token.Store(token)
	return &http.Client{Transport: b}, b
}

// connect connects an SDK client with the given protocol version.
func (e *env) connect(version string, opts *mcp.ClientOptions) (*mcp.ClientSession, *bearer) {
	e.t.Helper()
	return e.connectTo(e.url, e.token(nil), version, opts)
}

// connectTo connects an SDK client to endpoint with the given token.
func (e *env) connectTo(endpoint, token, version string, opts *mcp.ClientOptions) (*mcp.ClientSession, *bearer) {
	e.t.Helper()
	hc, b := e.httpClient(token)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-client", Version: "1.0"}, opts).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: hc}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		e.t.Fatalf("Connect(%s): %v", version, err)
	}
	e.t.Cleanup(func() { cs.Close() })
	return cs, b
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
