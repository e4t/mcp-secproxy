// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/e4t/mcp-secproxy/internal/config"
)

func writeTestConfig(t *testing.T, listen string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "backends.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	main := "listen: \"" + listen + "\"\ntls:\n  cert: c.pem\n  key: k.pem\nauth:\n  issuer: https://auth.example\n"
	backend := "auth:\n  resource: https://proxy.example/mcp/fs\nbackend:\n  command: /bin/true\nnamespace: fs\n"
	for name, content := range map[string]string{"secproxy.yaml": main, "backends.d/fs.yaml": backend} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "secproxy.yaml")
}

func TestRunCheck(t *testing.T) {
	path := writeTestConfig(t, ":8443")
	var out bytes.Buffer
	if code := run([]string{"-config", path, "-check"}, &out); code != 0 {
		t.Fatalf("exit code %d, output:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "configuration is valid") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}

func TestRunInvalidConfig(t *testing.T) {
	// --insecure-no-tls on a non-loopback address violates the safety net (D48).
	path := writeTestConfig(t, ":8443")
	var out bytes.Buffer
	if code := run([]string{"-config", path, "-check", "-insecure-no-tls"}, &out); code != 1 {
		t.Fatalf("exit code %d, want 1; output:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "TLS and auth must be enabled") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}

func TestRunUnknownInspector(t *testing.T) {
	path := writeTestConfig(t, ":8443")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("inspector:\n  type: nonexistent\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var out bytes.Buffer
	if code := run([]string{"-config", path, "-check"}, &out); code != 1 {
		t.Fatalf("exit code %d, want 1; output:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "unknown inspector") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}

func TestRunBadFlags(t *testing.T) {
	for _, args := range [][]string{{"-bogus"}, {"extra"}, {"-log-level", "loud"}, {"-log-format", "xml"}} {
		if code := run(args, io.Discard); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}

// fakeService records reloads and runs until its context is cancelled or it
// is told to fail.
type fakeService struct {
	mu      sync.Mutex
	reloads int
	fail    chan error
}

func (f *fakeService) Run(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-f.fail:
		return err
	}
}

func (f *fakeService) Reload(*config.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	return nil
}

func (f *fakeService) reloadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reloads
}

func TestRunServiceReload(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := &fakeService{fail: make(chan error)}
	hup := make(chan os.Signal, 1)
	loadErr := errors.New("broken")
	var loads int
	load := func() (*config.Config, error) {
		loads++
		if loads == 2 {
			return nil, loadErr // an invalid configuration must not be applied
		}
		return &config.Config{}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- runService(ctx, svc, hup, load, logger) }()

	for i := 0; i < 3; i++ {
		hup <- syscall.SIGHUP
	}
	deadline := time.Now().Add(5 * time.Second)
	for svc.reloadCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := svc.reloadCount(); got != 2 {
		t.Errorf("reloads = %d, want 2 (one of three loads failed)", got)
	}

	cancel()
	if err := <-result; err != nil {
		t.Errorf("runService after cancel = %v, want nil", err)
	}
}

func TestRunServiceFailure(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := &fakeService{fail: make(chan error, 1)}
	want := errors.New("listener failed")
	svc.fail <- want
	err := runService(context.Background(), svc, nil, nil, logger)
	if !errors.Is(err, want) {
		t.Errorf("runService = %v, want %v", err, want)
	}
}
