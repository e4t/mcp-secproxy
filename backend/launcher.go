// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package backend starts back-end MCP servers, probes their supported
// protocol versions and catalogs, and caches the results (DESIGN.md §3.2,
// §4.8.2, §4.8.2a).
package backend

import (
	"bytes"
	"context"
	"log/slog"
	"os/exec"
	"sort"
	"sync"

	"github.com/e4t/mcp-secproxy/internal/config"
)

// Launcher creates the command for a back-end process. It is the hook for
// process hardening (D34); M1 uses ExecLauncher.
type Launcher interface {
	Command(ctx context.Context, name string, p config.Process) (*exec.Cmd, error)
}

// ExecLauncher starts back ends with a simple exec (D34): an explicit
// environment (nothing is inherited), an optional working directory, and
// stderr either logged or discarded.
type ExecLauncher struct {
	Logger *slog.Logger
}

// Command implements Launcher.
func (l ExecLauncher) Command(_ context.Context, name string, p config.Process) (*exec.Cmd, error) {
	// No CommandContext: the process lifetime is managed by the MCP
	// transport, which closes stdin, then sends SIGTERM and SIGKILL.
	cmd := exec.Command(p.Command, p.Args...)
	// A non-nil, possibly empty, environment: nothing is inherited.
	cmd.Env = make([]string, 0, len(p.Env))
	for _, k := range sortedKeys(p.Env) {
		cmd.Env = append(cmd.Env, k+"="+p.Env[k])
	}
	cmd.Dir = p.Workdir
	if p.Stderr == config.StderrLog {
		logger := l.Logger
		if logger == nil {
			logger = slog.Default()
		}
		cmd.Stderr = &lineLogger{logger: logger, backend: name}
	}
	return cmd, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// maxStderrLine bounds a logged stderr line; longer lines are split.
const maxStderrLine = 4096

// lineLogger logs a back end's stderr line by line.
type lineLogger struct {
	logger  *slog.Logger
	backend string

	mu  sync.Mutex
	buf []byte
}

func (l *lineLogger) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			if len(l.buf) >= maxStderrLine {
				l.emit(l.buf[:maxStderrLine])
				l.buf = l.buf[maxStderrLine:]
				continue
			}
			return len(p), nil
		}
		l.emit(l.buf[:i])
		l.buf = l.buf[i+1:]
	}
}

func (l *lineLogger) emit(line []byte) {
	line = bytes.TrimRight(line, "\r")
	if len(line) > 0 {
		l.logger.Info("back-end stderr", "backend", l.backend, "line", string(line))
	}
}
