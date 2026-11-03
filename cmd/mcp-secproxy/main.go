// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Command mcp-secproxy is an MCP security proxy: it exposes stdio MCP servers
// over Streamable HTTP with TLS and OAuth2, and passes every message through
// a pluggable inspector (see DESIGN.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"reflect"
	"syscall"

	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

const defaultConfigPath = "/etc/mcp-secproxy/secproxy.yaml"

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run parses the command line, loads the configuration and runs the proxy
// until it receives SIGINT or SIGTERM. It returns the process exit code.
func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp-secproxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", defaultConfigPath, "path of the main configuration file")
	noTLS := fs.Bool("insecure-no-tls", false, "disable TLS (debugging only; loopback addresses only)")
	noAuth := fs.Bool("insecure-no-auth", false, "disable authorization (debugging only; loopback addresses only)")
	check := fs.Bool("check", false, "validate the configuration and exit")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn or error")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	logger, err := newLogger(stderr, *logLevel, *logFormat)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	overrides := config.Overrides{DisableTLS: *noTLS, DisableAuth: *noAuth}
	load := func() (*config.Config, error) {
		cfg, err := config.Load(*configPath, overrides)
		if err != nil {
			return nil, err
		}
		for _, w := range cfg.Warnings {
			logger.Warn(w)
		}
		return cfg, nil
	}

	cfg, err := load()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		return 1
	}
	ins, err := inspect.New(cfg.Inspector.Type, inspect.Options{
		Logger:   logger.With("component", "inspector"),
		Settings: cfg.Inspector.Settings,
	})
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		return 1
	}
	if *check {
		logger.Info("configuration is valid", "path", cfg.Path, "backends", len(cfg.Backends))
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	// The inspector is created once; changing it requires a restart.
	reload := func() (*config.Config, error) {
		newCfg, err := load()
		if err != nil {
			return nil, err
		}
		if !reflect.DeepEqual(newCfg.Inspector, cfg.Inspector) {
			logger.Warn("inspector settings changed; the change takes effect after a restart")
		}
		return newCfg, nil
	}
	svc, err := newService(cfg, ins, logger)
	if err != nil {
		logger.Error("setting up the proxy failed", "error", err)
		return 1
	}
	if err := runService(ctx, svc, hup, reload, logger); err != nil {
		logger.Error("proxy terminated", "error", err)
		return 1
	}
	logger.Info("proxy stopped")
	return 0
}

// newLogger creates the process logger.
func newLogger(w io.Writer, level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid log level %q", level)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	switch format {
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	default:
		return nil, fmt.Errorf("invalid log format %q", format)
	}
}

// service is the running proxy.
type service interface {
	// Run serves until ctx is cancelled.
	Run(ctx context.Context) error
	// Reload applies a new, already validated configuration.
	Reload(cfg *config.Config) error
}

// runService runs svc until ctx is cancelled or svc fails. On each signal
// received from reloadSignals (SIGHUP) the configuration is reloaded; an
// invalid configuration is logged and the running one is kept.
func runService(ctx context.Context, svc service, reloadSignals <-chan os.Signal,
	load func() (*config.Config, error), logger *slog.Logger) error {
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	for {
		select {
		case err := <-done:
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		case <-reloadSignals:
			logger.Info("reloading configuration")
			cfg, err := load()
			if err != nil {
				logger.Error("configuration reload failed, keeping the current configuration", "error", err)
				continue
			}
			if err := svc.Reload(cfg); err != nil {
				logger.Error("applying the reloaded configuration failed", "error", err)
				continue
			}
			logger.Info("configuration reloaded")
		}
	}
}
