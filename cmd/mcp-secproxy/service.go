// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"log/slog"

	"github.com/e4t/mcp-secproxy/internal/config"
)

// newService creates the proxy service for cfg.
//
// TODO(M1/WP7): replace the placeholder with the HTTP front end and proxy core.
func newService(cfg *config.Config, logger *slog.Logger) service {
	return &placeholderService{cfg: cfg, logger: logger}
}

// placeholderService stands in for the proxy until the front end exists
// (docs/M1-plan.md, WP7). It only waits for shutdown.
type placeholderService struct {
	cfg    *config.Config
	logger *slog.Logger
}

func (s *placeholderService) Run(ctx context.Context) error {
	s.logger.Warn("proxy core not implemented yet; waiting for shutdown", "listen", s.cfg.Listen)
	<-ctx.Done()
	return ctx.Err()
}

func (s *placeholderService) Reload(cfg *config.Config) error {
	s.cfg = cfg
	return nil
}
