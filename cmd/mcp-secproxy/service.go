// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package main

import (
	"log/slog"

	"github.com/e4t/mcp-secproxy/frontend/httpfront"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// newService creates the proxy service for cfg: the HTTP front end with its
// routes and back ends.
func newService(cfg *config.Config, ins inspect.Inspector, logger *slog.Logger) (service, error) {
	return httpfront.New(cfg, ins, logger)
}
