// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package config

import (
	"path/filepath"
	"testing"
)

// TestExamples keeps the documented example configuration valid.
func TestExamples(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "secproxy.yaml"), Overrides{})
	if err != nil {
		t.Fatalf("examples/secproxy.yaml: %v", err)
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings)
	}
	if len(cfg.Backends) != 1 || cfg.Backends[0].RoutePath() != "/mcp/fs" {
		t.Errorf("back ends: %+v", cfg.Backends)
	}
}
