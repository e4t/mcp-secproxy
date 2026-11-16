// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Overrides are settings from the command line that take precedence over the
// configuration files. They are applied before validation, so the start-up
// safety net (D48) also covers them.
type Overrides struct {
	// DisableTLS corresponds to --insecure-no-tls.
	DisableTLS bool
	// DisableAuth corresponds to --insecure-no-auth.
	DisableAuth bool
}

// Load reads the main configuration file at path and the back-end files in
// its backends directory, applies the overrides, fills in defaults and
// validates the result. A relative backends_dir is resolved against the
// directory of the main file.
func Load(path string, ov Overrides) (*Config, error) {
	cfg := defaultConfig()
	if err := decodeFile(path, cfg); err != nil {
		return nil, err
	}
	cfg.Path = path
	if ov.DisableTLS {
		cfg.TLS.Enabled = false
		cfg.Metrics.TLS.Enabled = false
	}
	if ov.DisableAuth {
		cfg.Auth.Enabled = false
		cfg.Metrics.Auth = MetricsAuth{}
	}

	dir := cfg.BackendsDir
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(path), dir)
	}
	backends, err := loadBackends(dir)
	if err != nil {
		return nil, err
	}
	cfg.Backends = backends

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadBackends reads all *.yaml and *.yml files in dir, sorted by file name.
// Hidden files and editor backups are skipped. The back-end name defaults to
// the file name without its extension.
func loadBackends(dir string) ([]*Backend, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading back-end directory: %w", err)
	}
	var backends []*Backend
	for _, e := range entries {
		name := e.Name()
		ext := filepath.Ext(name)
		if e.IsDir() || strings.HasPrefix(name, ".") || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		file := filepath.Join(dir, name)
		b := defaultBackend()
		if err := decodeFile(file, b); err != nil {
			return nil, err
		}
		b.File = file
		if b.Name == "" {
			b.Name = strings.TrimSuffix(name, ext)
		}
		backends = append(backends, b)
	}
	sort.Slice(backends, func(i, j int) bool { return backends[i].Name < backends[j].Name })
	return backends, nil
}

// decodeFile decodes the YAML file at path into out, which holds the
// defaults. Unknown keys are errors, so that typos do not go unnoticed.
func decodeFile(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading configuration: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
