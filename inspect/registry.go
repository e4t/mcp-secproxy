// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package inspect

import (
	"fmt"
	"log/slog"
	"sort"
	"sync"
)

// Options are passed to an inspector factory.
type Options struct {
	Logger *slog.Logger
	// Settings are the inspector-specific settings from the configuration
	// (inspector.settings).
	Settings map[string]any
}

// Factory creates an inspector.
type Factory func(opts Options) (Inspector, error)

var registry = struct {
	sync.Mutex
	factories map[string]Factory
}{factories: map[string]Factory{}}

// Register makes an inspector available under name, selected by
// inspector.type in the configuration (D54). It is meant to be called from
// init functions and panics if name is empty or already registered.
func Register(name string, f Factory) {
	registry.Lock()
	defer registry.Unlock()
	if name == "" || f == nil {
		panic("inspect: Register with empty name or nil factory")
	}
	if _, dup := registry.factories[name]; dup {
		panic(fmt.Sprintf("inspect: inspector %q registered twice", name))
	}
	registry.factories[name] = f
}

// New creates the inspector registered under name.
func New(name string, opts Options) (Inspector, error) {
	registry.Lock()
	f, ok := registry.factories[name]
	registry.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown inspector %q (available: %v)", name, Names())
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	in, err := f(opts)
	if err != nil {
		return nil, fmt.Errorf("creating inspector %q: %w", name, err)
	}
	return in, nil
}

// Names returns the names of all registered inspectors, sorted.
func Names() []string {
	registry.Lock()
	defer registry.Unlock()
	names := make([]string, 0, len(registry.factories))
	for n := range registry.factories {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func init() {
	Register("passthrough", func(Options) (Inspector, error) { return PassThrough{}, nil })
}
