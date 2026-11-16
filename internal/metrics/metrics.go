// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package metrics holds the proxy's metrics and writes them in the
// Prometheus text exposition format (D63). It has no dependencies: the
// proxy needs only counters and gauges with labels.
package metrics

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Registry holds metric families in registration order.
type Registry struct {
	mu       sync.Mutex
	families []*family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

type kind string

const (
	counterKind kind = "counter"
	gaugeKind   kind = "gauge"
)

// family is one metric with its label names and series.
type family struct {
	name, help string
	kind       kind
	labels     []string

	mu     sync.Mutex
	series map[string]*series // by joined label values
	fn     func() float64     // gauge function (no labels)
}

type series struct {
	values []string
	value  float64
}

func (r *Registry) add(f *family) *family {
	f.series = map[string]*series{}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, g := range r.families {
		if g.name == f.name {
			panic("metrics: duplicate metric " + f.name)
		}
	}
	r.families = append(r.families, f)
	return f
}

// Counter is a monotonically increasing value per label combination.
type Counter struct{ f *family }

// NewCounter registers a counter; name should end in _total.
func (r *Registry) NewCounter(name, help string, labels ...string) *Counter {
	return &Counter{r.add(&family{name: name, help: help, kind: counterKind, labels: labels})}
}

// Inc adds 1 for the given label values.
func (c *Counter) Inc(values ...string) { c.f.change(values, 1, false) }

// Add adds v (≥ 0) for the given label values.
func (c *Counter) Add(v float64, values ...string) {
	if v >= 0 {
		c.f.change(values, v, false)
	}
}

// Gauge is a value that can go up and down, per label combination.
type Gauge struct{ f *family }

// NewGauge registers a gauge.
func (r *Registry) NewGauge(name, help string, labels ...string) *Gauge {
	return &Gauge{r.add(&family{name: name, help: help, kind: gaugeKind, labels: labels})}
}

// Inc adds 1 for the given label values.
func (g *Gauge) Inc(values ...string) { g.f.change(values, 1, false) }

// Dec subtracts 1 for the given label values.
func (g *Gauge) Dec(values ...string) { g.f.change(values, -1, false) }

// Set sets the value for the given label values.
func (g *Gauge) Set(v float64, values ...string) { g.f.change(values, v, true) }

// NewGaugeFunc registers a gauge without labels whose value is read at
// scrape time.
func (r *Registry) NewGaugeFunc(name, help string, fn func() float64) {
	r.add(&family{name: name, help: help, kind: gaugeKind, fn: fn})
}

func (f *family) change(values []string, v float64, set bool) {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\x00")
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.series[key]
	if s == nil {
		s = &series{values: slices.Clone(values)}
		f.series[key] = s
	}
	if set {
		s.value = v
	} else {
		s.value += v
	}
}

// Write writes all metrics in the Prometheus text exposition format
// (version 0.0.4), series sorted by label values.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	families := slices.Clone(r.families)
	r.mu.Unlock()
	var b strings.Builder
	for _, f := range families {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, f.kind)
		if f.fn != nil {
			fmt.Fprintf(&b, "%s %s\n", f.name, formatValue(f.fn()))
			continue
		}
		f.mu.Lock()
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			s := f.series[k]
			b.WriteString(f.name)
			if len(f.labels) > 0 {
				b.WriteByte('{')
				for i, l := range f.labels {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, "%s=\"%s\"", l, escapeLabel(s.values[i]))
				}
				b.WriteByte('}')
			}
			fmt.Fprintf(&b, " %s\n", formatValue(s.value))
		}
		f.mu.Unlock()
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
