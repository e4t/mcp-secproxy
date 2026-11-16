// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package metrics

import (
	"context"
	"sync"

	"github.com/e4t/mcp-secproxy/inspect"
)

// Proxy is the set of metrics the proxy exports. Labels name routes, back
// ends, methods and outcomes, never clients (D63).
type Proxy struct {
	Registry *Registry

	sessions      *Gauge
	opened        *Counter
	rejected      *Counter
	closed        *Counter
	requests      *Counter
	verdicts      *Counter
	errors        *Counter
	synthetic     *Counter
	credentials   *Counter
	backendEvents *Counter
	catalogs      *Counter

	// DeadlineCuts counts streams cut at their token deadline (§6.1), by
	// route and stream kind (request, listen, get).
	DeadlineCuts *Counter
	// InsistDetections counts clients recognised as insisting (D45).
	InsistDetections *Counter
	// Replays counts cancel-and-replay steps by outcome (D47).
	Replays *Counter
}

// NewProxy creates the proxy's metrics in a new registry.
func NewProxy(version string) *Proxy {
	r := NewRegistry()
	r.NewGauge("mcp_secproxy_build_info", "Version of mcp-secproxy.", "version").Set(1, version)
	return &Proxy{
		Registry: r,
		sessions: r.NewGauge("mcp_secproxy_sessions",
			"Open sessions (2025-11-25) and stateless client bindings (connection + identity).", "route", "protocol_version"),
		opened:   r.NewCounter("mcp_secproxy_sessions_opened_total", "Sessions and bindings opened.", "route"),
		rejected: r.NewCounter("mcp_secproxy_sessions_rejected_total", "Sessions and bindings rejected by the inspector.", "route"),
		closed:   r.NewCounter("mcp_secproxy_sessions_closed_total", "Sessions and bindings closed, by reason.", "route", "reason"),
		requests: r.NewCounter("mcp_secproxy_requests_total", "Client requests, by back end (member) and method.", "route", "backend", "method"),
		verdicts: r.NewCounter("mcp_secproxy_inspector_verdicts_total",
			"Inspector verdicts other than allow on real messages (modify, deny, terminate; error = inspector failure).",
			"route", "backend", "method", "action"),
		errors: r.NewCounter("mcp_secproxy_error_responses_total", "JSON-RPC error responses, by back end and method.",
			"route", "backend", "method"),
		synthetic: r.NewCounter("mcp_secproxy_synthetic_inspections_total",
			"Synthetic messages evaluated by the inspector (visible catalogs, instructions sections; D61).", "route"),
		credentials: r.NewCounter("mcp_secproxy_credential_updates_total", "Credential updates, by verdict.", "route", "action"),
		backendEvents: r.NewCounter("mcp_secproxy_backend_events_total",
			"Back-end events (instance-started, instance-exited, probe-failed, ...).", "backend", "event"),
		catalogs: r.NewCounter("mcp_secproxy_catalog_probes_total", "Successful catalog probes, by protocol version.",
			"backend", "protocol_version"),
		DeadlineCuts: r.NewCounter("mcp_secproxy_token_deadline_cuts_total",
			"Streams cut at their token deadline (request: -31003 sent, listen, get).", "route", "stream"),
		InsistDetections: r.NewCounter("mcp_secproxy_insist_detections_total",
			"Clients recognised as insisting on the non-preferred protocol version."),
		Replays: r.NewCounter("mcp_secproxy_replays_total",
			"Cancel-and-replay steps (input-required, completed, fresh, rejected, round-limit).", "route", "backend", "outcome"),
	}
}

// Inspector wraps inner so that sessions, messages, verdicts and back-end
// events are counted; inner's behaviour is unchanged. reason classifies the
// reason a session closed.
func (p *Proxy) Inspector(inner inspect.Inspector, reason func(error) string) inspect.Inspector {
	return &observer{inner: inner, p: p, reason: reason}
}

type observer struct {
	inner  inspect.Inspector
	p      *Proxy
	reason func(error) string
	open   sync.Map // inspect.SessionContext → [2]string{route, protocol version}
}

func (o *observer) OnSessionOpen(ctx context.Context, s inspect.SessionContext) error {
	route := s.Route()
	if err := o.inner.OnSessionOpen(ctx, s); err != nil {
		o.p.rejected.Inc(route)
		return err
	}
	labels := [2]string{route, s.ProtocolVersion()}
	o.open.Store(s, labels)
	o.p.sessions.Inc(labels[:]...)
	o.p.opened.Inc(route)
	return nil
}

func (o *observer) OnSessionClose(ctx context.Context, s inspect.SessionContext, reason error) {
	o.inner.OnSessionClose(ctx, s, reason)
	if l, ok := o.open.LoadAndDelete(s); ok {
		labels := l.([2]string)
		o.p.sessions.Dec(labels[:]...)
		o.p.closed.Inc(labels[0], o.reason(reason))
	}
}

func (o *observer) Inspect(ctx context.Context, s inspect.SessionContext, m *inspect.Message) (inspect.Verdict, error) {
	v, err := o.inner.Inspect(ctx, s, m)
	route := s.Route()
	if m.Synthetic {
		o.p.synthetic.Inc(route)
		return v, err
	}
	if m.Direction == inspect.ClientToServer && m.Kind == inspect.Request {
		o.p.requests.Inc(route, m.Backend, m.Method)
	}
	if m.Kind == inspect.Response && m.Error != nil {
		o.p.errors.Inc(route, m.Backend, m.Method)
	}
	switch {
	case err != nil:
		o.p.verdicts.Inc(route, m.Backend, m.Method, "error")
	case v.Action != inspect.Allow:
		o.p.verdicts.Inc(route, m.Backend, m.Method, v.Action.String())
	}
	return v, err
}

func (o *observer) OnCredentialUpdate(ctx context.Context, s inspect.SessionContext, u inspect.CredentialUpdate) (inspect.Verdict, error) {
	v, err := o.inner.OnCredentialUpdate(ctx, s, u)
	action := v.Action.String()
	if err != nil {
		action = "error"
	}
	o.p.credentials.Inc(s.Route(), action)
	return v, err
}

func (o *observer) OnCatalog(ctx context.Context, backend string, c *inspect.Catalog) {
	if c != nil {
		o.p.catalogs.Inc(backend, c.ProtocolVersion)
	}
	o.inner.OnCatalog(ctx, backend, c)
}

func (o *observer) OnBackendEvent(ctx context.Context, backend string, e inspect.BackendEvent) {
	o.p.backendEvents.Inc(backend, e.Kind.String())
	o.inner.OnBackendEvent(ctx, backend, e)
}
