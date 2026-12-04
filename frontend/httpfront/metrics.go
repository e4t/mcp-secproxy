// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/internal/config"
)

// startMetrics starts the metrics listener (D63): Prometheus text format at
// /metrics, optionally with TLS and with authorization by client
// certificate and/or bearer token.
func (s *Server) startMetrics(ctx context.Context, cfg *config.Config) (*http.Server, error) {
	m := cfg.Metrics
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", m.Listen)
	if err != nil {
		return nil, fmt.Errorf("metrics listen: %w", err)
	}
	if m.TLS.Enabled {
		tc, cert, err := metricsTLS(cfg)
		if err != nil {
			ln.Close()
			return nil, err
		}
		s.metricsCert.Store(cert)
		ln = tls.NewListener(ln, tc)
	}
	srv := &http.Server{
		Handler:           s.metricsHandler(cfg),
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
	}
	s.metricsAddr.Store(ln.Addr())
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("metrics listener failed", "error", err)
		}
	}()
	s.logger.Info("metrics listening", "addr", ln.Addr().String(), "tls", m.TLS.Enabled,
		"client_certificates", m.Auth.ClientCA != "", "bearer_tokens", m.Auth.Bearer.Resource != "")
	return srv, nil
}

func metricsTLS(cfg *config.Config) (*tls.Config, *certificate, error) {
	m := cfg.Metrics
	cert, err := loadCertificate(m.TLS.Cert, m.TLS.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("metrics listener: %w", err)
	}
	tc := &tls.Config{GetCertificate: cert.get, MinVersion: tls.VersionTLS13}
	if cfg.TLS.MinVersion == "1.2" {
		tc.MinVersion = tls.VersionTLS12
	}
	if m.Auth.ClientCA != "" {
		data, err := os.ReadFile(m.Auth.ClientCA)
		if err != nil {
			return nil, nil, fmt.Errorf("metrics.auth.client_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, nil, fmt.Errorf("metrics.auth.client_ca: no certificates in %s", m.Auth.ClientCA)
		}
		// Verified if presented; whether one is required depends on the
		// bearer alternative (metricsHandler).
		tc.ClientCAs, tc.ClientAuth = pool, tls.VerifyClientCertIfGiven
	}
	return tc, cert, nil
}

// MetricsAddr returns the metrics listener's address, or nil.
func (s *Server) MetricsAddr() net.Addr {
	a, _ := s.metricsAddr.Load().(net.Addr)
	return a
}

// metricsHandler serves /metrics: a verified client certificate or a valid
// bearer token suffices (D63); without either configured, everyone may
// scrape (loopback only, enforced by the configuration).
func (s *Server) metricsHandler(cfg *config.Config) http.Handler {
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		s.metrics.Registry.Write(w)
	})
	a := cfg.Metrics.Auth
	var bearer http.Handler
	if a.Bearer.Resource != "" && s.verifier != nil {
		bearer = authz.Middleware(s.verifier, authz.Options{
			Resource:       a.Bearer.Resource,
			RequiredScopes: a.Bearer.RequiredScopes,
			ClockSkew:      cfg.Auth.ClockSkew,
			Logger:         s.logger.With("component", "metrics"),
		})(serve)
	}
	certs := a.ClientCA != ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		switch {
		case certs && r.TLS != nil && len(r.TLS.VerifiedChains) > 0:
			serve(w, r)
		case bearer != nil:
			bearer.ServeHTTP(w, r)
		case certs:
			http.Error(w, "client certificate required", http.StatusUnauthorized)
		default:
			serve(w, r)
		}
	})
}
