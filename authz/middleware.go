// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// Options configure the authorization middleware of one route (D20).
type Options struct {
	// Resource is the route's canonical URI; tokens must contain it in
	// their audience.
	Resource string
	// ResourceMetadataURL is advertised in WWW-Authenticate.
	ResourceMetadataURL string
	// RequiredScopes must all be granted, otherwise the request is rejected
	// with 403.
	RequiredScopes []string
	// ClockSkew is passed to the SDK's expiry check.
	ClockSkew time.Duration
	// CloseMargin: tokens expiring within this margin are rejected with 401,
	// because streams are closed that long before expiry (§6.1, D32).
	CloseMargin time.Duration
	// Revocation is optional.
	Revocation RevocationChecker
	Logger     *slog.Logger
}

// shortLifetimeFactor: token lifetimes below this multiple of CloseMargin
// are logged as a warning (D32).
const shortLifetimeFactor = 10

// tokenInfoExtraKey is the key under which *Info is stored in
// auth.TokenInfo.Extra.
const tokenInfoExtraKey = "secproxy.authz"

// Middleware returns HTTP middleware that verifies the bearer token of every
// request with v, checks the audience, the close margin, revocation and the
// required scopes, and stores the result in the request context (see
// FromContext). Failures are answered with 401 or 403 and a WWW-Authenticate
// header pointing to the route's protected-resource metadata.
//
// The SDK's TokenInfo.UserID is set to the client identity's key (D27), so
// that the SDK's session-hijacking check enforces the full identity.
func Middleware(v TokenVerifier, opts Options) func(http.Handler) http.Handler {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	m := &middleware{v: v, opts: opts, now: time.Now}
	return auth.RequireBearerToken(m.verify, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: opts.ResourceMetadataURL,
		Scopes:              opts.RequiredScopes,
		ClockSkew:           opts.ClockSkew,
	})
}

type middleware struct {
	v    TokenVerifier
	opts Options
	now  func() time.Time

	warnMu   sync.Mutex
	lastWarn time.Time
}

func (m *middleware) verify(ctx context.Context, token string, r *http.Request) (*auth.TokenInfo, error) {
	info, err := m.v.Verify(ctx, token, r)
	if err != nil {
		return nil, err
	}
	if !audienceContains(info.Audience, m.opts.Resource) {
		return nil, invalid("token audience does not include %s", m.opts.Resource)
	}
	now := m.now()
	if remaining := info.Expiry.Sub(now); remaining <= m.opts.CloseMargin {
		return nil, invalid("token expires in %v, within the close margin of %v; refresh it first",
			remaining.Round(time.Second), m.opts.CloseMargin)
	}
	if !info.IssuedAt.IsZero() && m.opts.CloseMargin > 0 {
		if lifetime := info.Expiry.Sub(info.IssuedAt); lifetime < shortLifetimeFactor*m.opts.CloseMargin {
			m.warnShortLifetime(info, lifetime)
		}
	}
	if m.opts.Revocation != nil {
		revoked, err := m.opts.Revocation.Revoked(ctx, info)
		if err != nil {
			return nil, fmt.Errorf("authz: revocation check: %w", err)
		}
		if revoked {
			return nil, invalid("token has been revoked")
		}
	}
	return &auth.TokenInfo{
		Scopes:     info.Scopes,
		Expiration: info.Expiry,
		UserID:     info.Identity().Key(),
		Extra:      map[string]any{tokenInfoExtraKey: info},
	}, nil
}

// warnShortLifetime logs at most one warning per minute.
func (m *middleware) warnShortLifetime(info *Info, lifetime time.Duration) {
	m.warnMu.Lock()
	defer m.warnMu.Unlock()
	if now := m.now(); now.Sub(m.lastWarn) >= time.Minute {
		m.lastWarn = now
		m.opts.Logger.Warn("token lifetime is not much larger than close_margin",
			"lifetime", lifetime, "close_margin", m.opts.CloseMargin, "issuer", info.Issuer, "client_id", info.ClientID)
	}
}

// audienceContains reports whether aud contains resource, ignoring a
// trailing slash.
func audienceContains(aud []string, resource string) bool {
	want := strings.TrimSuffix(resource, "/")
	for _, a := range aud {
		if strings.TrimSuffix(a, "/") == want {
			return true
		}
	}
	return false
}

// FromTokenInfo returns the *Info stored by the middleware, or nil.
func FromTokenInfo(ti *auth.TokenInfo) *Info {
	if ti == nil {
		return nil
	}
	info, _ := ti.Extra[tokenInfoExtraKey].(*Info)
	return info
}

// FromContext returns the *Info of the request's verified token, or nil if
// the request was not authorized by Middleware (e.g. auth disabled).
func FromContext(ctx context.Context) *Info {
	return FromTokenInfo(auth.TokenInfoFromContext(ctx))
}

// MetadataHandler serves the route's OAuth 2.0 protected-resource metadata
// (RFC 9728, D20).
func MetadataHandler(resource, issuer string, scopes []string) http.Handler {
	return auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               resource,
		AuthorizationServers:   []string{issuer},
		ScopesSupported:        scopes,
		BearerMethodsSupported: []string{"header"},
	})
}
