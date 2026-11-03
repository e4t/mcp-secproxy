// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// JWKSConfig configures a JWKSProvider.
type JWKSConfig struct {
	// Issuer is the authorization server's issuer identifier. It is used to
	// discover the JWKS URI if JWKSURI is empty.
	Issuer string
	// JWKSURI is the URL of the JSON Web Key Set. If empty it is taken from
	// the issuer's RFC 8414 or OpenID Connect discovery metadata.
	JWKSURI string
	// Refresh is the interval after which the keys are reloaded on the next
	// use. Default: one hour.
	Refresh time.Duration
	// MinRefresh limits refreshes triggered by unknown key IDs. Default: one
	// minute.
	MinRefresh time.Duration
	// HTTPClient is used for all requests. Default: a client with a 10 s
	// timeout.
	HTTPClient *http.Client
	Logger     *slog.Logger
}

// JWKSProvider is a KeyProvider backed by a JSON Web Key Set fetched over
// HTTPS (D53). Keys are reloaded when older than the refresh interval, and
// on an unknown key ID (rate-limited); on failure the previous keys stay in
// use.
type JWKSProvider struct {
	cfg JWKSConfig
	now func() time.Time

	refreshMu sync.Mutex // serializes refreshes

	mu          sync.Mutex
	jwksURI     string // configured or discovered
	keys        []jose.JSONWebKey
	fetched     time.Time // time of the last successful fetch
	lastAttempt time.Time // time of the last fetch attempt
}

var _ KeyProvider = (*JWKSProvider)(nil)

// NewJWKSProvider returns a provider for cfg. It does not contact the
// authorization server; keys are fetched on first use or by Refresh.
func NewJWKSProvider(cfg JWKSConfig) *JWKSProvider {
	if cfg.Refresh <= 0 {
		cfg.Refresh = time.Hour
	}
	if cfg.MinRefresh <= 0 {
		cfg.MinRefresh = time.Minute
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &JWKSProvider{cfg: cfg, now: time.Now, jwksURI: cfg.JWKSURI}
}

// Key implements KeyProvider.
func (p *JWKSProvider) Key(ctx context.Context, keyID string) (crypto.PublicKey, error) {
	// Reload stale keys. Attempts are rate-limited by MinRefresh, so an
	// unreachable authorization server is not hammered by every request.
	err := p.refreshIf(ctx, func(now time.Time) bool {
		stale := p.fetched.IsZero() || now.Sub(p.fetched) >= p.cfg.Refresh
		return stale && p.attemptAllowed(now)
	})
	if err != nil {
		p.cfg.Logger.Warn("JWKS refresh failed", "error", err)
	}

	k, err := p.lookup(keyID)
	if err == nil || !errors.Is(err, ErrUnknownKey) {
		return k, err
	}

	// Unknown key ID: the authorization server may have rotated its keys.
	if err := p.refreshIf(ctx, p.attemptAllowed); err != nil {
		p.cfg.Logger.Warn("JWKS refresh for unknown key ID failed", "kid", keyID, "error", err)
	}
	return p.lookup(keyID)
}

// attemptAllowed reports whether MinRefresh has passed since the last fetch
// attempt. p.mu must be held.
func (p *JWKSProvider) attemptAllowed(now time.Time) bool {
	return p.lastAttempt.IsZero() || now.Sub(p.lastAttempt) >= p.cfg.MinRefresh
}

func (p *JWKSProvider) lookup(keyID string) (crypto.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.keys) == 0 {
		// Not an invalid token: the keys could not be loaded at all.
		return nil, errors.New("no signing keys available (JWKS not loaded)")
	}
	if keyID == "" {
		if len(p.keys) == 1 {
			return p.keys[0].Key, nil
		}
		return nil, fmt.Errorf("%w: token has no key ID and the key set has %d keys", ErrUnknownKey, len(p.keys))
	}
	for _, k := range p.keys {
		if k.KeyID == keyID {
			return k.Key, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
}

// Refresh implements KeyProvider: it (re)discovers the JWKS URI if needed and
// reloads the keys.
func (p *JWKSProvider) Refresh(ctx context.Context) error {
	return p.refreshIf(ctx, nil)
}

// refreshIf reloads the keys if cond (evaluated with p.mu held, after
// concurrent refreshes have finished) returns true; a nil cond always
// reloads.
func (p *JWKSProvider) refreshIf(ctx context.Context, cond func(now time.Time) bool) error {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	p.mu.Lock()
	now := p.now()
	if cond != nil && !cond(now) {
		p.mu.Unlock()
		return nil
	}
	p.lastAttempt = now
	uri := p.jwksURI
	p.mu.Unlock()

	if uri == "" {
		var err error
		if uri, err = p.discover(ctx); err != nil {
			return err
		}
	}
	keys, err := p.fetch(ctx, uri)
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.jwksURI = uri
	p.keys = keys
	p.fetched = p.now()
	p.cfg.Logger.Debug("JWKS loaded", "uri", uri, "keys", len(keys))
	return nil
}

// discover finds the JWKS URI in the issuer's metadata, trying the
// well-known locations in the order the MCP authorization specification
// prescribes: RFC 8414 with path insertion, OpenID Connect with path
// insertion, OpenID Connect with path appending.
func (p *JWKSProvider) discover(ctx context.Context) (string, error) {
	candidates, err := metadataURLs(p.cfg.Issuer)
	if err != nil {
		return "", err
	}
	for _, u := range candidates {
		asm, err := oauthex.GetAuthServerMeta(ctx, u, p.cfg.Issuer, p.cfg.HTTPClient)
		if err != nil {
			return "", fmt.Errorf("authorization server metadata %s: %w", u, err)
		}
		if asm == nil {
			continue // 4xx: try the next location
		}
		if asm.JWKSURI == "" {
			return "", fmt.Errorf("authorization server metadata %s has no jwks_uri", u)
		}
		return asm.JWKSURI, nil
	}
	return "", fmt.Errorf("no authorization server metadata found for issuer %q", p.cfg.Issuer)
}

// metadataURLs returns the metadata locations for issuer, in priority order.
func metadataURLs(issuer string) ([]string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid issuer %q", issuer)
	}
	origin := u.Scheme + "://" + u.Host
	path := strings.TrimSuffix(u.Path, "/")
	if path == "" {
		return []string{
			origin + "/.well-known/oauth-authorization-server",
			origin + "/.well-known/openid-configuration",
		}, nil
	}
	return []string{
		origin + "/.well-known/oauth-authorization-server" + path,
		origin + "/.well-known/openid-configuration" + path,
		origin + path + "/.well-known/openid-configuration",
	}, nil
}

const maxJWKSSize = 1 << 20

// fetch loads the key set from uri and keeps the valid public signing keys.
func (p *JWKSProvider) fetch(ctx context.Context, uri string) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("JWKS %s: %w", uri, err)
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("JWKS %s: %w", uri, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS %s: HTTP status %s", uri, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSSize+1))
	if err != nil {
		return nil, fmt.Errorf("JWKS %s: %w", uri, err)
	}
	if len(data) > maxJWKSSize {
		return nil, fmt.Errorf("JWKS %s: document exceeds %d bytes", uri, maxJWKSSize)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("JWKS %s: %w", uri, err)
	}
	var keys []jose.JSONWebKey
	for _, k := range set.Keys {
		if !k.Valid() || !k.IsPublic() || k.Use == "enc" {
			p.cfg.Logger.Debug("ignoring JWKS entry", "kid", k.KeyID, "use", k.Use)
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("JWKS %s: no usable signing keys", uri)
	}
	return keys, nil
}
