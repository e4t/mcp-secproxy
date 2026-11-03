// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// JWTConfig configures a JWTVerifier.
type JWTConfig struct {
	// Issuer is the expected iss claim (exact match).
	Issuer string
	// Algorithms are the accepted JWS algorithms. "none" and symmetric
	// algorithms are rejected by the configuration (D53).
	Algorithms []string
	// Keys supplies the verification keys.
	Keys KeyProvider
	// ClockSkew is the tolerance for exp, nbf and iat.
	ClockSkew time.Duration
}

// JWTVerifier verifies JWT access tokens (RFC 9068). It checks the signature,
// the issuer and the time claims; the audience is checked per route by the
// middleware.
type JWTVerifier struct {
	issuer string
	algs   []jose.SignatureAlgorithm
	keys   KeyProvider
	skew   time.Duration
	now    func() time.Time
}

var _ TokenVerifier = (*JWTVerifier)(nil)

// NewJWTVerifier returns a verifier for cfg.
func NewJWTVerifier(cfg JWTConfig) (*JWTVerifier, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("authz: issuer is required")
	}
	if cfg.Keys == nil {
		return nil, errors.New("authz: key provider is required")
	}
	if len(cfg.Algorithms) == 0 {
		return nil, errors.New("authz: at least one algorithm is required")
	}
	v := &JWTVerifier{issuer: cfg.Issuer, keys: cfg.Keys, skew: cfg.ClockSkew, now: time.Now}
	for _, a := range cfg.Algorithms {
		alg := jose.SignatureAlgorithm(a)
		if alg == "none" || strings.HasPrefix(a, "HS") {
			return nil, fmt.Errorf("authz: algorithm %q is not allowed", a)
		}
		v.algs = append(v.algs, alg)
	}
	return v, nil
}

// acceptedTypes are the JWT "typ" header values accepted for access tokens.
// RFC 9068 prescribes "at+jwt"; many authorization servers still send "JWT"
// or omit the header. Tokens meant for other recipients (e.g. ID tokens) are
// rejected by the audience check.
var acceptedTypes = []string{"at+jwt", "application/at+jwt", "jwt"}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, fmt.Sprintf(format, args...))
}

// Verify implements TokenVerifier.
func (v *JWTVerifier) Verify(ctx context.Context, raw string, _ *http.Request) (*Info, error) {
	tok, err := jwt.ParseSigned(raw, v.algs)
	if err != nil {
		return nil, invalid("malformed token or algorithm not accepted: %v", err)
	}
	if len(tok.Headers) != 1 {
		return nil, invalid("token must have exactly one signature")
	}
	h := tok.Headers[0]
	if typ, ok := h.ExtraHeaders[jose.HeaderType].(string); ok {
		if !containsFold(acceptedTypes, typ) {
			return nil, invalid("token type %q is not an access token", typ)
		}
	}

	key, err := v.keys.Key(ctx, h.KeyID)
	if err != nil {
		if errors.Is(err, ErrUnknownKey) {
			return nil, invalid("%v", err)
		}
		return nil, fmt.Errorf("authz: getting signing key: %w", err)
	}

	var std jwt.Claims
	var all map[string]any
	if err := tok.Claims(key, &std, &all); err != nil {
		return nil, invalid("signature verification failed: %v", err)
	}

	if std.Issuer != v.issuer {
		return nil, invalid("issuer %q is not accepted", std.Issuer)
	}
	if std.Subject == "" {
		return nil, invalid("missing sub claim")
	}
	if std.Expiry == nil {
		return nil, invalid("missing exp claim")
	}
	// Expiry is checked here, before the middleware's scope check, so an
	// expired token yields 401 rather than 403 (§8).
	if err := std.ValidateWithLeeway(jwt.Expected{Time: v.now()}, v.skew); err != nil {
		return nil, invalid("%v", err)
	}

	info := &Info{
		Issuer:   std.Issuer,
		Subject:  std.Subject,
		ClientID: stringClaim(all, "client_id"),
		Audience: []string(std.Audience),
		Scopes:   scopes(all),
		Expiry:   std.Expiry.Time(),
		TokenID:  std.ID,
		Claims:   all,
	}
	if info.ClientID == "" {
		info.ClientID = stringClaim(all, "azp")
	}
	if std.IssuedAt != nil {
		info.IssuedAt = std.IssuedAt.Time()
	}
	return info, nil
}

func stringClaim(claims map[string]any, name string) string {
	s, _ := claims[name].(string)
	return s
}

// scopes returns the granted scopes from the "scope" claim (space-separated
// string, RFC 9068) or, as used by some authorization servers, the "scp"
// claim (string or array).
func scopes(claims map[string]any) []string {
	for _, name := range []string{"scope", "scp"} {
		switch v := claims[name].(type) {
		case string:
			return strings.Fields(v)
		case []any:
			var out []string
			for _, s := range v {
				if str, ok := s.(string); ok {
					out = append(out, str)
				}
			}
			return out
		}
	}
	return nil
}

func containsFold(list []string, s string) bool {
	for _, e := range list {
		if strings.EqualFold(e, s) {
			return true
		}
	}
	return false
}
