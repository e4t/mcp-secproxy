// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

const testResource = "https://proxy.example/mcp/fs"

func TestVerifyValid(t *testing.T) {
	ti := newTestIssuer(t, false)
	v := ti.verifier(ti.provider())
	for _, kid := range []string{"rsa1", "ec1", "ed1"} {
		for _, typ := range []string{"", "at+jwt", "application/at+jwt", "JWT"} {
			info, err := v.Verify(context.Background(), ti.sign(kid, typ, ti.claims(testResource)), nil)
			if err != nil {
				t.Fatalf("kid %s, typ %q: %v", kid, typ, err)
			}
			if info.Issuer != ti.issuer || info.Subject != "alice" || info.ClientID != "agent-1" || info.TokenID != "token-1" {
				t.Errorf("unexpected info: %+v", info)
			}
			if !slices.Equal(info.Scopes, []string{"mcp", "files:read"}) || !slices.Equal(info.Audience, []string{testResource}) {
				t.Errorf("scopes/audience: %v / %v", info.Scopes, info.Audience)
			}
			if info.Expiry.IsZero() || info.IssuedAt.IsZero() || info.Claims["sub"] != "alice" {
				t.Errorf("times/claims missing: %+v", info)
			}
		}
	}
}

func TestVerifyClaimVariants(t *testing.T) {
	ti := newTestIssuer(t, false)
	v := ti.verifier(ti.provider())
	c := ti.claims(testResource)
	delete(c, "client_id")
	delete(c, "scope")
	c["azp"] = "agent-2"
	c["scp"] = []string{"a", "b"}
	info, err := v.Verify(context.Background(), ti.sign("rsa1", "", c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.ClientID != "agent-2" || !slices.Equal(info.Scopes, []string{"a", "b"}) {
		t.Errorf("client_id/scopes = %q / %v", info.ClientID, info.Scopes)
	}
}

func TestVerifyRejects(t *testing.T) {
	ti := newTestIssuer(t, false)
	ti.addKey("unpublished", jose.RS256, false)
	v := ti.verifier(ti.provider())
	now := time.Now()
	with := func(mod func(map[string]any)) map[string]any {
		c := ti.claims(testResource)
		mod(c)
		return c
	}
	valid := ti.sign("rsa1", "", ti.claims(testResource))
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"expired", ti.sign("rsa1", "", with(func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() }))},
		{"not yet valid", ti.sign("rsa1", "", with(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }))},
		{"issued in the future", ti.sign("rsa1", "", with(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() }))},
		{"missing exp", ti.sign("rsa1", "", with(func(c map[string]any) { delete(c, "exp") }))},
		{"missing sub", ti.sign("rsa1", "", with(func(c map[string]any) { delete(c, "sub") }))},
		{"wrong issuer", ti.sign("rsa1", "", with(func(c map[string]any) { c["iss"] = "https://evil.example" }))},
		{"wrong type", ti.sign("rsa1", "secevent+jwt", ti.claims(testResource))},
		{"unknown key", ti.sign("unpublished", "", ti.claims(testResource))},
		{"tampered", tamper(valid)},
		{"HS256", hs256Token(t, ti.claims(testResource))},
		{"garbage", "not.a.jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.token, nil)
			if !errors.Is(err, ErrInvalidToken) {
				t.Errorf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

// tamper changes the payload of a JWS without re-signing it.
func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	payload = []byte(strings.Replace(string(payload), `"alice"`, `"mallory"`, 1))
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	return strings.Join(parts, ".")
}

// hs256Token builds a symmetric token by hand (the algorithm must never be
// accepted, D53).
func hs256Token(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifyClockSkew(t *testing.T) {
	ti := newTestIssuer(t, false)
	v := ti.verifier(ti.provider())
	v.skew = time.Minute
	c := ti.claims(testResource)
	c["exp"] = time.Now().Add(-10 * time.Second).Unix()
	if _, err := v.Verify(context.Background(), ti.sign("rsa1", "", c), nil); err != nil {
		t.Errorf("token expired 10s ago rejected despite 1m skew: %v", err)
	}
}

func TestNewJWTVerifierRejectsSymmetric(t *testing.T) {
	for _, alg := range []string{"HS256", "none"} {
		if _, err := NewJWTVerifier(JWTConfig{Issuer: "https://idp", Keys: NewJWKSProvider(JWKSConfig{}), Algorithms: []string{alg}}); err == nil {
			t.Errorf("algorithm %q accepted", alg)
		}
	}
}

func TestJWKSDiscoveryOIDCFallback(t *testing.T) {
	ti := newTestIssuer(t, true)
	v := ti.verifier(ti.provider())
	if _, err := v.Verify(context.Background(), ti.sign("ec1", "", ti.claims(testResource)), nil); err != nil {
		t.Fatalf("OIDC path-appending discovery failed: %v", err)
	}
}

func TestJWKSRotationAndRateLimit(t *testing.T) {
	ti := newTestIssuer(t, false)
	p := ti.provider()
	clock := time.Now()
	p.now = func() time.Time { return clock }
	v := ti.verifier(p)

	if _, err := v.Verify(context.Background(), ti.sign("rsa1", "", ti.claims(testResource)), nil); err != nil {
		t.Fatal(err)
	}
	if got := ti.jwksHits.Load(); got != 1 {
		t.Fatalf("JWKS fetched %d times, want 1", got)
	}

	// A token signed with a key that is not published yet: one refresh,
	// then rejected; further attempts within MinRefresh do not refetch.
	ti.addKey("rsa2", jose.RS256, false)
	clock = clock.Add(2 * time.Minute)
	tok := ti.sign("rsa2", "", ti.claims(testResource))
	for i := 0; i < 3; i++ {
		if _, err := v.Verify(context.Background(), tok, nil); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("attempt %d: err = %v, want ErrInvalidToken", i, err)
		}
	}
	if got := ti.jwksHits.Load(); got != 2 {
		t.Errorf("JWKS fetched %d times, want 2 (rate-limited)", got)
	}

	// After rotation and MinRefresh, the new key is picked up.
	ti.publish("rsa2")
	clock = clock.Add(2 * time.Minute)
	if _, err := v.Verify(context.Background(), tok, nil); err != nil {
		t.Errorf("rotated key not picked up: %v", err)
	}
}

func TestJWKSFailureKeepsKeys(t *testing.T) {
	ti := newTestIssuer(t, false)
	p := ti.provider()
	clock := time.Now()
	p.now = func() time.Time { return clock }
	v := ti.verifier(p)
	tok := ti.sign("rsa1", "", ti.claims(testResource))
	if _, err := v.Verify(context.Background(), tok, nil); err != nil {
		t.Fatal(err)
	}
	ti.setJWKSFail(true)
	clock = clock.Add(2 * time.Hour) // keys stale, refresh fails
	if _, err := v.Verify(context.Background(), tok, nil); err != nil {
		t.Errorf("previous keys not used after failed refresh: %v", err)
	}
}

func TestJWKSUnavailableIsNotInvalidToken(t *testing.T) {
	ti := newTestIssuer(t, false)
	ti.setJWKSFail(true)
	v := ti.verifier(ti.provider())
	_, err := v.Verify(context.Background(), ti.sign("rsa1", "", ti.claims(testResource)), nil)
	if err == nil || errors.Is(err, ErrInvalidToken) {
		t.Errorf("err = %v, want an internal error (keys unavailable), not ErrInvalidToken", err)
	}
}

func TestMetadataURLs(t *testing.T) {
	got, _ := metadataURLs("https://idp.example/tenant1/")
	want := []string{
		"https://idp.example/.well-known/oauth-authorization-server/tenant1",
		"https://idp.example/.well-known/openid-configuration/tenant1",
		"https://idp.example/tenant1/.well-known/openid-configuration",
	}
	if !slices.Equal(got, want) {
		t.Errorf("metadataURLs = %v, want %v", got, want)
	}
	got, _ = metadataURLs("https://idp.example")
	if len(got) != 2 || !strings.HasSuffix(got[0], "/.well-known/oauth-authorization-server") {
		t.Errorf("metadataURLs without path = %v", got)
	}
}

func TestMiddleware(t *testing.T) {
	ti := newTestIssuer(t, false)
	v := ti.verifier(ti.provider())
	const metadataURL = "https://proxy.example/.well-known/oauth-protected-resource/mcp/fs"

	var seen *Info
	var seenUserID string
	handler := Middleware(v, Options{
		Resource:            testResource,
		ResourceMetadataURL: metadataURL,
		RequiredScopes:      []string{"mcp"},
		CloseMargin:         5 * time.Second,
		Logger:              discardLogger(),
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = FromContext(r.Context())
		seenUserID = auth.TokenInfoFromContext(r.Context()).UserID
	}))

	with := func(mod func(map[string]any)) string {
		c := ti.claims(testResource)
		mod(c)
		return ti.sign("rsa1", "", c)
	}
	for _, tc := range []struct {
		name       string
		token      string
		wantStatus int
		wantHeader string
	}{
		{"no token", "", http.StatusUnauthorized, `resource_metadata="` + metadataURL + `"`},
		{"valid", with(func(map[string]any) {}), http.StatusOK, ""},
		{"wrong audience", with(func(c map[string]any) { c["aud"] = []string{"https://proxy.example/mcp/git"} }), http.StatusUnauthorized, "resource_metadata"},
		{"audience with trailing slash", with(func(c map[string]any) { c["aud"] = testResource + "/" }), http.StatusOK, ""},
		{"insufficient scope", with(func(c map[string]any) { c["scope"] = "files:read" }), http.StatusForbidden, `error="insufficient_scope"`},
		{"within close margin", with(func(c map[string]any) { c["exp"] = time.Now().Add(3 * time.Second).Unix() }), http.StatusUnauthorized, ""},
		{"expired", with(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Second).Unix() }), http.StatusUnauthorized, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			req := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantHeader != "" && !strings.Contains(rec.Header().Get("WWW-Authenticate"), tc.wantHeader) {
				t.Errorf("WWW-Authenticate = %q, want it to contain %q", rec.Header().Get("WWW-Authenticate"), tc.wantHeader)
			}
			if tc.wantStatus == http.StatusOK {
				if seen == nil || seen.Subject != "alice" {
					t.Errorf("FromContext = %+v", seen)
				}
				if want := (Identity{ti.issuer, "alice", "agent-1"}).Key(); seenUserID != want {
					t.Errorf("UserID = %q, want %q", seenUserID, want)
				}
			}
		})
	}
}

type revokeAll struct{}

func (revokeAll) Revoked(context.Context, *Info) (bool, error) { return true, nil }

func TestMiddlewareRevocation(t *testing.T) {
	ti := newTestIssuer(t, false)
	handler := Middleware(ti.verifier(ti.provider()), Options{
		Resource:   testResource,
		Revocation: revokeAll{},
		Logger:     discardLogger(),
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	req := httptest.NewRequest(http.MethodPost, "/mcp/fs", nil)
	req.Header.Set("Authorization", "Bearer "+ti.sign("rsa1", "", ti.claims(testResource)))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("revoked token: status %d, want 401", rec.Code)
	}
}

func TestMetadataHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	MetadataHandler(testResource, "https://idp.example/realm", []string{"mcp"}).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp/fs", nil))
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON %q: %v", rec.Body.String(), err)
	}
	if m["resource"] != testResource {
		t.Errorf("resource = %v", m["resource"])
	}
	if as, _ := m["authorization_servers"].([]any); len(as) != 1 || as[0] != "https://idp.example/realm" {
		t.Errorf("authorization_servers = %v", m["authorization_servers"])
	}
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestJWKSConcurrentFirstUse(t *testing.T) {
	ti := newTestIssuer(t, false)
	v := ti.verifier(ti.provider())
	tok := ti.sign("rsa1", "", ti.claims(testResource))
	errs := make(chan error, 20)
	for i := 0; i < cap(errs); i++ {
		go func() {
			_, err := v.Verify(context.Background(), tok, nil)
			errs <- err
		}()
	}
	for i := 0; i < cap(errs); i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if got := ti.jwksHits.Load(); got != 1 {
		t.Errorf("JWKS fetched %d times by concurrent first use, want 1", got)
	}
}
