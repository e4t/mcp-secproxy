// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"testing"

	"github.com/e4t/mcp-secproxy/internal/testissuer"
)

// testIssuer wraps the shared test authorization server with helpers for
// this package.
type testIssuer struct {
	*testissuer.Issuer
	t      *testing.T
	issuer string
}

func newTestIssuer(t *testing.T, oidcOnly bool) *testIssuer {
	ti := testissuer.New(t, oidcOnly)
	return &testIssuer{Issuer: ti, t: t, issuer: ti.URL()}
}

func (ti *testIssuer) sign(kid, typ string, claims map[string]any) string {
	return ti.Sign(kid, typ, claims)
}
func (ti *testIssuer) claims(resource string) map[string]any { return ti.Claims(resource) }

// provider returns a JWKS provider discovering the keys from the issuer.
func (ti *testIssuer) provider() *JWKSProvider {
	return NewJWKSProvider(JWKSConfig{Issuer: ti.issuer, HTTPClient: ti.Client()})
}

// verifier returns a JWT verifier for the issuer.
func (ti *testIssuer) verifier(p KeyProvider) *JWTVerifier {
	ti.t.Helper()
	v, err := NewJWTVerifier(JWTConfig{
		Issuer:     ti.issuer,
		Algorithms: []string{"RS256", "ES256", "EdDSA"},
		Keys:       p,
	})
	if err != nil {
		ti.t.Fatal(err)
	}
	return v
}
