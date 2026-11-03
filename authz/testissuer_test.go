// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// testIssuer is an in-test authorization server: it serves RFC 8414 (or
// OIDC) metadata and a JWKS document over TLS, and signs tokens.
type testIssuer struct {
	t      *testing.T
	srv    *httptest.Server
	issuer string

	mu        sync.Mutex
	private   map[string]signingKey // all keys that can sign, by kid
	published []string              // kids currently in the JWKS
	jwksFail  bool                  // answer the JWKS request with 500

	jwksHits atomic.Int32
}

type signingKey struct {
	alg jose.SignatureAlgorithm
	key crypto.Signer
}

// newTestIssuer starts an issuer at <server>/realm. If oidcOnly is set, it
// serves only the OIDC "path appending" metadata location.
func newTestIssuer(t *testing.T, oidcOnly bool) *testIssuer {
	t.Helper()
	ti := &testIssuer{t: t, private: map[string]signingKey{}}
	mux := http.NewServeMux()
	ti.srv = httptest.NewTLSServer(mux)
	t.Cleanup(ti.srv.Close)
	ti.issuer = ti.srv.URL + "/realm"

	metadata := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                   ti.issuer,
			"jwks_uri":                 ti.srv.URL + "/jwks",
			"authorization_endpoint":   ti.srv.URL + "/authorize",
			"token_endpoint":           ti.srv.URL + "/token",
			"response_types_supported": []string{"code"},
		})
	}
	if oidcOnly {
		mux.HandleFunc("/realm/.well-known/openid-configuration", metadata)
	} else {
		mux.HandleFunc("/.well-known/oauth-authorization-server/realm", metadata)
	}
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		ti.jwksHits.Add(1)
		ti.mu.Lock()
		defer ti.mu.Unlock()
		if ti.jwksFail {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		var set jose.JSONWebKeySet
		for _, kid := range ti.published {
			k := ti.private[kid]
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.key.Public(), KeyID: kid, Algorithm: string(k.alg), Use: "sig"})
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		json.NewEncoder(w).Encode(set)
	})

	ti.addKey("rsa1", jose.RS256, true)
	ti.addKey("ec1", jose.ES256, true)
	ti.addKey("ed1", jose.EdDSA, true)
	return ti
}

// addKey creates a key; published controls whether it appears in the JWKS.
func (ti *testIssuer) addKey(kid string, alg jose.SignatureAlgorithm, published bool) {
	ti.t.Helper()
	var key crypto.Signer
	var err error
	switch alg {
	case jose.RS256:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case jose.ES256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.EdDSA:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		ti.t.Fatalf("unsupported algorithm %s", alg)
	}
	if err != nil {
		ti.t.Fatal(err)
	}
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ti.private[kid] = signingKey{alg: alg, key: key}
	if published {
		ti.published = append(ti.published, kid)
	}
}

func (ti *testIssuer) publish(kid string) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ti.published = append(ti.published, kid)
}

func (ti *testIssuer) setJWKSFail(fail bool) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ti.jwksFail = fail
}

// claims returns a valid claim set for resource, expiring in an hour.
func (ti *testIssuer) claims(resource string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":       ti.issuer,
		"sub":       "alice",
		"aud":       []string{resource},
		"client_id": "agent-1",
		"scope":     "mcp files:read",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"jti":       "token-1",
	}
}

// sign signs claims with the key kid; typ is the JWT "typ" header ("" omits
// it).
func (ti *testIssuer) sign(kid, typ string, claims map[string]any) string {
	ti.t.Helper()
	ti.mu.Lock()
	k, ok := ti.private[kid]
	ti.mu.Unlock()
	if !ok {
		ti.t.Fatalf("unknown kid %q", kid)
	}
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: jose.JSONWebKey{Key: k.key, KeyID: kid}}, opts)
	if err != nil {
		ti.t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		ti.t.Fatal(err)
	}
	return tok
}

// provider returns a JWKS provider discovering the keys from the issuer.
func (ti *testIssuer) provider() *JWKSProvider {
	return NewJWKSProvider(JWKSConfig{Issuer: ti.issuer, HTTPClient: ti.srv.Client()})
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
