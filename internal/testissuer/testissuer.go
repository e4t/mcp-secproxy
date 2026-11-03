// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package testissuer is an in-test OAuth authorization server: it serves RFC
// 8414 (or OIDC) metadata and a JWKS document over TLS and signs JWT access
// tokens.
package testissuer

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

// Issuer is an in-test authorization server: it serves RFC 8414 (or
// OIDC) metadata and a JWKS document over TLS, and signs tokens.
type Issuer struct {
	t      testing.TB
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

// New starts an issuer at <server>/realm. If oidcOnly is set, it
// serves only the OIDC "path appending" metadata location.
func New(t testing.TB, oidcOnly bool) *Issuer {
	t.Helper()
	ti := &Issuer{t: t, private: map[string]signingKey{}}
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

	ti.AddKey("rsa1", jose.RS256, true)
	ti.AddKey("ec1", jose.ES256, true)
	ti.AddKey("ed1", jose.EdDSA, true)
	return ti
}

// AddKey creates a key; published controls whether it appears in the JWKS.
func (ti *Issuer) AddKey(kid string, alg jose.SignatureAlgorithm, published bool) {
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

// Publish adds an existing key to the JWKS.
func (ti *Issuer) Publish(kid string) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ti.published = append(ti.published, kid)
}

// SetJWKSFail makes JWKS requests fail (or succeed again).
func (ti *Issuer) SetJWKSFail(fail bool) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	ti.jwksFail = fail
}

// Claims returns a valid claim set for resource, expiring in an hour.
func (ti *Issuer) Claims(resource string) map[string]any {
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

// Sign signs claims with the key kid; typ is the JWT "typ" header ("" omits
// it).
func (ti *Issuer) Sign(kid, typ string, claims map[string]any) string {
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

// URL returns the issuer identifier.
func (ti *Issuer) URL() string { return ti.issuer }

// Client returns an HTTP client that trusts the issuer's TLS certificate.
func (ti *Issuer) Client() *http.Client { return ti.srv.Client() }

// JWKSHits returns the number of JWKS requests served.
func (ti *Issuer) JWKSHits() int32 { return ti.jwksHits.Load() }
