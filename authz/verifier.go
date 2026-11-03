// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import (
	"context"
	"crypto"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/auth"
)

// ErrInvalidToken is returned (wrapped) when a token cannot be verified; it
// results in 401 Unauthorized. It is the SDK's auth.ErrInvalidToken.
var ErrInvalidToken = auth.ErrInvalidToken

// ErrUnknownKey is returned by a KeyProvider when no key with the requested
// key ID exists.
var ErrUnknownKey = errors.New("unknown signing key")

// TokenVerifier verifies a bearer token and returns its claims. Errors must
// wrap ErrInvalidToken for invalid tokens (401); any other error is treated
// as an internal failure (500). The audience is checked by the middleware,
// per route (D20). r is the HTTP request, or nil for non-HTTP transports.
type TokenVerifier interface {
	Verify(ctx context.Context, token string, r *http.Request) (*Info, error)
}

// KeyProvider supplies signature verification keys and owns their rotation.
type KeyProvider interface {
	// Key returns the public key with the given key ID. If keyID is empty
	// and the provider has exactly one key, that key is returned. It
	// returns an error wrapping ErrUnknownKey if no matching key exists.
	Key(ctx context.Context, keyID string) (crypto.PublicKey, error)
	// Refresh reloads the keys.
	Refresh(ctx context.Context) error
}

// RevocationChecker optionally checks whether a verified token has been
// revoked (§6).
type RevocationChecker interface {
	Revoked(ctx context.Context, info *Info) (bool, error)
}
