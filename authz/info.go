// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package authz provides token verification and the proxy's normalized view
// of a verified access token (DESIGN.md §6).
package authz

import (
	"slices"
	"strconv"
	"time"
)

// Info is the proxy's normalized view of a verified access token.
type Info struct {
	Issuer   string
	Subject  string
	ClientID string
	Audience []string
	Scopes   []string
	Expiry   time.Time
	IssuedAt time.Time
	// TokenID is the jti claim, for revocation checks.
	TokenID string
	// Claims holds all claims of the token, for inspector policies.
	Claims map[string]any
}

// Identity is the client identity (iss, sub, client_id): the principal plus
// the client application. It is the binding key for back-end instances
// (DESIGN.md §0, D27). Scopes and other claims are not part of it.
type Identity struct {
	Issuer   string
	Subject  string
	ClientID string
}

// Identity returns the client identity of the token.
func (i *Info) Identity() Identity {
	return Identity{Issuer: i.Issuer, Subject: i.Subject, ClientID: i.ClientID}
}

// HasScope reports whether the token grants scope s.
func (i *Info) HasScope(s string) bool {
	return slices.Contains(i.Scopes, s)
}

// Key returns an unambiguous string encoding of the identity, suitable as a
// map key or as the SDK's TokenInfo.UserID.
func (id Identity) Key() string {
	// Length-prefixed fields cannot be confused by values containing the
	// separator.
	return lp(id.Issuer) + lp(id.Subject) + lp(id.ClientID)
}

func lp(s string) string {
	return strconv.Itoa(len(s)) + ":" + s
}
