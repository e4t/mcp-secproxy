// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sort"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
)

var (
	errGraceExpired = errors.New("grace period expired without activity")
	errTokenExpired = errors.New("token expired and was not refreshed in time")
)

// lifecycle holds the activity and deadline state of a session (§4.9, D17).
// It is protected by Session.lifeMu.
type lifecycle struct {
	active   int         // HTTP requests and streams in progress
	grace    *time.Timer // runs while active == 0
	deadline *time.Timer // token deadline
}

// startLifecycle arms the grace timer (no activity yet) and the token
// deadline of the initial token.
func (s *Session) startLifecycle() {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	s.armGraceLocked()
	s.armDeadlineLocked(s.auth.Load())
}

// Begin records the start of an HTTP request or stream of this session (POST,
// GET, resumption). Call the returned function when it ends. While any
// activity is in progress the grace timer is stopped; when the last one
// ends, it starts (D27).
func (s *Session) Begin() (end func()) {
	s.lifeMu.Lock()
	s.life.active++
	if s.life.grace != nil {
		s.life.grace.Stop()
		s.life.grace = nil
	}
	s.lifeMu.Unlock()

	ended := false
	return func() {
		s.lifeMu.Lock()
		defer s.lifeMu.Unlock()
		if ended {
			return
		}
		ended = true
		s.life.active--
		if s.life.active == 0 {
			s.armGraceLocked()
		}
	}
}

func (s *Session) armGraceLocked() {
	d := s.route.opts.GracePeriod
	if d <= 0 {
		return
	}
	if s.life.grace != nil {
		s.life.grace.Stop()
	}
	s.life.grace = time.AfterFunc(d, func() { s.Close(errGraceExpired) })
}

// armDeadlineLocked sets the session deadline to the token's expiry minus
// the close margin (D17). Without a token there is no deadline.
func (s *Session) armDeadlineLocked(info *authz.Info) {
	if s.life.deadline != nil {
		s.life.deadline.Stop()
		s.life.deadline = nil
	}
	if info == nil || info.Expiry.IsZero() {
		return
	}
	d := time.Until(info.Expiry.Add(-s.route.opts.CloseMargin))
	s.life.deadline = time.AfterFunc(max(d, 0), func() { s.Close(errTokenExpired) })
}

func (s *Session) stopLifecycle() {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.life.grace != nil {
		s.life.grace.Stop()
	}
	if s.life.deadline != nil {
		s.life.deadline.Stop()
	}
}

// UpdateCredential is called by the front end for every request of the
// session with the request's verified token. If the token differs from the
// one last accepted, the inspector decides (OnCredentialUpdate, §5):
//
//   - Allow: the token becomes current and the session deadline moves (D17).
//   - Deny: the request must be rejected (403); the session keeps its token.
//   - Terminate: the session is closed; the request gets 404 like any later
//     one, and the client has to start a new session.
//
// A token of a different client identity is always denied; the SDK's
// session binding rejects it before, so this is a safeguard.
func (s *Session) UpdateCredential(ctx context.Context, info *authz.Info) inspect.Verdict {
	old := s.auth.Load()
	if old == nil || info == nil || sameToken(old, info) {
		return inspect.Allowed
	}
	if old.Identity() != info.Identity() {
		return inspect.DenyWith("token belongs to a different client identity")
	}
	u := diffCredential(old, info)
	v, err := s.ins.OnCredentialUpdate(ctx, s, u)
	if err != nil {
		s.logger.Error("inspector failed on a credential update; denying", "error", err)
		return inspect.DenyWith("denied: policy evaluation failed")
	}
	switch v.Action {
	case inspect.Allow:
		s.auth.Store(info)
		s.lifeMu.Lock()
		s.armDeadlineLocked(info)
		s.lifeMu.Unlock()
		return inspect.Allowed
	case inspect.Terminate:
		go s.Close(errors.New("inspector terminated the session on a credential update"))
		return v
	case inspect.Deny:
		return v
	}
	s.logger.Error("inspector returned an invalid action for a credential update; denying", "action", v.Action)
	return inspect.DenyWith("denied: policy evaluation failed")
}

// sameToken reports whether two verified tokens are the same token.
func sameToken(a, b *authz.Info) bool {
	return a.TokenID == b.TokenID && a.Expiry.Equal(b.Expiry) && a.IssuedAt.Equal(b.IssuedAt) &&
		reflect.DeepEqual(a.Claims, b.Claims)
}

// volatileClaims change with every refresh and are not reported as changes.
var volatileClaims = []string{"exp", "iat", "nbf", "jti"}

func diffCredential(old, cur *authz.Info) inspect.CredentialUpdate {
	u := inspect.CredentialUpdate{Old: old, New: cur}
	for _, sc := range cur.Scopes {
		if !slices.Contains(old.Scopes, sc) {
			u.ScopesAdded = append(u.ScopesAdded, sc)
		}
	}
	for _, sc := range old.Scopes {
		if !slices.Contains(cur.Scopes, sc) {
			u.ScopesRemoved = append(u.ScopesRemoved, sc)
		}
	}
	names := map[string]bool{}
	for k := range old.Claims {
		names[k] = true
	}
	for k := range cur.Claims {
		names[k] = true
	}
	for k := range names {
		if slices.Contains(volatileClaims, k) {
			continue
		}
		if !reflect.DeepEqual(old.Claims[k], cur.Claims[k]) {
			u.ChangedClaims = append(u.ChangedClaims, k)
		}
	}
	sort.Strings(u.ChangedClaims)
	return u
}
