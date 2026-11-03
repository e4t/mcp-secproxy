// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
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

// armDeadlineLocked sets the session deadline (D17): the token's expiry
// minus half the close margin. Streams of the same token are cut at expiry
// minus the full close margin (with -31003 for pending requests, §6.1), so
// they end before the session closes; the session still closes before the
// token expires. Without a token there is no deadline.
func (s *Session) armDeadlineLocked(info *authz.Info) {
	if s.life.deadline != nil {
		s.life.deadline.Stop()
		s.life.deadline = nil
	}
	if info == nil || info.Expiry.IsZero() {
		return
	}
	d := time.Until(info.Expiry.Add(-s.route.opts.CloseMargin / 2))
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
	return s.checkCredential(ctx, info, func(info *authz.Info) {
		s.lifeMu.Lock()
		defer s.lifeMu.Unlock()
		s.armDeadlineLocked(info)
	})
}
