// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
)

var (
	errGraceExpired = errors.New("grace period expired without activity")
	errTokenExpired = errors.New("token expired and was not refreshed in time")
)

// lifecycle holds the activity and deadline state of a stateful session
// (§4.9, D17).
type lifecycle struct {
	gracePeriod time.Duration
	closeMargin time.Duration
	close       func(error) // closes the session

	mu       sync.Mutex
	active   int         // HTTP requests and streams in progress
	grace    *time.Timer // runs while active == 0
	deadline *time.Timer // token deadline
}

func (l *lifecycle) init(gracePeriod, closeMargin time.Duration, close func(error)) {
	l.gracePeriod, l.closeMargin, l.close = gracePeriod, closeMargin, close
}

// start arms the grace timer (no activity yet) and the token deadline of the
// initial token.
func (l *lifecycle) start(info *authz.Info) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.armGraceLocked()
	l.armDeadlineLocked(info)
}

// begin records the start of an HTTP request or stream of the session (POST,
// GET, resumption). Call the returned function when it ends. While any
// activity is in progress the grace timer is stopped; when the last one
// ends, it starts (D27).
func (l *lifecycle) begin() (end func()) {
	l.mu.Lock()
	l.active++
	if l.grace != nil {
		l.grace.Stop()
		l.grace = nil
	}
	l.mu.Unlock()

	ended := false
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if ended {
			return
		}
		ended = true
		l.active--
		if l.active == 0 {
			l.armGraceLocked()
		}
	}
}

func (l *lifecycle) armGraceLocked() {
	if l.gracePeriod <= 0 {
		return
	}
	if l.grace != nil {
		l.grace.Stop()
	}
	l.grace = time.AfterFunc(l.gracePeriod, func() { l.close(errGraceExpired) })
}

// armDeadline sets the session deadline (D17): the token's expiry minus half
// the close margin. Streams of the same token are cut at expiry minus the
// full close margin (with -31003 for pending requests, §6.1), so they end
// before the session closes; the session still closes before the token
// expires. Without a token there is no deadline.
func (l *lifecycle) armDeadline(info *authz.Info) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.armDeadlineLocked(info)
}

func (l *lifecycle) armDeadlineLocked(info *authz.Info) {
	if l.deadline != nil {
		l.deadline.Stop()
		l.deadline = nil
	}
	if info == nil || info.Expiry.IsZero() {
		return
	}
	d := time.Until(info.Expiry.Add(-l.closeMargin / 2))
	l.deadline = time.AfterFunc(max(d, 0), func() { l.close(errTokenExpired) })
}

func (l *lifecycle) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.grace != nil {
		l.grace.Stop()
	}
	if l.deadline != nil {
		l.deadline.Stop()
	}
}

// Begin records the start of an HTTP request or stream of this session; see
// lifecycle.begin.
func (s *Session) Begin() (end func()) { return s.life.begin() }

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
		s.life.armDeadline(info)
		// What the client may see can change with its claims (§5 point 6).
		go s.mirror.refilter(context.WithoutCancel(ctx))
	})
}
