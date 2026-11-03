// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/inspect"
)

func closedWithin(s interface{ Done() <-chan struct{} }, d time.Duration) bool {
	select {
	case <-s.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func newLifecycleSession(t *testing.T, route *Route, auth *authz.Info) *Session {
	t.Helper()
	s, err := route.NewSession(context.Background(), SessionParams{ID: "life", Initialize: initParams(), Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(errors.New("test done")) })
	return s
}

func TestGracePeriod(t *testing.T) {
	route := newTestRoute(t, nil, nil, func(o *RouteOptions) { o.GracePeriod = 300 * time.Millisecond })

	// Without any activity the session expires after the grace period.
	s := newLifecycleSession(t, route, nil)
	if !closedWithin(s, 5*time.Second) {
		t.Fatal("idle session not closed after the grace period")
	}
	if route.Session("life") != nil {
		t.Error("closed session still registered")
	}

	// Activity keeps it open; new activity within the grace period cancels
	// the timer.
	s = newLifecycleSession(t, route, nil)
	end := s.Begin()
	if closedWithin(s, 600*time.Millisecond) {
		t.Fatal("session closed during activity")
	}
	end()
	end() // ending twice is harmless
	time.Sleep(100 * time.Millisecond)
	end = s.Begin()
	if closedWithin(s, 500*time.Millisecond) {
		t.Fatal("session closed although activity resumed within the grace period")
	}
	end()
	if !closedWithin(s, 5*time.Second) {
		t.Fatal("session not closed after activity ended")
	}
}

func token(id string, expiresIn time.Duration, scopes ...string) *authz.Info {
	return &authz.Info{
		Issuer: "https://idp", Subject: "alice", ClientID: "agent",
		Scopes: scopes, Expiry: time.Now().Add(expiresIn), TokenID: id,
		Claims: map[string]any{"sub": "alice", "jti": id, "groups": []any{"dev"}},
	}
}

func TestTokenDeadline(t *testing.T) {
	route := newTestRoute(t, nil, nil, func(o *RouteOptions) { o.CloseMargin = time.Second })
	s := newLifecycleSession(t, route, token("t1", 1300*time.Millisecond))
	if !closedWithin(s, 5*time.Second) {
		t.Fatal("session not closed at exp - close_margin/2")
	}

	// A refreshed token moves the deadline (D17).
	s = newLifecycleSession(t, route, token("t2", 1300*time.Millisecond))
	if v := s.UpdateCredential(context.Background(), token("t3", time.Hour)); v.Action != inspect.Allow {
		t.Fatalf("refresh not accepted: %+v", v)
	}
	if closedWithin(s, time.Second) {
		t.Fatal("session closed although the token was refreshed")
	}
	if s.Auth().TokenID != "t3" {
		t.Errorf("current token = %s, want t3", s.Auth().TokenID)
	}
}

func TestCredentialUpdate(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{}
	route := newTestRoute(t, rec, nil)
	s := newLifecycleSession(t, route, token("t1", time.Hour, "mcp", "files:write"))

	// The same token is not reported.
	same := token("t1", time.Hour, "mcp", "files:write")
	same.Expiry = s.Auth().Expiry
	if s.UpdateCredential(ctx, same); rec.updateCount() != 0 {
		t.Fatalf("identical token reported as an update")
	}

	// Scope and claim changes are reported; Deny keeps the old token.
	rec.cred = func(u inspect.CredentialUpdate) (inspect.Verdict, error) {
		if len(u.ScopesRemoved) > 0 {
			return inspect.DenyWith("scope removed"), nil
		}
		return inspect.Allowed, nil
	}
	reduced := token("t2", time.Hour, "mcp")
	reduced.Claims["groups"] = []any{"ops"}
	if v := s.UpdateCredential(ctx, reduced); v.Action != inspect.Deny {
		t.Fatalf("verdict = %+v, want Deny", v)
	}
	u := rec.updates[len(rec.updates)-1]
	if !slices.Equal(u.ScopesRemoved, []string{"files:write"}) || len(u.ScopesAdded) != 0 || !slices.Equal(u.ChangedClaims, []string{"groups"}) {
		t.Errorf("update = %+v", u)
	}
	if s.Auth().TokenID != "t1" {
		t.Errorf("denied token became current")
	}

	// Another identity is always denied, without asking the inspector.
	other := token("t3", time.Hour, "mcp", "files:write")
	other.Subject = "mallory"
	before := rec.updateCount()
	if v := s.UpdateCredential(ctx, other); v.Action != inspect.Deny || rec.updateCount() != before {
		t.Errorf("foreign identity: verdict %+v, inspector asked: %v", v, rec.updateCount() != before)
	}

	// Terminate closes the session.
	rec.cred = func(inspect.CredentialUpdate) (inspect.Verdict, error) { return inspect.TerminateWith("bye"), nil }
	if v := s.UpdateCredential(ctx, token("t4", time.Hour, "mcp")); v.Action != inspect.Terminate {
		t.Fatalf("verdict = %+v, want Terminate", v)
	}
	if !closedWithin(s, 5*time.Second) {
		t.Fatal("session not closed after Terminate on a credential update")
	}
}
