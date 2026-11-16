// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package reqstate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newRing(t *testing.T, c *clock) *Ring {
	t.Helper()
	r, err := NewRing(15*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r.now = c.now
	return r
}

func binding() State {
	return State{
		Identity: "alice", Claims: ClaimsFingerprint(&authz.Info{Scopes: []string{"mcp"}}),
		Route: "all", Member: "fs", Call: CallHash("ask", json.RawMessage(`{"a":1,"b":2}`)),
	}
}

func TestSealOpen(t *testing.T) {
	c := &clock{t: time.Unix(10000, 0)}
	r := newRing(t, c)
	st := binding()
	st.Answers = []Answer{{Request: Hash(json.RawMessage(`{"message":"name?"}`)), Response: json.RawMessage(`{"action":"accept","content":{"name":"Alice"}}`)}}
	st.Round = 1
	tok, err := r.Seal(st)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tok, "Alice") {
		t.Fatal("token not encrypted")
	}
	got, outcome := r.Check(tok, binding())
	if outcome != Valid || got.Round != 1 || len(got.Answers) != 1 || string(got.Answers[0].Response) != string(st.Answers[0].Response) {
		t.Fatalf("Check = %+v, %v", got, outcome)
	}
	if !got.Expiry.Equal(c.t.Add(15 * time.Minute)) {
		t.Errorf("expiry %v", got.Expiry)
	}
}

func TestCheckOutcomes(t *testing.T) {
	c := &clock{t: time.Unix(10000, 0)}
	r := newRing(t, c)
	tok, _ := r.Seal(binding())

	mod := func(f func(*State)) State {
		s := binding()
		f(&s)
		return s
	}
	for name, tc := range map[string]struct {
		token string
		want  State
		out   Outcome
	}{
		"other identity": {tok, mod(func(s *State) { s.Identity = "mallory" }), Rejected},
		"changed claims": {tok, mod(func(s *State) { s.Claims = ClaimsFingerprint(&authz.Info{Scopes: []string{"mcp", "admin"}}) }), Fresh},
		"other call":     {tok, mod(func(s *State) { s.Call = CallHash("ask", json.RawMessage(`{"a":2}`)) }), Fresh},
		"other member":   {tok, mod(func(s *State) { s.Member = "git" }), Fresh},
		"other route":    {tok, mod(func(s *State) { s.Route = "fs" }), Fresh},
		"garbage":        {"!!!", binding(), Fresh},
		"empty":          {"", binding(), Fresh},
	} {
		if _, out := r.Check(tc.token, tc.want); out != tc.out {
			t.Errorf("%s: %v, want %v", name, out, tc.out)
		}
	}

	// Any altered byte breaks authentication, including the key ID.
	raw, _ := base64.RawURLEncoding.DecodeString(tok)
	for _, i := range []int{1, 5, 9, len(raw) / 2, len(raw) - 1} {
		alt := bytes.Clone(raw)
		alt[i] ^= 1
		if _, out := r.Check(base64.RawURLEncoding.EncodeToString(alt), binding()); out != Fresh {
			t.Errorf("byte %d altered: %v", i, out)
		}
	}

	// Another ring (a restart) cannot verify it.
	if _, out := newRing(t, c).Check(tok, binding()); out != Fresh {
		t.Errorf("other ring: %v", out)
	}
	// Expiry.
	c.t = c.t.Add(15 * time.Minute)
	if _, out := r.Check(tok, binding()); out != Fresh {
		t.Errorf("expired: %v", out)
	}
}

func TestKeyRotation(t *testing.T) {
	c := &clock{t: time.Unix(10000, 0)}
	r := newRing(t, c)
	first, _ := r.Seal(binding())

	// Within the signing window (L − E = 45 min) the key is reused.
	c.t = c.t.Add(44 * time.Minute)
	late, _ := r.Seal(binding()) // valid until 59 min
	if len(r.keys) != 1 {
		t.Fatalf("%d keys within the signing window", len(r.keys))
	}
	// Afterwards a new key signs; the old one still verifies.
	c.t = c.t.Add(2 * time.Minute) // 46 min
	if _, err := r.Seal(binding()); err != nil {
		t.Fatal(err)
	}
	if len(r.keys) != 2 {
		t.Fatalf("%d keys after rotation, want 2", len(r.keys))
	}
	if _, out := r.Check(late, binding()); out != Valid {
		t.Errorf("token of the previous key: %v", out)
	}
	// The old key is discarded when it is L old; no token it signed is
	// still valid then.
	c.t = time.Unix(10000, 0).Add(time.Hour)
	if _, err := r.Open(late); err != ErrUnverifiable {
		t.Errorf("token of a discarded key opened: %v", err)
	}
	if _, err := r.Open(first); err != ErrUnverifiable {
		t.Errorf("first token opened: %v", err)
	}
	if len(r.keys) > 2 {
		t.Errorf("%d keys alive", len(r.keys))
	}
}

func TestNewRingChecksLifetime(t *testing.T) {
	if _, err := NewRing(15*time.Minute, 20*time.Minute); err == nil {
		t.Error("lifetime < 2 × max age accepted")
	}
}

func TestHashes(t *testing.T) {
	if !bytes.Equal(CallHash("t", json.RawMessage(`{"a":1,"b":{"y":2,"x":1}}`)), CallHash("t", json.RawMessage(` { "b":{"x":1,"y":2}, "a":1 }`))) {
		t.Error("call hash depends on key order or whitespace")
	}
	if bytes.Equal(CallHash("t", json.RawMessage(`{"a":1}`)), CallHash("u", json.RawMessage(`{"a":1}`))) {
		t.Error("call hash ignores the tool name")
	}
	if bytes.Equal(CallHash("t", json.RawMessage(`{"a":1}`)), CallHash("t", json.RawMessage(`{"a":1.0}`))) {
		t.Error("numbers not kept as written")
	}
	if !bytes.Equal(CallHash("t", nil), CallHash("t", json.RawMessage("null"))) {
		t.Error("missing arguments differ from null")
	}

	base := &authz.Info{Scopes: []string{"b", "a"}, Claims: map[string]any{"sub": "alice", "exp": 1, "jti": "x"}}
	refreshed := &authz.Info{Scopes: []string{"a", "b"}, Claims: map[string]any{"sub": "alice", "exp": 2, "jti": "y", "iat": 3}}
	if !bytes.Equal(ClaimsFingerprint(base), ClaimsFingerprint(refreshed)) {
		t.Error("fingerprint changes with volatile claims or scope order")
	}
	changed := &authz.Info{Scopes: []string{"a"}, Claims: map[string]any{"sub": "alice"}}
	if bytes.Equal(ClaimsFingerprint(base), ClaimsFingerprint(changed)) {
		t.Error("fingerprint ignores a removed scope")
	}
	groups := &authz.Info{Scopes: []string{"a", "b"}, Claims: map[string]any{"sub": "alice", "groups": []any{"admin"}}}
	if bytes.Equal(ClaimsFingerprint(base), ClaimsFingerprint(groups)) {
		t.Error("fingerprint ignores a changed claim")
	}
}
