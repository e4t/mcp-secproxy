// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package inspect

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/e4t/mcp-secproxy/authz"
)

// testSession is a minimal SessionContext.
type testSession struct{ values sync.Map }

func (*testSession) ID() string                     { return "s1" }
func (*testSession) Route() string                  { return "fs" }
func (*testSession) Auth() *authz.Info              { return nil }
func (*testSession) ClientInfo() (string, string)   { return "test", "1.0" }
func (*testSession) ProtocolVersion() string        { return "2025-11-25" }
func (s *testSession) Values() *sync.Map            { return &s.values }
func (*testSession) VisibleCatalog(string) *Catalog { return nil }
func (*testSession) Terminate(error)                {}

// recorder is an inspector that returns fixed results and records calls.
type recorder struct {
	PassThrough
	name    string
	log     *[]string
	verdict Verdict
	err     error
	openErr error
	seen    []json.RawMessage // payloads passed to Inspect
}

func (r *recorder) OnSessionOpen(context.Context, SessionContext) error {
	*r.log = append(*r.log, r.name+".open")
	return r.openErr
}

func (r *recorder) Inspect(_ context.Context, _ SessionContext, m *Message) (Verdict, error) {
	r.seen = append(r.seen, m.Payload)
	*r.log = append(*r.log, r.name+".inspect")
	return r.verdict, r.err
}

func (r *recorder) OnCredentialUpdate(context.Context, SessionContext, CredentialUpdate) (Verdict, error) {
	*r.log = append(*r.log, r.name+".cred")
	return r.verdict, r.err
}

func (r *recorder) OnCatalog(context.Context, string, *Catalog) {
	*r.log = append(*r.log, r.name+".catalog")
}

func (r *recorder) OnSessionClose(context.Context, SessionContext, error) {
	*r.log = append(*r.log, r.name+".close")
}

func newRecorders(log *[]string, names ...string) []*recorder {
	var rs []*recorder
	for _, n := range names {
		rs = append(rs, &recorder{name: n, log: log, verdict: Allowed})
	}
	return rs
}

func chainOf(rs []*recorder) Inspector {
	var ins []Inspector
	for _, r := range rs {
		ins = append(ins, r)
	}
	return Chain(ins...)
}

func TestChainInspectFirstDenyWins(t *testing.T) {
	var log []string
	rs := newRecorders(&log, "a", "b", "c")
	rs[1].verdict = DenyWith("no")
	v, err := chainOf(rs).Inspect(context.Background(), &testSession{}, &Message{Payload: json.RawMessage(`{}`)})
	if err != nil || v.Action != Deny || v.Error.Message != "no" {
		t.Fatalf("got %+v, %v; want Deny", v, err)
	}
	if want := []string{"a.inspect", "b.inspect"}; !slices.Equal(log, want) {
		t.Errorf("calls = %v, want %v", log, want)
	}
}

func TestChainInspectModifyFeedsNext(t *testing.T) {
	var log []string
	rs := newRecorders(&log, "a", "b")
	rs[0].verdict = ModifyTo(json.RawMessage(`{"x":1}`))
	m := &Message{Payload: json.RawMessage(`{"x":0}`)}
	v, err := chainOf(rs).Inspect(context.Background(), &testSession{}, m)
	if err != nil || v.Action != Modify || string(v.Payload) != `{"x":1}` {
		t.Fatalf("got %+v, %v; want Modify to {\"x\":1}", v, err)
	}
	if got := string(rs[1].seen[0]); got != `{"x":1}` {
		t.Errorf("second inspector saw %s, want the modified payload", got)
	}
	if string(m.Payload) != `{"x":0}` {
		t.Errorf("caller's message was mutated: %s", m.Payload)
	}
}

func TestChainInspectErrors(t *testing.T) {
	var log []string
	rs := newRecorders(&log, "a", "b")
	rs[0].err = errors.New("boom")
	if _, err := chainOf(rs).Inspect(context.Background(), &testSession{}, &Message{}); err == nil {
		t.Error("inspector error not returned")
	}
	rs[0].err = nil
	rs[0].verdict = Verdict{Action: Modify, Payload: json.RawMessage(`{broken`)}
	if _, err := chainOf(rs).Inspect(context.Background(), &testSession{}, &Message{}); err == nil {
		t.Error("invalid Modify payload not rejected")
	}
}

func TestChainSessionOpenRejection(t *testing.T) {
	var log []string
	rs := newRecorders(&log, "a", "b", "c")
	rs[2].openErr = errors.New("rejected")
	if err := chainOf(rs).OnSessionOpen(context.Background(), &testSession{}); err == nil {
		t.Fatal("rejection not returned")
	}
	// a and b accepted the session and must see exactly one close, in
	// reverse order; c never accepted it.
	want := []string{"a.open", "b.open", "c.open", "b.close", "a.close"}
	if !slices.Equal(log, want) {
		t.Errorf("calls = %v, want %v", log, want)
	}
}

func TestChainCloseReverseAndBroadcast(t *testing.T) {
	var log []string
	c := chainOf(newRecorders(&log, "a", "b"))
	c.OnCatalog(context.Background(), "fs", &Catalog{})
	c.OnSessionClose(context.Background(), &testSession{}, nil)
	want := []string{"a.catalog", "b.catalog", "b.close", "a.close"}
	if !slices.Equal(log, want) {
		t.Errorf("calls = %v, want %v", log, want)
	}
}

func TestChainCredentialUpdate(t *testing.T) {
	var log []string
	rs := newRecorders(&log, "a", "b")
	rs[0].verdict = TerminateWith("scope removed")
	v, err := chainOf(rs).OnCredentialUpdate(context.Background(), &testSession{}, CredentialUpdate{})
	if err != nil || v.Action != Terminate {
		t.Fatalf("got %+v, %v; want Terminate", v, err)
	}
	rs[0].verdict = ModifyTo(json.RawMessage(`{}`))
	if _, err := chainOf(rs).OnCredentialUpdate(context.Background(), &testSession{}, CredentialUpdate{}); err == nil {
		t.Error("Modify for a credential update not rejected")
	}
}

func TestChainFlattening(t *testing.T) {
	if _, ok := Chain().(PassThrough); !ok {
		t.Error("empty chain should be PassThrough")
	}
	r := &recorder{}
	if Chain(nil, r) != Inspector(r) {
		t.Error("single-element chain should be the element itself")
	}
	var log []string
	rs := newRecorders(&log, "a", "b", "c")
	nested := Chain(rs[0], Chain(rs[1], rs[2]))
	if got := len(nested.(chain)); got != 3 {
		t.Errorf("nested chain has %d elements, want 3", got)
	}
}

func TestVerdictValidate(t *testing.T) {
	for _, tc := range []struct {
		v  Verdict
		ok bool
	}{
		{Allowed, true},
		{DenyWith("x"), true},
		{TerminateWith("x"), true},
		{ModifyTo(json.RawMessage(`{"a":1}`)), true},
		{Verdict{Action: Modify}, false},
		{Verdict{Action: Action(42)}, false},
	} {
		if err := tc.v.Validate(); (err == nil) != tc.ok {
			t.Errorf("Validate(%+v) = %v, want ok = %v", tc.v, err, tc.ok)
		}
	}
}

func TestRegistry(t *testing.T) {
	if !slices.Contains(Names(), "passthrough") {
		t.Fatalf("passthrough not registered: %v", Names())
	}
	in, err := New("passthrough", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := in.(PassThrough); !ok {
		t.Errorf("New(passthrough) = %T", in)
	}
	if _, err := New("nonexistent", Options{}); err == nil || !strings.Contains(err.Error(), "unknown inspector") {
		t.Errorf("New(nonexistent) = %v", err)
	}

	Register("test-failing", func(Options) (Inspector, error) { return nil, errors.New("bad settings") })
	if _, err := New("test-failing", Options{}); err == nil || !strings.Contains(err.Error(), "bad settings") {
		t.Errorf("factory error not returned: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("duplicate Register did not panic")
		}
	}()
	Register("passthrough", func(Options) (Inspector, error) { return PassThrough{}, nil })
}
