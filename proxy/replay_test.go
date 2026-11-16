// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/reqstate"
	"github.com/e4t/mcp-secproxy/internal/testbackend"
)

// replayOutcomes records OnReplay calls.
type replayOutcomes struct {
	mu  sync.Mutex
	all []string // "member outcome"
}

func (r *replayOutcomes) add(_, member, outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all = append(r.all, member+" "+outcome)
}

func (r *replayOutcomes) count(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, o := range r.all {
		if o == s {
			n++
		}
	}
	return n
}

// replayAggregate is an aggregate of a dual member "fs" and an old
// interactive member "git" with cancel and replay as configured, served to
// stateless clients.
func replayAggregate(t *testing.T, rec *recorder, cfg config.ElicitationReplay) (*Aggregate, *replayOutcomes) {
	t.Helper()
	if rec == nil {
		rec = &recorder{}
	}
	a := preferNewAggregate(newTestAggregate(t, rec,
		testMember{"fs", nil},
		testMember{"git", map[string]string{testbackend.EnvInteractive: "1", testbackend.EnvVersions: v2025}}))
	a.opts.Cache.Get("git").Backend.Config().ElicitationReplay = cfg
	ring, err := reqstate.NewRing(15*time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := &replayOutcomes{}
	a.opts.Replay, a.opts.OnReplay = ring, outcomes.add
	return a, outcomes
}

// elicitingClient answers form elicitations with name Alice and age 42, and
// URL elicitations with accept.
func elicitingClient(asked *atomic.Int32) *mcp.Client {
	return mcp.NewClient(&mcp.Implementation{Name: "stateless-client", Version: "2.0"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, r *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked.Add(1)
			if r.Params.URL != "" {
				return &mcp.ElicitResult{Action: "accept"}, nil
			}
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "Alice", "age": "42"}}, nil
		},
		Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{
			Form: &mcp.FormElicitationCapabilities{}, URL: &mcp.URLElicitationCapabilities{}}},
	})
}

func connectEliciting(t *testing.T, a *Aggregate, asked *atomic.Int32) *mcp.ClientSession {
	t.Helper()
	ts := statelessServer(t, a)
	cs, err := elicitingClient(asked).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()}, &mcp.ClientSessionOptions{ProtocolVersion: v2026})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestReplaySingleElicitation(t *testing.T) {
	rec := &recorder{}
	a, outcomes := replayAggregate(t, rec, config.ElicitationReplay{Enabled: true, Tools: []string{"ask"}})
	var asked atomic.Int32
	cs := connectEliciting(t, a, &asked)

	// The SDK client fulfils the input request and repeats the call.
	if got := call(t, cs, "git.ask"); got != "accept Alice" {
		t.Errorf("git.ask = %q", got)
	}
	if asked.Load() != 1 {
		t.Errorf("client asked %d times, want 1", asked.Load())
	}
	if outcomes.count("git input-required") != 1 || outcomes.count("git completed") != 1 {
		t.Errorf("outcomes %v", outcomes.all)
	}
	for _, want := range []string{
		"server-to-client request elicitation/create@git",  // the member's elicitation
		"client-to-server response elicitation/create@git", // the client's answer, at replay
	} {
		if !rec.seenRouted(want) {
			t.Errorf("inspector did not see %q", want)
		}
	}
}

func TestReplaySeveralElicitations(t *testing.T) {
	// ask2 is annotated idempotentHint: eligible without configuration.
	a, outcomes := replayAggregate(t, nil, config.ElicitationReplay{Enabled: true})
	var asked atomic.Int32
	cs := connectEliciting(t, a, &asked)
	if got := call(t, cs, "git.ask2"); got != "Alice 42" {
		t.Errorf("git.ask2 = %q", got)
	}
	if asked.Load() != 2 || outcomes.count("git input-required") != 2 || outcomes.count("git completed") != 1 {
		t.Errorf("asked %d times, outcomes %v", asked.Load(), outcomes.all)
	}
}

func TestReplayNotApplicable(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.ElicitationReplay
		tool string
	}{
		{"disabled", config.ElicitationReplay{Tools: []string{"ask"}}, "git.ask"},
		{"tool not eligible", config.ElicitationReplay{Enabled: true}, "git.ask"},
		{"URL mode not enabled", config.ElicitationReplay{Enabled: true, Tools: []string{"askurl"}}, "git.askurl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, outcomes := replayAggregate(t, nil, tc.cfg)
			var asked atomic.Int32
			cs := connectEliciting(t, a, &asked)
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tc.tool})
			if err == nil && !res.IsError {
				t.Errorf("%s succeeded: %v", tc.tool, text(t, res))
			}
			if asked.Load() != 0 || outcomes.count("git input-required") != 0 {
				t.Errorf("elicitation reached the client (asked %d, outcomes %v)", asked.Load(), outcomes.all)
			}
		})
	}
}

func TestReplayURLMode(t *testing.T) {
	a, _ := replayAggregate(t, nil, config.ElicitationReplay{Enabled: true, Tools: []string{"askurl"}, URLMode: true})
	var asked atomic.Int32
	cs := connectEliciting(t, a, &asked)
	// The member's elicitation ID changes with every execution; matching
	// ignores it, so the replay is answered from the stored answer.
	if got := call(t, cs, "git.askurl"); got != "accept" || asked.Load() != 1 {
		t.Errorf("git.askurl = %q, asked %d times", got, asked.Load())
	}
}

func TestReplayRoundLimit(t *testing.T) {
	a, outcomes := replayAggregate(t, nil, config.ElicitationReplay{Enabled: true, Tools: []string{"askloop"}})
	ts := statelessServer(t, a)
	// The SDK client stops after 10 retries itself; to reach the proxy's
	// limit the rounds are driven by hand.
	client := mcp.NewClient(&mcp.Implementation{Name: "manual", Version: "1"}, &mcp.ClientOptions{
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		Capabilities:   &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}},
	})
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: ts.Client()},
		&mcp.ClientSessionOptions{ProtocolVersion: v2026})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	params := &mcp.CallToolParams{Name: "git.askloop"}
	for round := 1; ; round++ {
		res, err := cs.CallTool(context.Background(), params)
		if err != nil {
			if !strings.Contains(err.Error(), "too many input rounds") || round != maxReplayRounds+1 {
				t.Errorf("call %d: %v, want the round limit at call %d", round, err, maxReplayRounds+1)
			}
			break
		}
		if !res.NeedsInput() || round > maxReplayRounds {
			t.Fatalf("call %d: no input request or no limit: %+v", round, res)
		}
		responses := mcp.InputResponseMap{}
		for id := range res.InputRequests {
			responses[id] = &mcp.ElicitResult{Action: "accept", Content: map[string]any{}}
		}
		params = &mcp.CallToolParams{Name: "git.askloop", InputResponses: responses, RequestState: res.RequestState}
	}
	if outcomes.count("git round-limit") != 1 || outcomes.count("git input-required") != maxReplayRounds {
		t.Errorf("outcomes %v", outcomes.all)
	}
}

func TestReplayStateChecks(t *testing.T) {
	a, outcomes := replayAggregate(t, nil, config.ElicitationReplay{Enabled: true, Tools: []string{"ask"}})
	ts := tokenServer(t, a)
	ht := &headerTransport{base: ts.Client().Transport}
	ht.token.Store("t1 mcp")
	var asked atomic.Int32
	cs, err := elicitingClient(&asked).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: &http.Client{Transport: ht}}, &mcp.ClientSessionOptions{ProtocolVersion: v2026})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	ctx := context.Background()

	// A token that does not verify (e.g. from before a restart) starts a
	// fresh round; the client is asked again and the call completes.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "git.ask", RequestState: "bogus",
		InputResponses: mcp.InputResponseMap{"elicitation-1": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"name": "Mallory"}}}})
	if err != nil || text(t, res) != "accept Alice" {
		t.Fatalf("fresh round: %v, %v", res, err)
	}
	if outcomes.count("git fresh") != 1 {
		t.Errorf("outcomes %v", outcomes.all)
	}

	// A token of another client identity is rejected.
	foreign := reqstate.State{Identity: "mallory", Claims: reqstate.ClaimsFingerprint(token("x", time.Hour, "mcp")),
		Route: "all", Member: "git", Call: reqstate.CallHash("ask", nil)}
	tok, _ := a.opts.Replay.Seal(foreign)
	_, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "git.ask", RequestState: tok})
	if err == nil || !strings.Contains(err.Error(), "invalid requestState") {
		t.Errorf("foreign token: err = %v", err)
	}
	if outcomes.count("git rejected") != 1 {
		t.Errorf("outcomes %v", outcomes.all)
	}
}
