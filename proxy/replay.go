// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
	"github.com/e4t/mcp-secproxy/internal/config"
	"github.com/e4t/mcp-secproxy/internal/reqstate"
)

// Cancel and replay (D47, D64, DESIGN.md §4.7.4): an old member that asks
// for an elicitation during a tools/call of a stateless client cannot wait
// for the answer. The proxy cancels the member's call and returns an
// input-required result with the elicitation and an encrypted requestState;
// when the client repeats the call with its answer, the proxy replays a
// fresh call and answers the member's elicitations from the stored answers.

// maxReplayRounds bounds the input-required rounds of one call, as the SDK
// does for multi-round-trip requests.
const maxReplayRounds = 10

// Replay outcomes, for metrics.
const (
	replayInputRequired = "input-required"
	replayCompleted     = "completed"
	replayFresh         = "fresh"
	replayRejected      = "rejected"
	replayRoundLimit    = "round-limit"
)

// replayKey is the context key of the replayCall of a forwarded tools/call.
type replayKey struct{}

// replayCall is the state of one forwarded tools/call under cancel and
// replay.
type replayCall struct {
	urlMode bool
	round   int // input-required rounds so far
	cancel  context.CancelFunc

	mu      sync.Mutex
	answers []reqstate.Answer // to answer the member's elicitations with, in order
	used    int               // answers used so far (a matching prefix)
	need    *mcp.ElicitParams // elicitation to ask the client, if any
	hash    []byte            // its hash
}

// next returns the stored answer for the member's next elicitation if it is
// the one answered before; a different elicitation discards the remaining
// answers.
func (rc *replayCall) next(hash []byte) (reqstate.Answer, bool) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.used < len(rc.answers) && bytes.Equal(rc.answers[rc.used].Request, hash) {
		rc.used++
		return rc.answers[rc.used-1], true
	}
	rc.answers = rc.answers[:rc.used]
	return reqstate.Answer{}, false
}

// ask records the elicitation to put to the client and cancels the member's
// call.
func (rc *replayCall) ask(p *mcp.ElicitParams, hash []byte) {
	rc.mu.Lock()
	if rc.need == nil {
		rc.need, rc.hash = p, hash
	}
	rc.mu.Unlock()
	rc.cancel()
}

func (rc *replayCall) usedAnswers() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.used
}

func (rc *replayCall) needed() (*mcp.ElicitParams, []byte, []reqstate.Answer) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.need, rc.hash, slices.Clone(rc.answers[:rc.used])
}

// replayable reports whether a tools/call of a stateless client to member mc
// is handled by cancel and replay: the member has it enabled and is spoken
// to in an old version, the tool is safe to repeat (readOnlyHint,
// idempotentHint) or explicitly enabled, and the client can answer
// elicitations.
func (b *aggBinding) replayable(mc *memberCatalog, p *mcp.CallToolParamsRaw) bool {
	a := b.agg
	if a.opts.Replay == nil || p == nil {
		return false
	}
	e := a.opts.Cache.Get(mc.Name)
	if !e.Available() {
		return false
	}
	cfg := e.Backend.Config().ElicitationReplay
	if !cfg.Enabled {
		return false
	}
	if v, ok := a.memberVersion(config.ProtocolVersion20260728, e); !ok || v >= config.ProtocolVersion20260728 {
		return false
	}
	return toolReplayable(cfg, mc.Catalog, p.Name) && clientElicits(p)
}

// toolReplayable reports whether a tool is safe to repeat or enabled in the
// configuration.
func toolReplayable(cfg config.ElicitationReplay, c *backend.Catalog, name string) bool {
	if slices.Contains(cfg.Tools, name) {
		return true
	}
	if c == nil {
		return false
	}
	for _, t := range c.Tools {
		if t.Name == name {
			return t.Annotations != nil && (t.Annotations.ReadOnlyHint || t.Annotations.IdempotentHint)
		}
	}
	return false
}

// memberElicits reports whether the member's instances announce elicitation
// to it: some of its tools may be replayed (capabilities are per instance,
// not per tool). Elicitations during other tools are rejected.
func memberElicits(e *backend.Entry, version string) bool {
	cfg := e.Backend.Config().ElicitationReplay
	if !cfg.Enabled || version >= config.ProtocolVersion20260728 {
		return false
	}
	c := e.Catalog(version)
	if len(cfg.Tools) > 0 {
		return true
	}
	if c != nil {
		for _, t := range c.Tools {
			if toolReplayable(cfg, c, t.Name) {
				return true
			}
		}
	}
	return false
}

// replayCapabilities are the client capabilities announced to a member's
// instance for stateless clients: none (D14), except elicitation where cancel
// and replay applies (D47, D64).
func replayCapabilities(e *backend.Entry, version string) *mcp.ClientCapabilities {
	caps := &mcp.ClientCapabilities{}
	if memberElicits(e, version) {
		caps.Elicitation = &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}
		if e.Backend.Config().ElicitationReplay.URLMode {
			caps.Elicitation.URL = &mcp.URLElicitationCapabilities{}
		}
	}
	return caps
}

// clientElicits reports whether the client announced elicitation in the
// request's capabilities (2026-07-28 _meta).
func clientElicits(p *mcp.CallToolParamsRaw) bool {
	raw, err := json.Marshal(p.Meta[mcp.MetaKeyClientCapabilities])
	if err != nil {
		return false
	}
	var caps struct {
		Elicitation json.RawMessage `json:"elicitation"`
	}
	return json.Unmarshal(raw, &caps) == nil && len(caps.Elicitation) > 0 && string(caps.Elicitation) != "null"
}

// replayCall prepares the replay state of a call from its requestState:
// the stored answers plus the client's answer to the elicitation asked
// last. A token of another client identity is rejected; one that does not
// verify or match starts a fresh round (§4.7.4).
func (b *aggBinding) replayState(mc *memberCatalog, p *mcp.CallToolParamsRaw) (*replayCall, error) {
	a := b.agg
	cfg := a.opts.Cache.Get(mc.Name).Backend.Config().ElicitationReplay
	rc := &replayCall{urlMode: cfg.URLMode}
	if p.RequestState == "" {
		return rc, nil
	}
	st, outcome := a.opts.Replay.Check(p.RequestState, b.replayBinding(mc, p))
	switch outcome {
	case reqstate.Rejected:
		a.replayed(mc.Name, replayRejected)
		b.logger.Warn("requestState of another client identity rejected", "member", mc.Name)
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "invalid requestState"}
	case reqstate.Fresh:
		a.replayed(mc.Name, replayFresh)
		return rc, nil
	}
	rc.answers, rc.round = st.Answers, st.Round
	if r, ok := p.InputResponses[st.PendingID].(*mcp.ElicitResult); ok && st.PendingID != "" {
		data, err := json.Marshal(r)
		if err == nil {
			rc.answers = append(rc.answers, reqstate.Answer{Request: st.Pending, Response: data})
		}
	}
	return rc, nil
}

// replayBinding is what a requestState of this call must be bound to.
func (b *aggBinding) replayBinding(mc *memberCatalog, p *mcp.CallToolParamsRaw) reqstate.State {
	identity := ""
	if info := b.Auth(); info != nil {
		identity = info.Identity().Key()
	}
	return reqstate.State{
		Identity: identity,
		Claims:   reqstate.ClaimsFingerprint(b.Auth()),
		Route:    b.agg.opts.Name,
		Member:   mc.Name,
		Call:     reqstate.CallHash(p.Name, p.Arguments),
	}
}

// withoutReplayFields returns tools/call params without inputResponses and
// requestState, which an old member does not understand.
func withoutReplayFields(p *mcp.CallToolParamsRaw) *mcp.CallToolParamsRaw {
	if p.InputResponses == nil && p.RequestState == "" {
		return p
	}
	cp := cloneParams(p)
	cp.InputResponses, cp.RequestState = nil, ""
	return cp
}

// inputRequired builds the input-required result asking the client for the
// elicitation the member put during the call (D47).
func (b *aggBinding) inputRequired(mc *memberCatalog, p *mcp.CallToolParamsRaw, rc *replayCall) (mcp.Result, error) {
	a := b.agg
	need, hash, answers := rc.needed()
	round := rc.round + 1
	if round > maxReplayRounds {
		a.replayed(mc.Name, replayRoundLimit)
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError,
			Message: fmt.Sprintf("too many input rounds (more than %d)", maxReplayRounds)}
	}
	st := b.replayBinding(mc, p)
	st.Answers, st.Round = answers, round
	st.Pending, st.PendingID = hash, fmt.Sprintf("elicitation-%d", round)
	token, err := a.opts.Replay.Seal(st)
	if err != nil {
		return nil, internalError("sealing requestState: %v", err)
	}
	a.replayed(mc.Name, replayInputRequired)
	return &mcp.CallToolResult{
		Content:       []mcp.Content{},
		InputRequests: mcp.InputRequestMap{st.PendingID: need},
		RequestState:  token,
	}, nil
}

// elicitationHash identifies an elicitation for matching replays; the
// elicitation ID of URL mode is new on every request and left out.
func elicitationHash(p *mcp.ElicitParams) []byte {
	cp := *p
	cp.ElicitationID = ""
	data, _ := json.Marshal(&cp)
	return reqstate.Hash(data)
}

// elicit handles an old member's elicitation during a stateless client's
// call: answered from the stored answers if it was answered before,
// otherwise the call is cancelled and the elicitation goes to the client
// with an input-required result. Elicitations outside a replayable call —
// or while several calls are in flight on the instance, which an old member
// does not tell apart — are rejected (D14).
func (m *statelessMember) elicit(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
	b := m.b
	msg := &inspect.Message{Direction: inspect.ServerToClient, Kind: inspect.Request,
		Method: method, ID: requestID(req), Backend: m.name}
	var rc *replayCall
	if fctx, ok := m.inflight.related(); ok {
		rc, _ = fctx.Value(replayKey{}).(*replayCall)
	}
	p, _ := req.GetParams().(*mcp.ElicitParams)
	if rc == nil || p == nil || (p.URL != "" || p.ElicitationID != "" || p.Mode == "url") && !rc.urlMode {
		msg.Payload, _ = marshalValue(req.GetParams())
		b.ins.Inspect(ctx, b, msg)
		b.logger.Warn("member sent an elicitation a stateless client cannot answer", "member", m.name)
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: method + " is not available"}
	}
	hash := elicitationHash(p)
	v, err := b.inspectValue(ctx, msg, p)
	if err != nil {
		return nil, err
	}
	ep := v.(*mcp.ElicitParams)
	if ans, ok := rc.next(hash); ok {
		var res mcp.ElicitResult
		if err := json.Unmarshal(ans.Response, &res); err != nil {
			return nil, internalError("stored answer: %v", err)
		}
		reqPayload, _ := marshalValue(ep)
		rm := &inspect.Message{Direction: inspect.ClientToServer, Kind: inspect.Response,
			Method: method, ID: msg.ID, Request: reqPayload, Backend: m.name}
		out, err := b.inspectValue(ctx, rm, &res)
		if err != nil {
			return nil, err
		}
		return out.(mcp.Result), nil
	}
	rc.ask(ep, hash)
	return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "elicitation passed to the client; call cancelled"}
}

// forwardReplayable forwards a tools/call under cancel and replay.
func (b *aggBinding) forwardReplayable(ctx context.Context, m *statelessMember, inst *backend.Instance, mc *memberCatalog,
	id string, p *mcp.CallToolParamsRaw) (mcp.Result, error) {
	rc, err := b.replayState(mc, p)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, replayKey{}, rc)
	ctx, done := m.inflight.add(ctx, p, id)
	defer done()
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	rc.cancel = cancel
	res, err := callBackend(callCtx, inst.Session(), "tools/call", forMember(inst, withoutReplayFields(p)))
	inst.AwaitNotifications(ctx)
	if need, _, _ := rc.needed(); need != nil {
		res, err := b.inputRequired(mc, p, rc)
		if err != nil {
			return nil, b.inspectErrorResponse(ctx, mc.Name, "tools/call", id, p, err)
		}
		return b.inspectResponse(ctx, mc.Name, "tools/call", id, p, res)
	}
	if err != nil {
		return nil, b.inspectErrorResponse(ctx, mc.Name, "tools/call", id, p, err)
	}
	if rc.usedAnswers() > 0 {
		b.agg.replayed(mc.Name, replayCompleted)
	}
	return b.inspectResponse(ctx, mc.Name, "tools/call", id, p, memberResult(res))
}

// replayed reports a replay outcome (metrics).
func (a *Aggregate) replayed(member, outcome string) {
	if a.opts.OnReplay != nil {
		a.opts.OnReplay(a.opts.Name, member, outcome)
	}
}
