// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/e4t/mcp-secproxy/authz"
	"github.com/e4t/mcp-secproxy/backend"
	"github.com/e4t/mcp-secproxy/inspect"
)

// peer is what stateful sessions and stateless back-end bindings have in
// common: the inspector's session context and the inspection of messages.
type peer struct {
	id        string
	routeName string
	// backend is the back end messages belong to by default; on aggregated
	// routes each message names its member explicitly.
	backend string
	// catalogFor returns the catalog of a back end of the route as used by
	// this peer, or nil if the back end is not part of the route.
	catalogFor func(backend string) *backend.Catalog
	// filterHidden reports whether filter_hidden_mentions is enabled for a
	// back end (D50).
	filterHidden func(backend string) bool
	ins          inspect.Inspector
	logger       *slog.Logger

	client          atomic.Pointer[clientInfo]
	protocolVersion string // toward the client (= toward the back end, D21)
	auth            atomic.Pointer[authz.Info]
	values          sync.Map

	// terminate closes the session or binding.
	terminate func(reason error)

	visMu   sync.Mutex
	vis     map[string]*visibleEntry // by back end
	visLast map[string]*backend.Catalog
}

var _ inspect.SessionContext = (*peer)(nil)

func (p *peer) ID() string        { return p.id }
func (p *peer) Route() string     { return p.routeName }
func (p *peer) Auth() *authz.Info { return p.auth.Load() }
func (p *peer) ClientInfo() (string, string) {
	if c := p.client.Load(); c != nil {
		return c.name, c.version
	}
	return "", ""
}
func (p *peer) ProtocolVersion() string { return p.protocolVersion }
func (p *peer) Values() *sync.Map       { return &p.values }

// VisibleCatalog returns the back end's catalog for the protocol version in
// use after the inspector's list filtering for this client (D50).
func (p *peer) VisibleCatalog(backendName string) *inspect.Catalog {
	if c := p.inspectorVisible(backendName); c != nil {
		return c.Inspect(backendName)
	}
	return nil
}

// cacheFilterHidden returns a peer.filterHidden lookup in cache.
func cacheFilterHidden(cache *backend.Cache) func(string) bool {
	return func(be string) bool {
		e := cache.Get(be)
		return e != nil && e.Backend.Config().FilterHiddenMentions
	}
}

// clientInfo is the name and version a client reports about itself.
type clientInfo struct{ name, version string }

// setClientInfo records the client's self-reported implementation, if known.
func (p *peer) setClientInfo(impl *mcp.Implementation) {
	if impl != nil {
		p.client.Store(&clientInfo{name: impl.Name, version: impl.Version})
	}
}

// Terminate closes the session asynchronously.
func (p *peer) Terminate(reason error) { go p.terminate(reason) }

// checkCredential implements credential updates (§5, D27): if info differs
// from the token last accepted, the inspector decides. On Allow the token
// becomes current and accepted is called; on Terminate the session is
// closed. A token of a different client identity is always denied.
func (p *peer) checkCredential(ctx context.Context, info *authz.Info, accepted func(*authz.Info)) inspect.Verdict {
	old := p.auth.Load()
	if old == nil || info == nil || sameToken(old, info) {
		return inspect.Allowed
	}
	if old.Identity() != info.Identity() {
		return inspect.DenyWith("token belongs to a different client identity")
	}
	v, err := p.ins.OnCredentialUpdate(ctx, p, diffCredential(old, info))
	if err != nil {
		p.logger.Error("inspector failed on a credential update; denying", "error", err)
		return inspect.DenyWith("denied: policy evaluation failed")
	}
	switch v.Action {
	case inspect.Allow:
		p.auth.Store(info)
		if accepted != nil {
			accepted(info)
		}
		return inspect.Allowed
	case inspect.Terminate:
		go p.terminate(errors.New("inspector terminated the session on a credential update"))
		return v
	case inspect.Deny:
		return v
	}
	p.logger.Error("inspector returned an invalid action for a credential update; denying", "action", v.Action)
	return inspect.DenyWith("denied: policy evaluation failed")
}

// offerCredential offers a newer token of the same client identity, accepted
// on another binding of the client, to this one (stateless clients with
// listen streams on other connections, §5 point 6): the inspector decides
// as for any credential update. Older or foreign tokens are ignored.
func (p *peer) offerCredential(info *authz.Info, accepted func(*authz.Info)) {
	old := p.auth.Load()
	if old == nil || info == nil || old.Identity() != info.Identity() || !info.Expiry.After(old.Expiry) {
		return
	}
	p.checkCredential(context.Background(), info, accepted)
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
