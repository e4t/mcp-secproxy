// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package authz

import "testing"

func TestIdentityKeyUnambiguous(t *testing.T) {
	// Without length prefixes these two identities would encode the same.
	a := Identity{Issuer: "https://a", Subject: "b:c", ClientID: "d"}
	b := Identity{Issuer: "https://a", Subject: "b", ClientID: "c:d"}
	if a.Key() == b.Key() {
		t.Errorf("different identities have the same key %q", a.Key())
	}
	if a.Key() != (Identity{Issuer: "https://a", Subject: "b:c", ClientID: "d"}).Key() {
		t.Error("equal identities have different keys")
	}
}

func TestInfoIdentityAndScopes(t *testing.T) {
	i := &Info{Issuer: "https://idp", Subject: "alice", ClientID: "agent", Scopes: []string{"mcp", "files:read"}}
	if got := i.Identity(); got != (Identity{"https://idp", "alice", "agent"}) {
		t.Errorf("Identity() = %+v", got)
	}
	if !i.HasScope("files:read") || i.HasScope("files:write") {
		t.Error("HasScope mismatch")
	}
}
