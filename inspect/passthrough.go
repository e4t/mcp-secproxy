// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package inspect

import "context"

// PassThrough is an inspector that allows everything. It is the inspector of
// milestone M1 (D54) and a convenient base for embedding: an inspector that
// embeds PassThrough only needs to implement the methods it cares about.
type PassThrough struct{}

var _ Inspector = PassThrough{}

func (PassThrough) OnSessionOpen(context.Context, SessionContext) error { return nil }

func (PassThrough) Inspect(context.Context, SessionContext, *Message) (Verdict, error) {
	return Allowed, nil
}

func (PassThrough) OnCredentialUpdate(context.Context, SessionContext, CredentialUpdate) (Verdict, error) {
	return Allowed, nil
}

func (PassThrough) OnCatalog(context.Context, string, *Catalog) {}

func (PassThrough) OnBackendEvent(context.Context, string, BackendEvent) {}

func (PassThrough) OnSessionClose(context.Context, SessionContext, error) {}
