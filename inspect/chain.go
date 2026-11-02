// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package inspect

import (
	"context"
	"fmt"
)

// Chain returns an inspector that runs the given inspectors in order:
//
//   - Inspect: the first verdict other than Allow and Modify wins; a Modify
//     verdict's payload is passed on to the following inspectors, and the
//     chain's verdict is Modify if any inspector modified the payload.
//   - OnCredentialUpdate: the first verdict other than Allow wins.
//   - OnSessionOpen: the first error rejects the session; inspectors that
//     already accepted it get OnSessionClose, so that each sees exactly one
//     OnSessionClose per accepted session.
//   - OnCatalog and OnBackendEvent go to all inspectors; OnSessionClose goes
//     to all inspectors in reverse order.
//
// An error or an invalid verdict from any inspector is returned as an error;
// the proxy then fails closed.
func Chain(inspectors ...Inspector) Inspector {
	var c chain
	for _, in := range inspectors {
		if nested, ok := in.(chain); ok {
			c = append(c, nested...)
		} else if in != nil {
			c = append(c, in)
		}
	}
	switch len(c) {
	case 0:
		return PassThrough{}
	case 1:
		return c[0]
	}
	return c
}

type chain []Inspector

func (c chain) OnSessionOpen(ctx context.Context, s SessionContext) error {
	for i, in := range c {
		if err := in.OnSessionOpen(ctx, s); err != nil {
			reason := fmt.Errorf("session rejected by a later inspector: %w", err)
			for j := i - 1; j >= 0; j-- {
				c[j].OnSessionClose(ctx, s, reason)
			}
			return err
		}
	}
	return nil
}

func (c chain) Inspect(ctx context.Context, s SessionContext, m *Message) (Verdict, error) {
	cur := *m
	modified := false
	for _, in := range c {
		v, err := in.Inspect(ctx, s, &cur)
		if err != nil {
			return Verdict{}, err
		}
		if err := v.Validate(); err != nil {
			return Verdict{}, err
		}
		switch v.Action {
		case Allow:
		case Modify:
			cur.Payload = v.Payload
			modified = true
		default:
			return v, nil
		}
	}
	if modified {
		return ModifyTo(cur.Payload), nil
	}
	return Allowed, nil
}

func (c chain) OnCredentialUpdate(ctx context.Context, s SessionContext, u CredentialUpdate) (Verdict, error) {
	for _, in := range c {
		v, err := in.OnCredentialUpdate(ctx, s, u)
		if err != nil {
			return Verdict{}, err
		}
		switch v.Action {
		case Allow:
		case Deny, Terminate:
			return v, nil
		default:
			return Verdict{}, fmt.Errorf("inspect: action %v is not valid for a credential update", v.Action)
		}
	}
	return Allowed, nil
}

func (c chain) OnCatalog(ctx context.Context, backend string, cat *Catalog) {
	for _, in := range c {
		in.OnCatalog(ctx, backend, cat)
	}
}

func (c chain) OnBackendEvent(ctx context.Context, backend string, e BackendEvent) {
	for _, in := range c {
		in.OnBackendEvent(ctx, backend, e)
	}
}

func (c chain) OnSessionClose(ctx context.Context, s SessionContext, reason error) {
	for i := len(c) - 1; i >= 0; i-- {
		c[i].OnSessionClose(ctx, s, reason)
	}
}
