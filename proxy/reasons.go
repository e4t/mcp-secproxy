// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package proxy

import "errors"

// Reasons a session or binding closes, besides those defined with their
// mechanism (errGraceExpired, errBackendExited, ...).
var (
	// ErrShutdown: the proxy shuts down.
	ErrShutdown = errors.New("proxy shutting down")
	// ErrNotEstablished: a session was set up, but the SDK did not accept
	// the initialize request.
	ErrNotEstablished = errors.New("session not established")

	errTerminated  = errors.New("inspector terminated the session")
	errSetupFailed = errors.New("session set-up failed")
)

// CloseReason classifies the reason passed to Inspector.OnSessionClose, for
// metrics (D63).
func CloseReason(err error) string {
	for _, r := range []struct {
		err  error
		name string
	}{
		{errClientClosed, "client-closed"},
		{errConnectionClosed, "connection-closed"},
		{errGraceExpired, "grace-expired"},
		{errTokenExpired, "token-expired"},
		{errBackendExited, "backend-exited"},
		{errMemberExited, "member-exited"},
		{errTerminated, "terminated"},
		{errSetupFailed, "setup-failed"},
		{ErrNotEstablished, "not-established"},
		{ErrShutdown, "shutdown"},
	} {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "other"
}
