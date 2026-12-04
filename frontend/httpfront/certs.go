// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"crypto/tls"
	"fmt"
	"sync/atomic"
)

// certificate is a listener's TLS certificate, replaceable at run time: on
// SIGHUP the files are read again, so that a renewed certificate is used for
// new connections without a restart; existing connections and sessions
// continue.
type certificate struct {
	cur atomic.Pointer[tls.Certificate]
}

// loadCertificate reads certificate and key.
func loadCertificate(certFile, keyFile string) (*certificate, error) {
	c := &certificate{}
	if err := c.reload(certFile, keyFile); err != nil {
		return nil, err
	}
	return c, nil
}

// reload reads certificate and key again; on error the current certificate
// stays in use.
func (c *certificate) reload(certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("loading TLS certificate %s: %w", certFile, err)
	}
	c.cur.Store(&cert)
	return nil
}

// get is the tls.Config.GetCertificate callback.
func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.cur.Load(), nil
}

// describe returns subject and expiry of the current certificate, for logs.
func (c *certificate) describe() []any {
	if leaf := c.cur.Load().Leaf; leaf != nil {
		return []any{"subject", leaf.Subject.String(), "not_after", leaf.NotAfter}
	}
	return nil
}
