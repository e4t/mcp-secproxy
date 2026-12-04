// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"bytes"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

// peerCertificate returns the certificate a TLS listener presents to a new
// connection.
func peerCertificate(t *testing.T, addr string) []byte {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].Raw
}

func TestCertificateReload(t *testing.T) {
	e := newEnv(t, envOptions{metrics: func(string) map[string]any {
		return map[string]any{"listen": "127.0.0.1:0", "tls": map[string]any{"enabled": true}}
	}})
	mainAddr, metricsAddr := e.srv.Addr().String(), e.srv.MetricsAddr().String()
	before := peerCertificate(t, mainAddr)
	cs, _ := e.connect(v2025, nil) // a session that must survive the reload

	// A renewal replaces the files; SIGHUP reloads them.
	selfSignedCert(t, e.dir)
	if err := e.srv.Reload(e.srv.config()); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	renewed := peerCertificate(t, mainAddr)
	if bytes.Equal(before, renewed) {
		t.Error("main listener still presents the old certificate")
	}
	if !bytes.Equal(peerCertificate(t, metricsAddr), renewed) {
		t.Error("metrics listener does not present the renewed certificate")
	}
	if got := callText(t, cs, "tool0"); got != "tool0 called" {
		t.Errorf("session after the reload: %q", got)
	}

	// A broken key (e.g. a renewal half done) is reported; the current
	// certificate stays in use.
	os.WriteFile(filepath.Join(e.dir, "tls.key"), []byte("broken"), 0o600)
	if err := e.srv.Reload(e.srv.config()); err == nil {
		t.Error("Reload accepted a broken key")
	}
	if !bytes.Equal(peerCertificate(t, mainAddr), renewed) {
		t.Error("current certificate replaced by a broken one")
	}
}
