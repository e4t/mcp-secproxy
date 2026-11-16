// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const metricsResource = "https://proxy.test/metrics"

// scrape fetches url with client and an optional bearer token.
func scrape(t *testing.T, client *http.Client, method, url, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestMetricsEndpoint(t *testing.T) {
	e := newEnv(t, envOptions{metrics: func(string) map[string]any {
		return map[string]any{"listen": "127.0.0.1:0"}
	}})
	cs, _ := e.connect(v2025, nil)
	callText(t, cs, "tool0")

	url := "http://" + e.srv.MetricsAddr().String()
	status, body := scrape(t, http.DefaultClient, http.MethodGet, url+"/metrics", "")
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	for _, want := range []string{
		`mcp_secproxy_build_info{version="`,
		`mcp_secproxy_sessions{route="fs",protocol_version="2025-11-25"} 1`,
		`mcp_secproxy_sessions_opened_total{route="fs"} 1`,
		`mcp_secproxy_requests_total{route="fs",backend="fs",method="tools/call"} 1`,
		`mcp_secproxy_backend_events_total{backend="fs",event="instance-started"}`,
		`mcp_secproxy_catalog_probes_total{backend="fs",protocol_version="2025-11-25"}`,
		`mcp_secproxy_insist_tracked_clients 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	if strings.Contains(body, "alice") || strings.Contains(body, "e2e-client") {
		t.Error("metrics contain client identities")
	}
	if status, _ := scrape(t, http.DefaultClient, http.MethodGet, url+"/other", ""); status != http.StatusNotFound {
		t.Errorf("/other: status %d", status)
	}
	if status, _ := scrape(t, http.DefaultClient, http.MethodPost, url+"/metrics", ""); status != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d", status)
	}

	cs.Close()
	waitFor(t, "session close", func() bool {
		_, body := scrape(t, http.DefaultClient, http.MethodGet, url+"/metrics", "")
		return strings.Contains(body, `mcp_secproxy_sessions_closed_total{route="fs",reason="client-closed"} 1`)
	})
}

// clientCertificates writes a CA certificate to dir and returns its path and
// a client certificate signed by it.
func clientCertificates(t *testing.T, dir string) (string, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "scraper CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "prometheus"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "scraper-ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644)
	return caFile, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestMetricsAuthorization(t *testing.T) {
	var clientCert tls.Certificate
	e := newEnv(t, envOptions{metrics: func(dir string) map[string]any {
		var caFile string
		caFile, clientCert = clientCertificates(t, dir)
		return map[string]any{
			"listen": "127.0.0.1:0",
			"tls":    map[string]any{"enabled": true}, // the main listener's certificate
			"auth": map[string]any{
				"client_ca": caFile,
				"bearer":    map[string]any{"resource": metricsResource, "required_scopes": []string{"metrics"}},
			},
		}
	}})
	url := "https://" + e.srv.MetricsAddr().String() + "/metrics"
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool}}}
	withCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.pool, Certificates: []tls.Certificate{clientCert}}}}
	scopes := func(s string) func(map[string]any) { return func(c map[string]any) { c["scope"] = s } }

	for _, tc := range []struct {
		name   string
		client *http.Client
		token  string
		want   int
	}{
		{"nothing", plain, "", http.StatusUnauthorized},
		{"client certificate", withCert, "", http.StatusOK},
		{"token", plain, e.tokenFor(metricsResource, scopes("metrics")), http.StatusOK},
		{"token without scope", plain, e.tokenFor(metricsResource, scopes("mcp")), http.StatusForbidden},
		{"token of another resource", plain, e.tokenFor(resource, scopes("metrics")), http.StatusUnauthorized},
	} {
		if status, _ := scrape(t, tc.client, http.MethodGet, url, tc.token); status != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, status, tc.want)
		}
	}
}
