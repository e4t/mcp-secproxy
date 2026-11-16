// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
)

// peeked is what the dispatcher needs to know about a POST body.
type peeked struct {
	batch  bool
	method string
	id     json.RawMessage // nil for notifications and responses
	params json.RawMessage
}

func (p peeked) isCall() bool {
	return len(p.id) > 0 && !bytes.Equal(p.id, []byte("null")) && p.method != ""
}

// readBody reads the request body (bounded by limit, within timeout) and
// restores it for the SDK. The read timeout is applied here rather than as
// http.Server.ReadTimeout, which would also affect long-lived SSE responses.
func readBody(w http.ResponseWriter, r *http.Request, limit int64, timeout time.Duration) ([]byte, error) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(timeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func parseBody(body []byte) peeked {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return peeked{batch: true}
	}
	var m struct {
		Method string          `json:"method"`
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &m) != nil {
		return peeked{}
	}
	return peeked{method: m.Method, id: m.ID, params: m.Params}
}

// clientName returns the client's self-reported name from initialize params
// or from the _meta of a 2026-07-28 request, or "".
func clientName(pk peeked) string {
	var p struct {
		ClientInfo *struct {
			Name string `json:"name"`
		} `json:"clientInfo"`
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(pk.params) == 0 || json.Unmarshal(pk.params, &p) != nil {
		return ""
	}
	if p.ClientInfo != nil {
		return p.ClientInfo.Name
	}
	var ci struct {
		Name string `json:"name"`
	}
	json.Unmarshal(p.Meta["io.modelcontextprotocol/clientInfo"], &ci)
	return ci.Name
}

// clientKey identifies a client for insist detection (D45): the verified
// client identity plus the self-reported client name; with authorization
// disabled (debugging only) the remote address takes the identity's place.
func clientKey(info *authz.Info, r *http.Request, pk peeked) string {
	var id string
	if info != nil {
		id = info.Identity().Key()
	} else {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		id = "addr:" + host
	}
	return id + "\x00" + clientName(pk)
}

// idString returns the request id in the form the SDK reports it (the raw
// string or number), as used by the proxy core's request registry.
func idString(id json.RawMessage) string {
	var s string
	if json.Unmarshal(id, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(id, &n) == nil {
		if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
			return strconv.FormatInt(i, 10)
		}
		return n.String()
	}
	return string(id)
}

// jsonrpcError answers with an HTTP status and a JSON-RPC error body.
func jsonrpcError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data json.RawMessage) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	e := map[string]any{"code": code, "message": message}
	if len(data) > 0 {
		e["data"] = data
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// insufficientScope answers 403 with a Bearer challenge (RFC 6750).
func insufficientScope(w http.ResponseWriter, metadataURL, message string) {
	params := []string{`error="insufficient_scope"`}
	if metadataURL != "" {
		params = append(params, fmt.Sprintf("resource_metadata=%q", metadataURL))
	}
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	http.Error(w, message, http.StatusForbidden)
}
