// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package httpfront

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGuardHardLimit(t *testing.T) {
	rec := httptest.NewRecorder()
	now := time.Now()
	g := newGuardWriter(rec, now.Add(time.Second))
	g.now = func() time.Time { return now }
	if _, err := g.Write([]byte("before")); err != nil {
		t.Fatalf("write before expiry: %v", err)
	}
	g.now = func() time.Time { return now.Add(time.Second) } // token expired
	if _, err := g.Write([]byte("after")); err == nil {
		t.Error("write after expiry succeeded")
	}
	if err := g.FlushError(); err == nil {
		t.Error("flush after expiry succeeded")
	}
	g.cutWithError(json.RawMessage(`1`), -31003, "x") // must not write either
	if got := rec.Body.String(); got != "before" {
		t.Errorf("body = %q, want only the write before expiry", got)
	}
}

func TestGuardCutWithError(t *testing.T) {
	rec := httptest.NewRecorder()
	g := newGuardWriter(rec, time.Time{})
	g.cutWithError(json.RawMessage(`"req-7"`), -31003, expiryMessage)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/event-stream" {
		t.Errorf("status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "event: message\ndata: ") || !strings.HasSuffix(body, "\n\n") {
		t.Fatalf("not an SSE message event: %q", body)
	}
	var msg struct {
		ID    string `json:"id"`
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(body, "event: message\ndata: "), "\n\n")), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.ID != "req-7" || msg.Error.Code != -31003 || msg.Error.Message != expiryMessage {
		t.Errorf("message = %+v", msg)
	}
	if _, err := g.Write([]byte("more")); err == nil {
		t.Error("write after the cut succeeded")
	}
}

func TestIDString(t *testing.T) {
	for raw, want := range map[string]string{`7`: "7", `"abc"`: "abc", `12345678901`: "12345678901"} {
		if got := idString(json.RawMessage(raw)); got != want {
			t.Errorf("idString(%s) = %q, want %q", raw, got, want)
		}
	}
}
