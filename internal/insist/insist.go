// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package insist recognises clients that insist on the non-preferred
// protocol version (D45, D62, DESIGN.md §4.8.5).
//
// When the proxy would reject a client's request because it uses the
// non-preferred version, it asks the tracker (Offer). The first time, the
// rejection is recorded and the request rejected; a dual-capable client then
// falls back to the preferred version (FellBack clears the record). If the
// same client comes back with the non-preferred version within the retry
// window, it is considered insisting and served with that version from then
// on, for as long as it keeps coming back within the remember period.
package insist

import (
	"container/list"
	"sync"
	"time"
)

// Tracker holds the records of rejected and insisting clients, keyed by a
// client key (client identity plus self-reported client name). It is safe for
// concurrent use.
type Tracker struct {
	window, remember time.Duration
	max              int
	now              func() time.Time
	// Detected, if set, is called when a client is newly recognised as
	// insisting (for metrics).
	Detected func()

	mu      sync.Mutex
	entries map[string]*list.Element // of *entry
	order   *list.List               // least recently updated first
}

type entry struct {
	key       string
	rejected  time.Time // zero: no pending rejection
	insisting time.Time // insisting until; zero: not insisting
}

// New creates a tracker with the given retry window, remember period and
// maximum number of records.
func New(window, remember time.Duration, max int) *Tracker {
	return &Tracker{window: window, remember: remember, max: max, now: time.Now,
		entries: map[string]*list.Element{}, order: list.New()}
}

// Offer is called when a request of the client with key would be rejected
// because it uses the non-preferred version. It reports whether the client
// insists — it was recognised before, or this is a retry within the window —
// and the version should be offered. Otherwise the rejection is recorded.
// An empty key is never tracked.
func (t *Tracker) Offer(key string) bool {
	if t == nil || key == "" {
		return false
	}
	t.mu.Lock()
	now := t.now()
	e := t.get(key)
	detected := false
	switch {
	case !e.insisting.IsZero() && now.Before(e.insisting):
	case !e.rejected.IsZero() && now.Sub(e.rejected) <= t.window:
		detected = true
	default:
		e.rejected, e.insisting = now, time.Time{}
		t.mu.Unlock()
		return false
	}
	e.rejected, e.insisting = time.Time{}, now.Add(t.remember)
	t.mu.Unlock()
	if detected && t.Detected != nil {
		t.Detected()
	}
	return true
}

// FellBack is called when the client with key uses the preferred version:
// a pending rejection is cleared. A client recognised as insisting stays so.
func (t *Tracker) FellBack(key string) {
	if t == nil || key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if el, ok := t.entries[key]; ok {
		e := el.Value.(*entry)
		e.rejected = time.Time{}
		if e.insisting.IsZero() || !t.now().Before(e.insisting) {
			t.order.Remove(el)
			delete(t.entries, key)
		}
	}
}

// Len returns the number of records.
func (t *Tracker) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// get returns the record for key, creating it (and evicting the oldest
// record if the tracker is full); it becomes the most recently updated.
func (t *Tracker) get(key string) *entry {
	if el, ok := t.entries[key]; ok {
		t.order.MoveToBack(el)
		return el.Value.(*entry)
	}
	for len(t.entries) >= t.max && t.order.Len() > 0 {
		oldest := t.order.Front()
		t.order.Remove(oldest)
		delete(t.entries, oldest.Value.(*entry).key)
	}
	e := &entry{key: key}
	t.entries[key] = t.order.PushBack(e)
	return e
}
