// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package insist

import (
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newTracker(c *clock, max int) *Tracker {
	t := New(time.Minute, time.Hour, max)
	t.now = c.now
	return t
}

func TestInsistDetection(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	tr := newTracker(c, 10)

	if tr.Offer("a") {
		t.Fatal("first rejection treated as insisting")
	}
	c.advance(30 * time.Second)
	if !tr.Offer("a") {
		t.Fatal("retry within the window not recognised")
	}
	c.advance(50 * time.Minute)
	if !tr.Offer("a") {
		t.Fatal("insisting client forgotten within the remember period")
	}
	// Each request of an insisting client extends the period.
	c.advance(59 * time.Minute)
	if !tr.Offer("a") {
		t.Fatal("remember period not extended")
	}
	c.advance(61 * time.Minute)
	if tr.Offer("a") {
		t.Fatal("insisting client remembered beyond the remember period")
	}

	// A retry after the window is a new first rejection.
	tr.Offer("b")
	c.advance(2 * time.Minute)
	if tr.Offer("b") {
		t.Fatal("retry after the window recognised")
	}
	// A fallback clears the pending rejection.
	tr.FellBack("b")
	if tr.Offer("b") {
		t.Fatal("rejection survived the fallback")
	}
	// An insisting client stays so after using the preferred version.
	tr.Offer("b")
	tr.FellBack("b")
	if !tr.Offer("b") {
		t.Fatal("fallback cleared an insisting mark")
	}

	if tr.Offer("") || (*Tracker)(nil).Offer("x") {
		t.Fatal("empty key or nil tracker tracked")
	}
}

func TestEviction(t *testing.T) {
	c := &clock{t: time.Unix(1000, 0)}
	tr := newTracker(c, 2)
	tr.Offer("a")
	tr.Offer("b")
	tr.Offer("a") // a insisting, most recently updated
	tr.Offer("c") // evicts b
	if tr.Len() != 2 {
		t.Fatalf("%d records, want 2", tr.Len())
	}
	if !tr.Offer("a") {
		t.Error("recently updated record evicted")
	}
	if tr.Offer("b") {
		t.Error("evicted record still known")
	}
}
