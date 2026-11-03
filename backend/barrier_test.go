// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

package backend

import (
	"context"
	"testing"
	"time"
)

func TestNotificationBarrier(t *testing.T) {
	b := newNotificationBarrier()
	b.Wait(context.Background()) // nothing read: returns at once

	b.noteRead()
	b.noteRead()
	done := make(chan struct{})
	go func() {
		b.Wait(context.Background())
		close(done)
	}()
	b.noteHandled()
	select {
	case <-done:
		t.Fatal("Wait returned before all notifications were handled")
	case <-time.After(50 * time.Millisecond):
	}
	b.noteHandled()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Wait did not return after all notifications were handled")
	}

	// A notification that is never handled does not block forever.
	b.noteRead()
	start := time.Now()
	b.Wait(context.Background())
	if d := time.Since(start); d < barrierTimeout/2 || d > 3*barrierTimeout {
		t.Errorf("Wait took %v, want about %v", d, barrierTimeout)
	}

	// A cancelled context ends the wait early.
	b.noteRead()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	b.Wait(ctx)
	if time.Since(start) > barrierTimeout/2 {
		t.Error("Wait ignored the cancelled context")
	}
}
