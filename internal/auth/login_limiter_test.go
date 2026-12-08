// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"strings"
	"testing"
	"time"
)

func TestLimiterEvictionNeverDropsLockedKeys(t *testing.T) {
	l := NewSlidingWindowLimiter(2, time.Hour)
	l.maxKeys = 3

	now := time.Now()
	l.now = func() time.Time { return now }

	// victim is locked out (at its limit).
	l.Record("victim")
	l.Record("victim")

	// Attacker floods fresh keys well past the cap.
	for i := range 50 {
		now = now.Add(time.Second)
		l.Record("junk-" + strings.Repeat("x", i%7) + string(rune('a'+i%26)))
	}

	if _, blocked := l.RetryAfter("victim"); !blocked {
		t.Fatal("the victim's lockout was evicted by key flooding")
	}

	if len(l.events) > l.maxKeys {
		t.Fatalf("limiter grew to %d keys, cap %d", len(l.events), l.maxKeys)
	}
}
