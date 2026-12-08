// SPDX-FileCopyrightText: The OpenArtifact Authors
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"strings"
	"sync"
	"time"
)

// limiterMaxKeys bounds memory use even when clients rotate IPs or usernames.
const limiterMaxKeys = 10000

// SlidingWindowLimiter counts events per key inside a sliding time window.
// Stale keys are swept lazily (at most once per window) and the number of
// tracked keys is capped, so memory stays bounded without a background
// goroutine.
type SlidingWindowLimiter struct {
	mu        sync.Mutex
	limit     int
	window    time.Duration
	maxKeys   int
	events    map[string][]time.Time
	lastSweep time.Time
	now       func() time.Time
}

// NewSlidingWindowLimiter returns an empty per-key window.
func NewSlidingWindowLimiter(limit int, window time.Duration) *SlidingWindowLimiter {
	return &SlidingWindowLimiter{
		limit:   limit,
		window:  window,
		maxKeys: limiterMaxKeys,
		events:  make(map[string][]time.Time),
		now:     time.Now,
	}
}

// live drops events older than the window and returns what is left.
func (l *SlidingWindowLimiter) live(key string, now time.Time) []time.Time {
	hits := l.events[key]
	cutoff := now.Add(-l.window)

	i := 0
	for i < len(hits) && !hits[i].After(cutoff) {
		i++
	}

	if i > 0 {
		hits = hits[i:]
		if len(hits) == 0 {
			delete(l.events, key)
			return nil
		}

		l.events[key] = hits
	}

	return hits
}

// sweep removes every key whose events have all expired. It runs at most once
// per window.
func (l *SlidingWindowLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.window {
		return
	}

	l.lastSweep = now

	for key := range l.events {
		l.live(key, now)
	}
}

// RetryAfter reports whether key has exhausted its budget and, if so, how long
// until the oldest event leaves the window.
func (l *SlidingWindowLimiter) RetryAfter(key string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweep(now)

	hits := l.live(key, now)
	if len(hits) < l.limit {
		return 0, false
	}

	return max(hits[0].Add(l.window).Sub(now), time.Second), true
}

// Record adds one event for key.
func (l *SlidingWindowLimiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.recordLocked(key, l.now())
}

func (l *SlidingWindowLimiter) recordLocked(key string, now time.Time) {
	l.sweep(now)

	hits := l.live(key, now)
	if hits == nil && len(l.events) >= l.maxKeys && !l.evictUnlockedLocked() {
		// Full of keys that are all at their limit (locked out): never evict
		// those, or an attacker could flush a victim's lockout. Not tracking
		// the new key is the lesser evil.
		return
	}

	hits = append(hits, now)
	if len(hits) > l.limit {
		// Concurrent requests can overshoot the budget by a few events;
		// never retain more than the limit per key.
		hits = hits[len(hits)-l.limit:]
	}

	l.events[key] = hits
}

// evictUnlockedLocked removes the key below its limit whose latest event is
// oldest, reporting whether room was made. Keys at their limit (locked out)
// are never evicted.
func (l *SlidingWindowLimiter) evictUnlockedLocked() bool {
	var (
		victim string
		oldest time.Time
		found  bool
	)

	for key, hits := range l.events {
		if len(hits) >= l.limit {
			continue
		}

		if last := hits[len(hits)-1]; !found || last.Before(oldest) {
			victim, oldest, found = key, last, true
		}
	}

	if found {
		delete(l.events, victim)
	}

	return found
}

// Take counts one event for key and reports whether it fit in the budget. On
// refusal it returns how long the caller must wait.
func (l *SlidingWindowLimiter) Take(key string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweep(now)

	hits := l.live(key, now)
	if len(hits) >= l.limit {
		return max(hits[0].Add(l.window).Sub(now), time.Second), false
	}

	l.recordLocked(key, now)

	return 0, true
}

// Reset forgets key (used after a successful login).
func (l *SlidingWindowLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.events, key)
}

// LoginLimiterKey normalises a user-supplied username for the failure limiter.
func LoginLimiterKey(prefix, username string) string {
	key := strings.ToLower(strings.TrimSpace(username))
	if len(key) > 256 {
		key = key[:256]
	}

	return prefix + key
}
