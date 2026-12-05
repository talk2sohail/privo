// Package limit enforces in-memory rate limits (GCRA) and in-flight caps
// (ADR 0001 stage 2, ADR 0010).
//
// Memory is strictly bounded: keys beyond the table cap evict expired entries
// first and the oldest arrival time if still full, so an attacker sending
// distinct keys cannot exhaust heap memory.
package limit

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMaxKeys bounds the number of tracked keys in a GCRA table.
const DefaultMaxKeys = 10000

// GCRA implements the Generic Cell Rate Algorithm (leaky bucket as a meter)
// per key. Zero value is unusable; construct with NewGCRA.
type GCRA struct {
	rate    float64       // requests per second
	period  time.Duration // emission interval (1 / rate)
	burst   time.Duration // burst tolerance ((burst - 1) * period)
	maxKeys int
	now     func() time.Time

	mu  sync.Mutex
	tat map[string]time.Time
}

// NewGCRA returns a per-key GCRA rate limiter allowing rps sustained requests
// per second with an instantaneous burst of burst requests. A non-positive rps
// returns nil (unlimited).
func NewGCRA(rps float64, burst int, now func() time.Time) *GCRA {
	if rps <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	if now == nil {
		now = time.Now
	}
	period := time.Duration(float64(time.Second) / rps)
	if period <= 0 {
		period = time.Nanosecond
	}
	return &GCRA{
		rate:    rps,
		period:  period,
		burst:   time.Duration(burst-1) * period,
		maxKeys: DefaultMaxKeys,
		now:     now,
		tat:     map[string]time.Time{},
	}
}

// Allow reports whether one request for key may proceed now. When denied,
// retryAfter is how long the caller must wait before the next request would be
// accepted (at least 1 second when rounded for HTTP Retry-After).
func (g *GCRA) Allow(key string) (allowed bool, retryAfter time.Duration) {
	if g == nil || key == "" {
		return true, 0
	}
	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()

	tat, ok := g.tat[key]
	if !ok || tat.Before(now) {
		tat = now
	}
	allowAt := tat.Add(-g.burst)
	if now.Before(allowAt) {
		return false, allowAt.Sub(now)
	}
	if !ok && len(g.tat) >= g.maxKeys {
		g.evictLocked(now)
	}
	g.tat[key] = tat.Add(g.period)
	return true, 0
}

func (g *GCRA) evictLocked(now time.Time) {
	for k, t := range g.tat {
		if !t.After(now) {
			delete(g.tat, k)
		}
	}
	if len(g.tat) < g.maxKeys {
		return
	}
	// Still full under active flood: drop the earliest-expiring entry.
	var oldestKey string
	var oldest time.Time
	first := true
	for k, t := range g.tat {
		if first || t.Before(oldest) {
			oldestKey, oldest, first = k, t, false
		}
	}
	if !first {
		delete(g.tat, oldestKey)
	}
}

// RetryAfterSeconds formats d as a positive whole-second value suitable for
// the HTTP Retry-After header.
func RetryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	s := int(math.Ceil(d.Seconds()))
	if s < 1 {
		return 1
	}
	return s
}

// InFlight bounds total concurrent requests across the server. A nil *InFlight
// or non-positive cap imposes no limit.
type InFlight struct {
	cap int64
	cur atomic.Int64
}

// NewInFlight returns a global concurrency limiter with capacity max.
// Non-positive max returns nil (unlimited).
func NewInFlight(max int) *InFlight {
	if max <= 0 {
		return nil
	}
	return &InFlight{cap: int64(max)}
}

// Acquire attempts to claim one slot. If it returns true, the caller must call
// Release exactly once when done.
func (f *InFlight) Acquire() bool {
	if f == nil {
		return true
	}
	for {
		cur := f.cur.Load()
		if cur >= f.cap {
			return false
		}
		if f.cur.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// Release frees one slot previously claimed with Acquire.
func (f *InFlight) Release() {
	if f == nil {
		return
	}
	f.cur.Add(-1)
}

// Current returns the number of currently active requests.
func (f *InFlight) Current() int64 {
	if f == nil {
		return 0
	}
	return f.cur.Load()
}

// KeyedInFlight bounds concurrent requests per caller key.
type KeyedInFlight struct {
	cap int
	mu  sync.Mutex
	cur map[string]int
}

// NewKeyedInFlight returns a per-key concurrency limiter. Non-positive max
// returns nil (unlimited).
func NewKeyedInFlight(max int) *KeyedInFlight {
	if max <= 0 {
		return nil
	}
	return &KeyedInFlight{cap: max, cur: map[string]int{}}
}

// Acquire claims one slot for key. If it returns true, call Release(key) once.
func (k *KeyedInFlight) Acquire(key string) bool {
	if k == nil || key == "" {
		return true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur[key] >= k.cap {
		return false
	}
	k.cur[key]++
	return true
}

// Release frees one slot for key.
func (k *KeyedInFlight) Release(key string) {
	if k == nil || key == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur[key]--; k.cur[key] <= 0 {
		delete(k.cur, key)
	}
}
