// Package limit enforces in-memory rate limits (GCRA) and in-flight caps
// (ADR 0001 stage 2, ADR 0010).
//
// Memory is strictly bounded with an O(log N) min-heap keyed by theoretical
// arrival time (TAT): when full, expired entries are popped first and the
// earliest-expiring entry is evicted if still at capacity, keeping active
// high-rate abusers tracked while bounding both heap memory and per-request CPU.
package limit

import (
	"container/heap"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultMaxKeys bounds the number of tracked keys in a GCRA table.
const DefaultMaxKeys = 10000

// maxExpiredBatch caps how many expired entries are popped per insertion so
// worst-case insertion latency stays O(log N) even after a massive idle period.
const maxExpiredBatch = 8

type gcraEntry struct {
	key   string
	tat   time.Time
	index int
}

type gcraHeap []*gcraEntry

func (h gcraHeap) Len() int           { return len(h) }
func (h gcraHeap) Less(i, j int) bool { return h[i].tat.Before(h[j].tat) }
func (h gcraHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *gcraHeap) Push(x any) {
	e := x.(*gcraEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *gcraHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.index = -1
	*h = old[:n-1]
	return e
}

// GCRA implements the Generic Cell Rate Algorithm (leaky bucket as a meter)
// per key. Zero value is unusable; construct with NewGCRA.
type GCRA struct {
	rate    float64       // requests per second
	period  time.Duration // emission interval (1 / rate)
	burst   time.Duration // burst tolerance ((burst - 1) * period)
	maxKeys int
	now     func() time.Time

	mu      sync.Mutex
	entries map[string]*gcraEntry
	order   gcraHeap
}

// NewGCRA returns a per-key GCRA rate limiter allowing rps sustained requests
// per second with an instantaneous burst of burst requests. Non-positive, NaN,
// or infinite rps returns nil (unlimited).
func NewGCRA(rps float64, burst int, now func() time.Time) *GCRA {
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	if now == nil {
		now = time.Now
	}
	const maxPeriod = 24 * time.Hour
	periodF := float64(time.Second) / rps
	var period time.Duration
	switch {
	case math.IsNaN(periodF) || math.IsInf(periodF, 0) || periodF >= float64(maxPeriod):
		period = maxPeriod
	case periodF < 1:
		period = time.Nanosecond
	default:
		period = time.Duration(periodF)
	}
	burstSteps := int64(burst - 1)
	var burstDur time.Duration
	if burstSteps > 0 && burstSteps > math.MaxInt64/int64(period) {
		burstDur = time.Duration(math.MaxInt64)
	} else {
		burstDur = time.Duration(burstSteps) * period
	}
	return &GCRA{
		rate:    rps,
		period:  period,
		burst:   burstDur,
		maxKeys: DefaultMaxKeys,
		now:     now,
		entries: map[string]*gcraEntry{},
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

	entry, ok := g.entries[key]
	tat := now
	if ok && entry.tat.After(now) {
		tat = entry.tat
	}
	allowAt := tat.Add(-g.burst)
	if now.Before(allowAt) {
		return false, allowAt.Sub(now)
	}
	nextTAT := tat.Add(g.period)
	if ok {
		entry.tat = nextTAT
		heap.Fix(&g.order, entry.index)
		return true, 0
	}
	if len(g.entries) >= g.maxKeys {
		g.evictLocked(now)
	}
	e := &gcraEntry{key: key, tat: nextTAT}
	g.entries[key] = e
	heap.Push(&g.order, e)
	return true, 0
}

// Len returns the number of currently tracked keys.
func (g *GCRA) Len() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.entries)
}

func (g *GCRA) evictLocked(now time.Time) {
	// Pop up to maxExpiredBatch expired entries in O(log N) each.
	for range maxExpiredBatch {
		if len(g.order) == 0 || g.order[0].tat.After(now) {
			break
		}
		e := heap.Pop(&g.order).(*gcraEntry)
		delete(g.entries, e.key)
	}
	if len(g.entries) < g.maxKeys || len(g.order) == 0 {
		return
	}
	// Still full under active flood: pop the single earliest-expiring entry
	// in O(log N), preserving active abusers whose TAT is further in the future.
	e := heap.Pop(&g.order).(*gcraEntry)
	delete(g.entries, e.key)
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

// NewInFlight returns a global concurrency limiter with capacity n.
// Non-positive n returns nil (unlimited).
func NewInFlight(n int) *InFlight {
	if n <= 0 {
		return nil
	}
	return &InFlight{cap: int64(n)}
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

// NewKeyedInFlight returns a per-key concurrency limiter. Non-positive n
// returns nil (unlimited).
func NewKeyedInFlight(n int) *KeyedInFlight {
	if n <= 0 {
		return nil
	}
	return &KeyedInFlight{cap: n, cur: map[string]int{}}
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
