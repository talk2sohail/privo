package limit

import (
	"fmt"
	"math"
	"sync"
	"testing"
	"time"
)

func TestGCRABurstAndSustainedRate(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	g := NewGCRA(2, 3, func() time.Time { return now }) // 2 rps (500ms period), burst 3

	for i := range 3 {
		ok, wait := g.Allow("tok1")
		if !ok || wait != 0 {
			t.Fatalf("burst %d: got (%v, %v), want (true, 0)", i, ok, wait)
		}
	}
	// 4th immediate request must be denied with retryAfter = 500ms.
	ok, wait := g.Allow("tok1")
	if ok || wait != 500*time.Millisecond {
		t.Fatalf("4th immediate: got (%v, %v), want (false, 500ms)", ok, wait)
	}
	// Different key is independent.
	if ok, _ := g.Allow("tok2"); !ok {
		t.Fatal("independent key was rejected")
	}
	// Advancing 499ms is still denied; 500ms allows exactly one more.
	now = now.Add(499 * time.Millisecond)
	if ok, wait := g.Allow("tok1"); ok || wait != time.Millisecond {
		t.Fatalf("at 499ms: got (%v, %v), want (false, 1ms)", ok, wait)
	}
	now = now.Add(time.Millisecond)
	if ok, _ := g.Allow("tok1"); !ok {
		t.Fatal("at 500ms: expected allowed")
	}
	if ok, _ := g.Allow("tok1"); ok {
		t.Fatal("second request at 500ms: expected denied")
	}
}

func TestGCRAEvictionCapsMemory(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	g := NewGCRA(1, 2, func() time.Time { return now })
	g.maxKeys = 5

	for i := range 20 {
		now = now.Add(10 * time.Millisecond)
		g.Allow(fmt.Sprintf("k%d", i))
	}
	if n := g.Len(); n > 5 {
		t.Fatalf("table grew to %d, want <= 5", n)
	}
}

// Threat: an unauthenticated attacker sprays tens of thousands of unique source
// IPs/keys to exhaust heap memory, lock CPU in O(N) eviction, or evict an
// already rate-limited abuser from the table.
func TestGCRAMinHeapFloodPreservesActiveAbuserAndStaysBounded(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	g := NewGCRA(1, 5, func() time.Time { return now }) // period=1s, burst=4s

	// Drive "abuser" to its burst ceiling so its TAT is now + 5s.
	for range 5 {
		if ok, _ := g.Allow("abuser"); !ok {
			t.Fatal("abuser initial burst should succeed")
		}
	}
	if ok, _ := g.Allow("abuser"); ok {
		t.Fatal("abuser should now be rate-limited")
	}

	// Spray 25,000 distinct one-shot keys (2.5x DefaultMaxKeys) at the same instant.
	// Each spray key gets TAT = now + 1s (< abuser's now + 5s), so min-heap eviction
	// drops spray keys in O(log N) while keeping "abuser" tracked.
	for i := range 25000 {
		g.Allow(fmt.Sprintf("spray-%d", i))
	}
	if n := g.Len(); n > DefaultMaxKeys {
		t.Fatalf("table grew to %d, want <= %d", n, DefaultMaxKeys)
	}
	// Verify min-heap structural invariant and index integrity.
	g.mu.Lock()
	if len(g.order) != len(g.entries) {
		g.mu.Unlock()
		t.Fatalf("heap len %d != map len %d", len(g.order), len(g.entries))
	}
	for i, e := range g.order {
		if e.index != i {
			g.mu.Unlock()
			t.Fatalf("heap entry %q has index %d, want %d", e.key, e.index, i)
		}
		if i > 0 {
			parent := (i - 1) / 2
			if e.tat.Before(g.order[parent].tat) {
				g.mu.Unlock()
				t.Fatalf("min-heap violated at %d: %v < parent %v", i, e.tat, g.order[parent].tat)
			}
		}
	}
	g.mu.Unlock()

	// Active abuser must STILL be rate-limited (not evicted by the spray!).
	if ok, _ := g.Allow("abuser"); ok {
		t.Fatal("active abuser was evicted by one-shot key spray")
	}
}

func TestGCRAConcurrentFloodUnderRace(t *testing.T) {
	g := NewGCRA(50, 10, nil)
	g.maxKeys = 128
	var wg sync.WaitGroup
	for id := range 16 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				g.Allow(fmt.Sprintf("k-%d-%d", worker%4, i%64))
			}
		}(id)
	}
	wg.Wait()
	if n := g.Len(); n > 128 {
		t.Fatalf("concurrent table grew to %d, want <= 128", n)
	}
}

func TestGCRANilUnlimited(t *testing.T) {
	var g *GCRA
	if ok, wait := g.Allow("any"); !ok || wait != 0 {
		t.Fatalf("nil GCRA: got (%v, %v), want (true, 0)", ok, wait)
	}
	if NewGCRA(0, 10, nil) != nil {
		t.Fatal("rps=0 should return nil")
	}
	if NewGCRA(math.NaN(), 10, nil) != nil || NewGCRA(math.Inf(1), 10, nil) != nil || NewGCRA(math.Inf(-1), 10, nil) != nil {
		t.Fatal("NaN/Inf rps should return nil")
	}
	// Very small rps and huge burst must not overflow int64 duration arithmetic.
	tiny := NewGCRA(1e-12, math.MaxInt, nil)
	if tiny == nil || tiny.period <= 0 || tiny.burst < 0 {
		t.Fatalf("tiny rps overflowed: %+v", tiny)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	cases := map[time.Duration]int{
		0:                       1,
		-time.Second:            1,
		10 * time.Millisecond:   1,
		time.Second:             1,
		1001 * time.Millisecond: 2,
	}
	for d, want := range cases {
		if got := RetryAfterSeconds(d); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

func TestInFlightConcurrentCap(t *testing.T) {
	f := NewInFlight(4)
	for i := range 4 {
		if !f.Acquire() {
			t.Fatalf("failed to acquire slot %d within cap", i)
		}
	}
	if f.Acquire() {
		t.Fatal("acquired beyond cap")
	}
	if f.Current() != 4 {
		t.Fatalf("current = %d, want 4", f.Current())
	}
	f.Release()
	if !f.Acquire() {
		t.Fatal("failed to acquire after release")
	}
	for range 4 {
		f.Release()
	}
	if f.Current() != 0 {
		t.Fatalf("current = %d, want 0", f.Current())
	}

	// Race test under parallel contention.
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if f.Acquire() {
					if f.Current() > 4 {
						t.Errorf("current exceeded cap: %d", f.Current())
					}
					f.Release()
				}
			}
		}()
	}
	wg.Wait()
}

func TestKeyedInFlight(t *testing.T) {
	k := NewKeyedInFlight(2)
	for i := range 2 {
		if !k.Acquire("a") {
			t.Fatalf("failed to acquire slot %d within key cap", i)
		}
	}
	if k.Acquire("a") {
		t.Fatal("acquired beyond key cap")
	}
	if !k.Acquire("b") {
		t.Fatal("other key blocked")
	}
	k.Release("a")
	k.Release("a")
	k.Release("b")

	k.mu.Lock()
	remaining := len(k.cur)
	k.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked map entries: %d", remaining)
	}
}
