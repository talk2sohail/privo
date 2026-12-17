package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"privo.club/privo/internal/audit"
	"privo.club/privo/internal/auth"
	"privo.club/privo/internal/ids"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/upstream"
)

func TestEnqueueHiddenBoundsConcurrencyAndShedsFlood(t *testing.T) {
	var logBuf bytes.Buffer
	g := &Gateway{Logger: slog.New(slog.NewTextHandler(&logBuf, nil))}
	defer g.Close()

	gate := make(chan struct{})
	var active atomic.Int64
	var maxActive atomic.Int64
	var ran atomic.Int64
	started := make(chan struct{}, hiddenWorkers)

	const total = 2000
	start := time.Now()
	for range total {
		g.enqueueHidden(func(ctx context.Context) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-gate:
			case <-ctx.Done():
			}
			active.Add(-1)
			ran.Add(1)
		})
	}
	// Enqueueing 2000 tasks while workers are blocked must never block the caller.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("enqueueHidden blocked for %v under flood", elapsed)
	}

	// Wait until all workers have picked up blocked tasks.
	for range hiddenWorkers {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("workers did not start")
		}
	}

	if dropped := g.HiddenDropped(); dropped == 0 {
		t.Fatal("expected excess flood tasks above hiddenQueueSize to be shed, got 0 dropped")
	}
	if !strings.Contains(logBuf.String(), "hidden-call audit queue saturated") {
		t.Fatalf("expected rate-limited drop warning in logs, got %q", logBuf.String())
	}

	close(gate)
	g.Close()

	if peak := maxActive.Load(); peak > hiddenWorkers {
		t.Fatalf("peak concurrent hidden workers = %d, want <= %d", peak, hiddenWorkers)
	}
	if got := ran.Load() + g.hiddenDropped.Load(); got != total {
		t.Fatalf("ran(%d) + dropped(%d) = %d, want %d", ran.Load(), g.hiddenDropped.Load(), got, total)
	}

	// Post-Close enqueue must be a safe no-op (no panic on closed channel).
	g.enqueueHidden(func(context.Context) {
		t.Error("task executed after Gateway.Close()")
	})
}

func TestGatewayCloseDrainsAndCancelsHiddenWorkers(t *testing.T) {
	t.Run("close_without_any_tasks", func(t *testing.T) {
		g := &Gateway{}
		g.Close()
		g.Close() // idempotent
	})

	t.Run("drains_fast_tasks", func(t *testing.T) {
		g := &Gateway{}
		var completed atomic.Int64
		for range 20 {
			g.enqueueHidden(func(context.Context) {
				time.Sleep(5 * time.Millisecond)
				completed.Add(1)
			})
		}
		g.Close()
		if got := completed.Load(); got != 20 {
			t.Fatalf("completed = %d, want 20 drained before Close returned", got)
		}
	})

	t.Run("cancels_wedged_tasks_and_skips_queued_backlog", func(t *testing.T) {
		g := &Gateway{
			hiddenDrainTTL: 60 * time.Millisecond,
			hiddenTaskTTL:  5 * time.Second,
		}
		var cancelled atomic.Int64
		var backlogRan atomic.Int64
		started := make(chan struct{}, hiddenWorkers)
		for range hiddenWorkers {
			g.enqueueHidden(func(ctx context.Context) {
				started <- struct{}{}
				<-ctx.Done()
				cancelled.Add(1)
			})
		}
		for range hiddenWorkers {
			<-started
		}
		// Queue extra backlog behind the wedged workers: once hiddenDrainTTL
		// cancels wctx, workers must exit without executing queued tasks.
		for range 10 {
			g.enqueueHidden(func(context.Context) {
				backlogRan.Add(1)
			})
		}
		start := time.Now()
		g.Close()
		elapsed := time.Since(start)
		if cancelled.Load() != hiddenWorkers {
			t.Fatalf("cancelled = %d, want %d", cancelled.Load(), hiddenWorkers)
		}
		if backlogRan.Load() != 0 {
			t.Fatalf("backlogRan = %d, want 0 after cancellation", backlogRan.Load())
		}
		if elapsed > time.Second {
			t.Fatalf("Close took %v, expected cancellation near hiddenDrainTTL (60ms)", elapsed)
		}
		// Second Close must return immediately.
		g.Close()
	})
}

func TestEnqueueHiddenRecoversWorkerPanic(t *testing.T) {
	var logBuf bytes.Buffer
	g := &Gateway{Logger: slog.New(slog.NewTextHandler(&logBuf, nil))}

	g.enqueueHidden(func(context.Context) {
		panic("boom in hidden audit worker")
	})
	var afterPanic atomic.Int64
	for range hiddenWorkers * 2 {
		g.enqueueHidden(func(context.Context) {
			afterPanic.Add(1)
		})
	}
	g.Close()

	if got := afterPanic.Load(); got != hiddenWorkers*2 {
		t.Fatalf("tasks after panic = %d, want %d", got, hiddenWorkers*2)
	}
	if !strings.Contains(logBuf.String(), "panic in hidden-call audit worker") {
		t.Fatalf("expected panic log, got %q", logBuf.String())
	}
}

func TestEnqueueHiddenEnforcesPerTaskTimeout(t *testing.T) {
	g := &Gateway{hiddenTaskTTL: 40 * time.Millisecond}
	defer g.Close()

	done := make(chan error, 1)
	g.enqueueHidden(func(ctx context.Context) {
		<-ctx.Done()
		done <- ctx.Err()
	})

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("task ctx err = %v, want DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("per-task timeout did not fire")
	}
}

func TestGatewayCloseConcurrentCallersWaitForWorkers(t *testing.T) {
	g := &Gateway{hiddenDrainTTL: time.Second}
	gate := make(chan struct{})
	var finished atomic.Bool
	started := make(chan struct{}, 1)
	g.enqueueHidden(func(context.Context) {
		started <- struct{}{}
		<-gate
		finished.Store(true)
	})
	<-started

	var wg sync.WaitGroup
	earlyReturn := make(chan bool, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.Close()
			earlyReturn <- !finished.Load()
		}()
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(earlyReturn)
	for early := range earlyReturn {
		if early {
			t.Fatal("concurrent Close() returned before worker finished")
		}
	}
}

func TestFirstInWindowDefaultCapAndMoveToBack(t *testing.T) {
	// Default hiddenCap == 0 must use hiddenMaxKeys (not 0), deduplicating normally.
	def := &Gateway{}
	if !def.firstInWindow("k1") || !def.firstInWindow("k2") {
		t.Fatal("default cap gateway rejected distinct fresh keys")
	}
	if def.firstInWindow("k1") || def.firstInWindow("k2") {
		t.Fatal("default cap gateway failed to deduplicate active keys")
	}

	// Verify MoveToBack keeps refreshed expired key at Back so older unexpired
	// keys are evicted first when cap is hit.
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	g := &Gateway{
		hiddenCap: 2,
		now:       func() time.Time { return now },
	}
	if !g.firstInWindow("k1") {
		t.Fatal("k1 first insert")
	}
	now = now.Add(30 * time.Second)
	if !g.firstInWindow("k2") {
		t.Fatal("k2 first insert")
	}
	// Advance so k1 is expired (65s old) while k2 is still active (35s old).
	now = now.Add(35 * time.Second)
	if !g.firstInWindow("k1") {
		t.Fatal("expired k1 should refresh and return true")
	}
	// Inserting k3 at cap=2 must evict k2 (now oldest at Front), NOT k1 (moved to Back).
	if !g.firstInWindow("k3") {
		t.Fatal("k3 insert")
	}
	if g.firstInWindow("k1") {
		t.Fatal("refreshed k1 was prematurely evicted instead of k2 (MoveToBack broken)")
	}
}

func TestFirstInWindowHardCapAndO1Eviction(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	g := &Gateway{
		hiddenCap: 50,
		now:       func() time.Time { return now },
	}

	// Insert 200 distinct keys within a single window: size must stay <= 50.
	for i := range 200 {
		key := fmt.Sprintf("key-%03d", i)
		if !g.firstInWindow(key) {
			t.Fatalf("fresh key %q returned false", key)
		}
		g.hiddenMu.Lock()
		n, l := len(g.hidden), g.hiddenOrder.Len()
		g.hiddenMu.Unlock()
		if n > 50 || l != n {
			t.Fatalf("after insert %d: len(hidden)=%d list=%d, want <= 50 and equal", i, n, l)
		}
	}

	// Most recent 50 keys (150..199) must be deduplicated within the window.
	if g.firstInWindow("key-199") {
		t.Fatal("recent key-199 was not deduplicated")
	}
	if g.firstInWindow("key-150") {
		t.Fatal("recent key-150 was not deduplicated")
	}

	// Advance past hiddenWindow: expired entries must be evicted on next insert.
	now = now.Add(hiddenWindow + time.Second)
	if !g.firstInWindow("fresh-after-window") {
		t.Fatal("fresh-after-window returned false")
	}
	g.hiddenMu.Lock()
	n, l := len(g.hidden), g.hiddenOrder.Len()
	g.hiddenMu.Unlock()
	if n != 1 || l != 1 {
		t.Fatalf("after expiry eviction: len(hidden)=%d list=%d, want 1", n, l)
	}

	// Existing key after expiry must return true once, then false within new window.
	now = now.Add(hiddenWindow + time.Second)
	if !g.firstInWindow("fresh-after-window") {
		t.Fatal("expired existing key returned false")
	}
	if g.firstInWindow("fresh-after-window") {
		t.Fatal("refreshed existing key was not deduplicated")
	}
}

func TestFirstInWindowConcurrentStress(t *testing.T) {
	g := &Gateway{hiddenCap: 128}
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 500 {
				g.firstInWindow(fmt.Sprintf("w%d-k%d", id, i%200))
			}
		}(worker)
	}
	wg.Wait()
	g.hiddenMu.Lock()
	n, l := len(g.hidden), g.hiddenOrder.Len()
	g.hiddenMu.Unlock()
	if n > 128 || l != n {
		t.Fatalf("after concurrent stress: len(hidden)=%d list=%d, want <= 128 and equal", n, l)
	}
}

func TestGatewayDecideFailsClosedOnCorruptedPolicyDefault(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	org, err := st.EnsureOrg(ctx, "default", "Default")
	if err != nil {
		t.Fatal(err)
	}
	aw := audit.NewWriter(st, audit.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(aw.Close)

	gw := &Gateway{
		Store:  st,
		Audit:  aw,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	t.Cleanup(gw.Close)

	for _, bad := range []string{"", "maybe", "ALLOW"} {
		if err := st.SetSetting(ctx, org.ID, SettingPolicyDefault, bad); err != nil {
			t.Fatalf("SetSetting(%q): %v", bad, err)
		}
		_, err := gw.decide(ctx, call{
			p:      auth.Principal{OrgID: org.ID, TokenID: "tok-1", Name: "member", Roles: []string{"member"}},
			item:   upstream.Item{Alias: "echo", Name: "ping", Kind: upstream.KindTool},
			action: "tools/call",
		}, "digest", ids.New())
		var r *refusal
		if !errors.As(err, &r) || r.class != "denied" {
			t.Fatalf("decide with corrupted policy.default=%q: err=%v, want refusal class=denied", bad, err)
		}
	}
}
