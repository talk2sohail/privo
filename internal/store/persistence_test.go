package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"privo.club/privo/internal/ids"
)

// openShortTTL pre-migrates a fresh database and reopens it with a short writer
// lease TTL so lease-loss tests run quickly and deterministically even under -race.
func openShortTTL(t *testing.T, ttl time.Duration) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	initStore, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	if err := initStore.Close(); err != nil {
		t.Fatalf("initial Close: %v", err)
	}
	s, err := openDB(ctx, dir, true, ttl)
	if err != nil {
		t.Fatalf("openDB(ttl=%v): %v", ttl, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dir
}

func openRawSQLite(t *testing.T, dir string) *sql.DB {
	t.Helper()
	path := filepath.Join(dir, dbFile)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestTimestampFixedWidthLexicalOrdering(t *testing.T) {
	// These instants sit around a whole-second boundary where time.RFC3339Nano
	// misorders '.' (ASCII 46) before 'Z' (ASCII 90).
	base := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	times := []time.Time{
		base.Add(-time.Nanosecond),       // 2026-12-16T23:59:59.999999999Z
		base,                             // 2026-12-17T00:00:00.000000000Z
		base.Add(time.Nanosecond),        // 2026-12-17T00:00:00.000000001Z
		base.Add(time.Microsecond),       // 2026-12-17T00:00:00.000001000Z
		base.Add(500 * time.Millisecond), // 2026-12-17T00:00:00.500000000Z
		base.Add(999_999_999),            // 2026-12-17T00:00:00.999999999Z
		base.Add(time.Second),            // 2026-12-17T00:00:01.000000000Z
		base.In(time.FixedZone("IST", 5*3600+30*60)).Add(2 * time.Second),
	}

	formatted := make([]string, len(times))
	for i, tm := range times {
		s := ts(tm)
		if len(s) != len(tsLayout) {
			t.Fatalf("ts(%v) = %q (len %d), want fixed len %d", tm, s, len(s), len(tsLayout))
		}
		if got := parseTS(s); !got.Equal(tm) {
			t.Fatalf("parseTS(%q) = %v, want %v", s, got, tm)
		}
		formatted[i] = s
	}

	for i := 1; i < len(formatted); i++ {
		if formatted[i-1] >= formatted[i] {
			t.Fatalf("lexical order broken: %q >= %q", formatted[i-1], formatted[i])
		}
	}

	// Verify SQLite ORDER BY and < / > comparisons match chronological order.
	st, _ := open(t)
	ctx := context.Background()
	if _, err := st.w.ExecContext(ctx, `CREATE TEMP TABLE ts_check (id INTEGER PRIMARY KEY, at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	// Insert in reverse order to force SQLite sorting.
	for i := len(formatted) - 1; i >= 0; i-- {
		if _, err := st.w.ExecContext(ctx, `INSERT INTO ts_check (id, at) VALUES (?, ?)`, i, formatted[i]); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.w.QueryContext(ctx, `SELECT id, at FROM ts_check ORDER BY at ASC`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	wantID := 0
	for rows.Next() {
		var id int
		var at string
		if err := rows.Scan(&id, &at); err != nil {
			t.Fatal(err)
		}
		if id != wantID {
			t.Fatalf("SQLite ORDER BY returned id=%d (%s) at position %d, want id=%d", id, at, wantID, wantID)
		}
		wantID++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Exact whole-second row must be strictly less than +1ns in SQLite WHERE.
	var count int
	if err := st.w.QueryRowContext(ctx, `SELECT COUNT(*) FROM ts_check WHERE at < ?`, ts(base.Add(time.Nanosecond))).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("SQLite WHERE at < +1ns matched %d rows, want 2 (-1ns and whole second)", count)
	}

	// Legacy RFC3339 / RFC3339Nano rows must still parse cleanly via parseTS.
	for _, legacy := range []string{
		"2026-12-17T00:00:00Z",
		"2026-12-17T00:00:00.5Z",
		"2026-12-17T00:00:00.123456Z",
		"2026-12-17T00:00:00.000000000Z",
	} {
		parsed := parseTS(legacy)
		if parsed.IsZero() {
			t.Fatalf("parseTS(%q) returned zero time", legacy)
		}
	}
}

func TestTimestampAuditChainCompatibility(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	org, err := st.EnsureOrg(ctx, "audit-ts", "Audit TS")
	if err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	evts := []AuditEvent{
		{ID: ids.New(), CallID: ids.New(), Phase: "intent", Time: base, Actor: "u", Decision: "allow", Outcome: "ok"},
		{ID: ids.New(), CallID: ids.New(), Phase: "intent", Time: base.Add(500 * time.Millisecond), Actor: "u", Decision: "allow", Outcome: "ok"},
		{ID: ids.New(), CallID: ids.New(), Phase: "intent", Time: base.Add(time.Second), Actor: "u", Decision: "allow", Outcome: "ok"},
	}
	if err := st.InsertAudit(ctx, org.ID, evts...); err != nil {
		t.Fatalf("InsertAudit: %v", err)
	}

	got, err := st.RecentCalls(ctx, org.ID, 10)
	if err != nil {
		t.Fatalf("RecentCalls: %v", err)
	}
	if len(got) != len(evts) {
		t.Fatalf("got %d audit calls, want %d", len(got), len(evts))
	}
	// RecentCalls orders newest-first (DESC); verify exact timestamp preservation.
	for i := range evts {
		want := evts[len(evts)-1-i]
		if !got[i].Intent.Time.Equal(want.Time) {
			t.Fatalf("call[%d].Intent.Time = %v, want %v", i, got[i].Intent.Time, want.Time)
		}
	}
}

func FuzzTimestampOrdering(f *testing.F) {
	f.Add(int64(1797465600), int32(0), int64(1797465600), int32(1))
	f.Add(int64(1797465600), int32(0), int64(1797465600), int32(500_000_000))
	f.Add(int64(1797465599), int32(999_999_999), int64(1797465600), int32(0))
	f.Add(int64(0), int32(0), int64(1), int32(0))

	// Bound timestamps to UTC years 0001..9999 where 4-digit RFC3339 years apply.
	const (
		minSec = -62135596800 // 0001-01-01T00:00:00Z
		maxSec = 253402300799 // 9999-12-31T23:59:59Z
		span   = maxSec - minSec + 1
	)
	clamp := func(sec int64, nsec int32) time.Time {
		u := uint64(sec) % uint64(span) //nolint:gosec // intentional modulo into valid year range
		s := minSec + int64(u)          //nolint:gosec // bounded by maxSec
		n := int64(nsec) % 1_000_000_000
		if n < 0 {
			n += 1_000_000_000
		}
		return time.Unix(s, n).UTC()
	}

	f.Fuzz(func(t *testing.T, sec1 int64, nsec1 int32, sec2 int64, nsec2 int32) {
		t1 := clamp(sec1, nsec1)
		t2 := clamp(sec2, nsec2)
		s1, s2 := ts(t1), ts(t2)
		if len(s1) != len(tsLayout) || len(s2) != len(tsLayout) {
			t.Fatalf("non-fixed timestamp length: %q (%d), %q (%d)", s1, len(s1), s2, len(s2))
		}
		if (s1 < s2) != t1.Before(t2) {
			t.Fatalf("lexical order mismatch: ts(%v)=%q vs ts(%v)=%q", t1, s1, t2, s2)
		}
		if (s1 == s2) != t1.Equal(t2) {
			t.Fatalf("equality mismatch: ts(%v)=%q vs ts(%v)=%q", t1, s1, t2, s2)
		}
		if !parseTS(s1).Equal(t1) {
			t.Fatalf("parseTS(%q) = %v, want %v", s1, parseTS(s1), t1)
		}
	})
}

func TestWriterLeaseLossFencesWritesAndPreservesNewHolder(t *testing.T) {
	cases := []struct {
		name       string
		sabotage   func(t *testing.T, raw *sql.DB)
		wantHolder string
	}{
		{
			name: "stolen_by_new_holder",
			sabotage: func(t *testing.T, raw *sql.DB) {
				t.Helper()
				future := ts(time.Now().UTC().Add(time.Hour))
				if _, err := raw.ExecContext(context.Background(),
					`UPDATE leases SET holder = ?, expires_at = ? WHERE name = 'writer'`,
					"new-node-holder", future); err != nil {
					t.Fatalf("overwrite lease: %v", err)
				}
			},
			wantHolder: "new-node-holder",
		},
		{
			name: "deleted_row",
			sabotage: func(t *testing.T, raw *sql.DB) {
				t.Helper()
				if _, err := raw.ExecContext(context.Background(), `DELETE FROM leases WHERE name = 'writer'`); err != nil {
					t.Fatalf("delete lease: %v", err)
				}
			},
			wantHolder: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, dir := openShortTTL(t, 150*time.Millisecond)

			org, err := s.EnsureOrg(ctx, "fence", "Fence")
			if err != nil {
				t.Fatal(err)
			}
			srv := Server{OrgID: org.ID, ID: ids.New(), Alias: "echo", Transport: "stdio", Enabled: true, CreatedAt: time.Now()}
			if err := s.CreateServer(ctx, srv, nil); err != nil {
				t.Fatal(err)
			}

			raw := openRawSQLite(t, dir)
			tc.sabotage(t, raw)

			select {
			case <-s.LeaseLost():
			case <-time.After(2 * time.Second):
				t.Fatal("LeaseLost channel did not close after lease was taken/deleted")
			}

			if !errors.Is(s.LeaseErr(), ErrLeaseLost) {
				t.Fatalf("LeaseErr() = %v, want ErrLeaseLost", s.LeaseErr())
			}
			if err := s.Ping(ctx); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("Ping() after lease loss = %v, want ErrLeaseLost", err)
			}

			// Transactional writes (s.tx) must fail closed with ErrLeaseLost.
			if err := s.CreateServer(ctx, Server{OrgID: org.ID, ID: ids.New(), Alias: "split", Transport: "stdio", CreatedAt: time.Now()}, nil); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("CreateServer after lease loss = %v, want ErrLeaseLost", err)
			}
			// Direct s.w writers must also fail closed with ErrLeaseLost.
			if err := s.SetServerEnabled(ctx, org.ID, srv.ID, false); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("SetServerEnabled after lease loss = %v, want ErrLeaseLost", err)
			}
			if err := s.InsertAudit(ctx, org.ID, AuditEvent{ID: ids.New(), CallID: ids.New(), Phase: "intent", Time: time.Now(), Decision: "allow", Outcome: "ok"}); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("InsertAudit after lease loss = %v, want ErrLeaseLost", err)
			}
			if err := s.InsertOrgKey(ctx, org.ID, OrgKey{Version: 1, Provider: "local", KeyRef: "k1", WrappedDEK: []byte("wrapped")}); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("InsertOrgKey after lease loss = %v, want ErrLeaseLost", err)
			}

			// Verify zero split-brain mutations reached SQLite.
			var enabled int
			if err := raw.QueryRowContext(ctx, `SELECT enabled FROM servers WHERE id = ?`, srv.ID).Scan(&enabled); err != nil {
				t.Fatal(err)
			}
			if enabled != 1 {
				t.Fatalf("server enabled mutated to %d after lease loss", enabled)
			}

			// Close() must NOT delete the new holder's lease row.
			_ = s.Close()
			if tc.wantHolder != "" {
				var holder string
				if err := raw.QueryRowContext(ctx, `SELECT holder FROM leases WHERE name = 'writer'`).Scan(&holder); err != nil {
					t.Fatalf("new holder lease row missing after evicted store Close(): %v", err)
				}
				if holder != tc.wantHolder {
					t.Fatalf("lease holder = %q, want %q", holder, tc.wantHolder)
				}
			}
		})
	}
}

func TestWriterLeaseLossOnPersistentErrorAndRecoveryOnTransientError(t *testing.T) {
	t.Run("persistent_error_fails_within_ttl", func(t *testing.T) {
		ctx := context.Background()
		const ttl = 180 * time.Millisecond
		s, dir := openShortTTL(t, ttl)

		// Drop the leases table externally so every renewal UPDATE returns an SQL error.
		raw := openRawSQLite(t, dir)
		if _, err := raw.ExecContext(ctx, `DROP TABLE leases`); err != nil {
			t.Fatalf("drop leases: %v", err)
		}

		start := time.Now()
		select {
		case <-s.LeaseLost():
		case <-time.After(2 * time.Second):
			t.Fatal("LeaseLost did not fire on persistent renewal error")
		}
		elapsed := time.Since(start)
		if elapsed > ttl+500*time.Millisecond {
			t.Fatalf("LeaseLost fired too late (%v for ttl %v)", elapsed, ttl)
		}
		if !errors.Is(s.LeaseErr(), ErrLeaseLost) {
			t.Fatalf("LeaseErr() = %v, want ErrLeaseLost", s.LeaseErr())
		}
		if err := s.Ping(ctx); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("Ping() = %v, want ErrLeaseLost", err)
		}
	})

	t.Run("transient_error_recovers", func(t *testing.T) {
		ctx := context.Background()
		// ttl = 900ms => interval = 300ms. Hold an exclusive write lock for 680ms
		// so tick 1 (at ~300ms) times out at ~600ms (incrementing renewalErrs),
		// then release before ttl so the next tick recovers cleanly.
		const ttl = 900 * time.Millisecond
		s, dir := openShortTTL(t, ttl)

		raw := openRawSQLite(t, dir)
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Force a write lock on the main database without changing the lease holder.
		if _, err := tx.ExecContext(ctx, `UPDATE leases SET expires_at = expires_at WHERE name = 'writer'`); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		// Wait until heartbeat records at least one real renewal error (proving
		// the test actually exercises transient tolerance, not a false green).
		deadline := time.Now().Add(ttl - 120*time.Millisecond)
		for s.renewalErrs.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if errs := s.renewalErrs.Load(); errs == 0 {
			t.Fatal("expected at least 1 transient renewal error while write lock was held")
		}

		// Wait past a full TTL to ensure subsequent renewals keep the lease alive.
		time.Sleep(ttl + 100*time.Millisecond)
		if err := s.LeaseErr(); err != nil {
			t.Fatalf("transient lock caused lease loss: %v", err)
		}
		if err := s.Ping(ctx); err != nil {
			t.Fatalf("Ping failed after transient lock recovery: %v", err)
		}
	})
}

func TestInFlightTransactionRollsBackOnLeaseLoss(t *testing.T) {
	t.Run("tx_spanning_lease_loss_rolls_back", func(t *testing.T) {
		ctx := context.Background()
		s, dir := openShortTTL(t, 150*time.Millisecond)
		org, err := s.EnsureOrg(ctx, "inflight", "Inflight")
		if err != nil {
			t.Fatal(err)
		}

		srvID := ids.New()
		txErr := s.tx(ctx, func(tx *sql.Tx) error {
			// Stage a write inside the open transaction.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO servers (org_id, id, alias, transport, config, enabled, created_at, updated_at)
				VALUES (?, ?, 'ghost', 'stdio', '{}', 1, ?, ?)`,
				org.ID, srvID, ts(time.Now()), ts(time.Now())); err != nil {
				return err
			}
			// Simulate the lease expiring while this transaction callback stalls.
			s.markLeaseLost(ErrLeaseLost)
			return nil
		})
		if !errors.Is(txErr, ErrLeaseLost) {
			t.Fatalf("tx spanning lease loss = %v, want ErrLeaseLost", txErr)
		}

		raw := openRawSQLite(t, dir)
		var count int
		if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE id = ?`, srvID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("in-flight transaction committed %d row(s) after lease loss (H-01)", count)
		}
	})

	t.Run("oauth_tx_spanning_lease_loss_rolls_back", func(t *testing.T) {
		ctx := context.Background()
		s, _ := openShortTTL(t, 150*time.Millisecond)
		txCtx, err := s.BeginOAuthTx(ctx)
		if err != nil {
			t.Fatalf("BeginOAuthTx: %v", err)
		}
		s.markLeaseLost(ErrLeaseLost)
		if err := s.CommitOAuthTx(txCtx); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("CommitOAuthTx after lease loss = %v, want ErrLeaseLost", err)
		}
	})
}

func TestExpiredLocalLeaseFencesSynchronouslyBeforeHeartbeat(t *testing.T) {
	ctx := context.Background()
	s, _ := open(t)
	org, err := s.EnsureOrg(ctx, "pause", "Pause")
	if err != nil {
		t.Fatal(err)
	}
	srv := Server{OrgID: org.ID, ID: ids.New(), Alias: "echo", Transport: "stdio", Enabled: true, CreatedAt: time.Now()}
	if err := s.CreateServer(ctx, srv, nil); err != nil {
		t.Fatal(err)
	}

	// Simulate a process pause (SIGSTOP / VM freeze) past LeaseTTL before the
	// heartbeat goroutine has been scheduled to run.
	s.leaseMu.Lock()
	s.leaseUntil = time.Now().Add(-time.Second)
	s.leaseMu.Unlock()

	if err := s.SetServerEnabled(ctx, org.ID, srv.ID, false); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("SetServerEnabled after local TTL expiry = %v, want ErrLeaseLost", err)
	}
	select {
	case <-s.LeaseLost():
	default:
		t.Fatal("LeaseLost channel not closed synchronously on local TTL expiry")
	}
	if err := s.Ping(ctx); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("Ping after local TTL expiry = %v, want ErrLeaseLost", err)
	}
}

func TestOpenDBZeroTTLFallsBackToLeaseTTL(t *testing.T) {
	s, err := openDB(context.Background(), t.TempDir(), true, 0)
	if err != nil {
		t.Fatalf("openDB(ttl=0): %v", err)
	}
	defer func() { _ = s.Close() }()
	if s.ttl != LeaseTTL {
		t.Fatalf("s.ttl = %v, want %v", s.ttl, LeaseTTL)
	}
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestNetworkFSRefusedByOpenAndRestore(t *testing.T) {
	// Prepare a valid backup on a normal local filesystem first.
	ctx := context.Background()
	srcStore, srcDir := open(t)
	if _, err := srcStore.EnsureOrg(ctx, "bak", "Bak"); err != nil {
		t.Fatal(err)
	}
	bakPath := filepath.Join(t.TempDir(), "snap.db")
	if err := Backup(ctx, srcDir, bakPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if err := srcStore.Close(); err != nil {
		t.Fatal(err)
	}

	orig := localFSCheck
	t.Cleanup(func() { localFSCheck = orig })
	localFSCheck = func(dir string) error {
		return fmt.Errorf("%w: %s (simulated nfs)", ErrNetworkFilesystem, dir)
	}

	openDir := filepath.Join(t.TempDir(), "nfs-open")
	if _, err := Open(ctx, openDir); !errors.Is(err, ErrNetworkFilesystem) {
		t.Fatalf("Open on simulated NFS = %v, want ErrNetworkFilesystem", err)
	}
	if _, err := os.Stat(filepath.Join(openDir, dbFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open created %s despite network FS refusal: %v", dbFile, err)
	}

	if _, err := OpenShared(ctx, srcDir); !errors.Is(err, ErrNetworkFilesystem) {
		t.Fatalf("OpenShared on simulated NFS = %v, want ErrNetworkFilesystem", err)
	}

	restoreDir := filepath.Join(t.TempDir(), "nfs-restore")
	if _, err := Restore(ctx, restoreDir, bakPath, false); !errors.Is(err, ErrNetworkFilesystem) {
		t.Fatalf("Restore on simulated NFS = %v, want ErrNetworkFilesystem", err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, dbFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Restore created %s despite network FS refusal: %v", dbFile, err)
	}
}

func TestSymlinkedDatabaseFilesRefused(t *testing.T) {
	ctx := context.Background()
	target := filepath.Join(t.TempDir(), "external.db")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{dbFile, dbFile + "-wal", dbFile + "-shm"} {
		t.Run("open_"+name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(ctx, dir); !errors.Is(err, ErrNetworkFilesystem) {
				t.Fatalf("Open with symlinked %s = %v, want ErrNetworkFilesystem", name, err)
			}
		})
	}

	// Restore must also refuse symlinked database files inside dataDir.
	srcStore, srcDir := open(t)
	bakPath := filepath.Join(t.TempDir(), "snap.db")
	if err := Backup(ctx, srcDir, bakPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	_ = srcStore.Close()

	restoreDir := t.TempDir()
	if err := os.Symlink(target, filepath.Join(restoreDir, dbFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, restoreDir, bakPath, true); !errors.Is(err, ErrNetworkFilesystem) {
		t.Fatalf("Restore with symlinked privo.db = %v, want ErrNetworkFilesystem", err)
	}
}

func TestWriterLeaseLossConcurrentStress(t *testing.T) {
	ctx := context.Background()
	s, dir := openShortTTL(t, 120*time.Millisecond)

	org, err := s.EnsureOrg(ctx, "stress", "Stress")
	if err != nil {
		t.Fatal(err)
	}

	stopWorkers := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopWorkers:
					return
				default:
				}
				_ = s.Ping(ctx)
				_, _ = s.ListServers(ctx, org.ID)
				_ = s.InsertAudit(ctx, org.ID, AuditEvent{
					ID: ids.New(), CallID: ids.New(), Phase: "intent", Time: time.Now(),
					Decision: "allow", Outcome: "ok",
				})
			}
		}()
	}

	time.Sleep(40 * time.Millisecond)
	raw := openRawSQLite(t, dir)
	if _, err := raw.ExecContext(ctx, `UPDATE leases SET holder = 'other' WHERE name = 'writer'`); err != nil {
		t.Fatal(err)
	}

	select {
	case <-s.LeaseLost():
	case <-time.After(2 * time.Second):
		close(stopWorkers)
		wg.Wait()
		t.Fatal("LeaseLost did not fire under concurrent load")
	}

	// Let workers hammer the fenced store briefly to catch any race/panic.
	time.Sleep(50 * time.Millisecond)
	close(stopWorkers)
	wg.Wait()

	if err := s.Ping(ctx); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("Ping() = %v, want ErrLeaseLost", err)
	}
}

func TestOpenSharedDoesNotDisturbWriterLease(t *testing.T) {
	s, dir := open(t)
	ctx := context.Background()

	shared, err := OpenShared(ctx, dir)
	if err != nil {
		t.Fatalf("OpenShared: %v", err)
	}
	if shared.holder != "" {
		t.Fatalf("OpenShared holder = %q, want empty", shared.holder)
	}
	if shared.LeaseErr() != nil {
		t.Fatalf("OpenShared LeaseErr() = %v, want nil", shared.LeaseErr())
	}
	if _, err := shared.EnsureOrg(ctx, "shared-org", "Shared"); err != nil {
		t.Fatalf("OpenShared write: %v", err)
	}
	if err := shared.Close(); err != nil {
		t.Fatalf("OpenShared Close: %v", err)
	}

	// Primary writer's lease must still be intact and owned by s.holder.
	raw := openRawSQLite(t, dir)
	var holder string
	if err := raw.QueryRowContext(ctx, `SELECT holder FROM leases WHERE name = 'writer'`).Scan(&holder); err != nil {
		t.Fatalf("primary writer lease missing after OpenShared.Close: %v", err)
	}
	if holder != s.holder {
		t.Fatalf("lease holder = %q, want primary %q", holder, s.holder)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("primary Ping after OpenShared.Close: %v", err)
	}
}

func TestClassifyLinuxFSMagic(t *testing.T) {
	networkMagics := []struct {
		name  string
		magic int64
		want  string
	}{
		{"nfs", linuxMagicNFS, "nfs"},
		{"smb", linuxMagicSMB, "smb"},
		{"cifs", linuxMagicCIFS, "cifs"},
		{"cifs_sign_extended_32bit", -0x00ac_b2be, "cifs"}, // int32(0xff534d42) sign-extended to int64
		{"smb2", linuxMagicSMB2, "smb2"},
		{"smb2_sign_extended_32bit", -0x01ac_b2be, "smb2"}, // int32(0xfe534d42) sign-extended to int64
		{"afs", linuxMagicAFS, "afs"},
		{"kafs", linuxMagicKAFS, "afs"},
		{"beegfs", linuxMagicBeeGFS, "beegfs"},
		{"cephfs", linuxMagicCeph, "cephfs"},
		{"coda", linuxMagicCoda, "coda"},
		{"gfs2", linuxMagicGFS2, "gfs2"},
		{"gpfs", linuxMagicGPFS, "gpfs"},
		{"lustre", linuxMagicLustre, "lustre"},
		{"ncpfs", linuxMagicNCP, "ncpfs"},
		{"ocfs2", linuxMagicOCFS2, "ocfs2"},
		{"orangefs", linuxMagicOrangeFS, "orangefs"},
		{"panfs", linuxMagicPanFS, "panfs"},
		{"9p", linuxMagicV9FS, "9p"},
	}
	for _, tc := range networkMagics {
		if got := classifyLinuxFSMagic(tc.magic); got != tc.want {
			t.Errorf("classifyLinuxFSMagic(%s = 0x%x) = %q, want %q", tc.name, tc.magic, got, tc.want)
		}
	}

	localMagics := []struct {
		name  string
		magic int64
	}{
		{"ext4", 0xef53},
		{"xfs", 0x58465342},
		{"btrfs", 0x9123683e},
		{"tmpfs", 0x01021994},
		{"overlayfs", 0x794c7630},
		{"zfs", 0x2fc12fc1},
	}
	for _, tc := range localMagics {
		if got := classifyLinuxFSMagic(tc.magic); got != "" {
			t.Errorf("classifyLinuxFSMagic(%s = 0x%x) = %q, want empty (permitted)", tc.name, tc.magic, got)
		}
	}
}

func TestClassifyFSTypeName(t *testing.T) {
	for _, netFS := range []string{
		"nfs", "NFS", " nfs4 ", "smbfs", "SMBFS", "cifs", "smb", "smb2", "smb3",
		"afpfs", "afs", "openafs", "coda", "ncpfs", "webdav", "ftp", "autofs",
		"ceph", "glusterfs", "gfs2", "ocfs2", "lustre", "9p",
	} {
		if got := classifyFSTypeName(netFS); got == "" {
			t.Errorf("classifyFSTypeName(%q) = empty, want network FS refusal", netFS)
		}
	}
	for _, localFS := range []string{"apfs", "hfs", "ext4", "xfs", "btrfs", "tmpfs", "overlay", ""} {
		if got := classifyFSTypeName(localFS); got != "" {
			t.Errorf("classifyFSTypeName(%q) = %q, want empty (permitted)", localFS, got)
		}
	}
}

func TestCheckLocalFS(t *testing.T) {
	if err := checkLocalFS(t.TempDir()); err != nil {
		t.Fatalf("checkLocalFS(TempDir) = %v, want nil", err)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		if err := checkLocalFS(missing); err == nil {
			t.Fatalf("checkLocalFS(%q) = nil, want statfs error", missing)
		}
	}
}
