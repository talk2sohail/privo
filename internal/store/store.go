// Package store persists Privo's state (ADR 0002). This file holds the SQLite
// engine used by single-node installs; a Postgres engine implements the same
// methods for HA and Privo Cloud.
//
// The driver is modernc.org/sqlite (pure Go; no C toolchain, static binary).
//
// SQLite discipline: WAL, synchronous=NORMAL, busy_timeout, one writer
// connection with BEGIN IMMEDIATE, a separate read pool, and a lease so two
// processes never write the same database.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // registers "sqlite"

	"privo.club/privo/internal/ids"
)

//go:embed migrations/*.sql
var migrations embed.FS

// OrgID identifies an organisation. Every query that touches org data takes one.
type OrgID string

// ErrNotFound is returned when a row does not exist in the caller's org.
var ErrNotFound = errors.New("store: not found")

// ErrConflict is returned when a unique constraint would be violated.
var ErrConflict = errors.New("store: already exists")

// Store is the SQLite-backed store.
type Store struct {
	w          *sql.DB // single writer
	r          *sql.DB // readers
	holder     string
	ttl        time.Duration
	acquiredAt time.Time
	stop       chan struct{}
	done       chan struct{}
	hbCancel   context.CancelFunc
	once       sync.Once
	err        error

	leaseLost   chan struct{}
	leaseOnce   sync.Once
	leaseMu     sync.RWMutex
	leaseErr    error
	leaseUntil  time.Time
	renewalErrs atomic.Int64
}

// LeaseTTL is how long a writer lease lasts without a heartbeat.
const LeaseTTL = 15 * time.Second

// tsLayout is a fixed-width UTC timestamp layout so SQLite lexical comparisons
// (<, <=, >, >=, ORDER BY) are exact to the nanosecond across every second
// boundary, avoiding time.RFC3339Nano's '.' vs 'Z' misordering.
const tsLayout = "2006-01-02T15:04:05.000000000Z"

// Open opens (creating if needed) the database in dir, migrates it and takes
// the writer lease. It refuses network filesystems and refuses to start if
// another live process holds the writer lease.
func Open(ctx context.Context, dir string) (*Store, error) {
	return openDB(ctx, dir, true, LeaseTTL)
}

// OpenShared opens an existing, already migrated database without the writer
// lease, for short administrative commands (such as `privo token create`)
// while a server is running. SQLite serialises the writes.
func OpenShared(ctx context.Context, dir string) (*Store, error) {
	return openDB(ctx, dir, false, LeaseTTL)
}

func openDB(ctx context.Context, dir string, lease bool, ttl time.Duration) (*Store, error) {
	if ttl <= 0 {
		ttl = LeaseTTL
	}
	restrictUmask()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: creating %s: %w", dir, err)
	}
	if err := localFSCheck(dir); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit; 0700 is owner-only
		return nil, fmt.Errorf("store: securing %s: %w", dir, err)
	}
	path := filepath.Join(dir, "privo.db")
	// Pre-create the database and its WAL and shared-memory files as 0600, so
	// they never exist with looser permissions. Refuse symlinks inside dataDir
	// so a symlinked DB file cannot redirect SQLite WAL onto a network mount.
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := rejectSymlink(f); err != nil {
			return nil, err
		}
		fh, err := os.OpenFile(f, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // path under the data dir
		if err != nil {
			return nil, fmt.Errorf("store: creating %s: %w", f, err)
		}
		_ = fh.Close()
		if err := os.Chmod(f, 0o600); err != nil {
			return nil, err
		}
	}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(ON)")
	base := "file:" + filepath.ToSlash(path) + "?"

	w, err := sql.Open("sqlite", base+q.Encode()+"&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", base+q.Encode()+"&mode=ro")
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(8)

	holder := ""
	if lease {
		holder = ids.New()
	}
	s := &Store{
		w:         w,
		r:         r,
		holder:    holder,
		ttl:       ttl,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		hbCancel:  func() {},
		leaseLost: make(chan struct{}),
	}
	if !lease {
		close(s.done)
		if err := s.Ping(ctx); err != nil {
			_ = s.closeDBs()
			return nil, err
		}
		return s, nil
	}
	// The lease comes first: a second process must stop before it migrates.
	if err := s.acquireLease(ctx); err != nil {
		close(s.done)
		_ = s.closeDBs()
		return nil, err
	}
	// Start the heartbeat immediately so multi-step migrations renew the lease
	// between migration transactions and detect external lease theft. (A single
	// DDL transaction longer than LeaseTTL still blocks s.w and fails openDB.)
	hbCtx, hbCancel := context.WithCancel(context.WithoutCancel(ctx))
	s.hbCancel = hbCancel
	go s.heartbeat(hbCtx)
	if err := s.migrate(ctx); err != nil {
		_ = s.Close() //nolint:contextcheck // Close releases the lease with its own bounded context
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = s.Close() //nolint:contextcheck // Close releases the lease with its own bounded context
		return nil, err
	}
	if err := s.checkLease(); err != nil {
		_ = s.Close() //nolint:contextcheck // Close releases the lease with its own bounded context
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	provider, err := goose.NewProvider(goose.DialectSQLite3, s.w, migrationFiles())
	if err != nil {
		return fmt.Errorf("store: migrations: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("store: migrating: %w", err)
	}
	return nil
}

// Ping checks the database for readiness probes. If this store lost its writer
// lease or exceeded LeaseTTL without a renewal, Ping fails closed with
// ErrLeaseLost immediately.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.checkLease(); err != nil {
		return err
	}
	var one int
	return s.r.QueryRowContext(ctx, "SELECT 1").Scan(&one)
}

// LeaseLost returns a channel closed the moment this store loses its writer
// lease (another process took ownership or renewal failed past LeaseTTL).
func (s *Store) LeaseLost() <-chan struct{} {
	return s.leaseLost
}

// LeaseErr returns the error that caused lease loss, or nil while the lease is
// still held (or for OpenShared stores).
func (s *Store) LeaseErr() error {
	s.leaseMu.RLock()
	defer s.leaseMu.RUnlock()
	return s.leaseErr
}

// checkLease verifies that the writer lease has neither been marked lost nor
// expired locally (for example after a process pause exceeding LeaseTTL before
// the heartbeat goroutine is scheduled). If expired, it fences immediately.
func (s *Store) checkLease() error {
	s.leaseMu.RLock()
	err := s.leaseErr
	until := s.leaseUntil
	s.leaseMu.RUnlock()
	if err != nil {
		return err
	}
	if s.holder != "" && !until.IsZero() && !time.Now().Before(until) {
		s.markLeaseLost(ErrLeaseLost)
		return s.LeaseErr()
	}
	return nil
}

// writeErr translates writer errors to ErrLeaseLost when the writer pool was
// fenced off by lease loss.
func (s *Store) writeErr(err error) error {
	if err == nil {
		return nil
	}
	if lerr := s.LeaseErr(); lerr != nil {
		return lerr
	}
	return err
}

// execWrite executes a single write statement on s.w with synchronous lease
// verification and ErrLeaseLost translation.
func (s *Store) execWrite(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if err := s.checkLease(); err != nil {
		return nil, err
	}
	res, err := s.w.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, s.writeErr(err)
	}
	return res, nil
}

// markLeaseLost records lease loss, notifies callers via LeaseLost(), and
// closes the writer pool s.w to structurally fence off any further split-brain
// writes across every store method.
func (s *Store) markLeaseLost(err error) {
	s.leaseOnce.Do(func() {
		s.leaseMu.Lock()
		s.leaseErr = err
		s.leaseMu.Unlock()
		_ = s.w.Close()
		close(s.leaseLost)
	})
}

// Close stops the heartbeat, releases the lease (if still owned) and closes
// the database. It is safe to call more than once.
func (s *Store) Close() error {
	s.once.Do(func() {
		close(s.stop)
		s.hbCancel()
		<-s.done
		if s.holder != "" && s.LeaseErr() == nil {
			s.releaseLease(context.Background())
		}
		s.err = s.closeDBs()
	})
	return s.err
}

func (s *Store) releaseLease(parent context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	_, _ = s.w.ExecContext(ctx, `DELETE FROM leases WHERE name = 'writer' AND holder = ?`, s.holder)
}

func (s *Store) closeDBs() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

var (
	// ErrLeaseHeld means another process owns this database.
	ErrLeaseHeld = errors.New("store: database is in use by another privo process")
	// ErrLeaseLost means this process lost its writer lease and has fenced off
	// further writes to prevent split-brain corruption.
	ErrLeaseLost = errors.New("store: writer lease lost")
)

func (s *Store) acquireLease(ctx context.Context) error {
	// The lease table predates migrations so the lease can guard them.
	if _, err := s.w.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS leases (
		name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("store: lease table: %w", err)
	}
	now := time.Now()
	res, err := s.w.ExecContext(ctx, `
		INSERT INTO leases (name, holder, expires_at) VALUES ('writer', ?, ?)
		ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at
		WHERE leases.expires_at < ?`,
		s.holder, ts(now.UTC().Add(s.ttl)), ts(now.UTC()))
	if err != nil {
		return fmt.Errorf("store: lease: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseHeld
	}
	s.acquiredAt = now
	s.leaseMu.Lock()
	s.leaseUntil = now.Add(s.ttl)
	s.leaseMu.Unlock()
	return nil
}

// heartbeat renews the lease until Close or lease loss. If another writer takes
// ownership (0 rows affected) or renewals cannot succeed before LeaseTTL
// elapses, heartbeat fences off all writes and signals LeaseLost().
func (s *Store) heartbeat(base context.Context) {
	defer close(s.done)
	interval := max(s.ttl/3, 5*time.Millisecond)
	t := time.NewTicker(interval)
	defer t.Stop()
	lastRenewed := s.acquiredAt
	if lastRenewed.IsZero() {
		lastRenewed = time.Now()
	}
	deadline := time.NewTimer(max(time.Until(lastRenewed.Add(s.ttl)), 0))
	defer deadline.Stop()
	var lastErr error
	stopping := func() bool {
		if base.Err() != nil {
			return true
		}
		select {
		case <-s.stop:
			return true
		default:
			return false
		}
	}
	for {
		select {
		case <-s.stop:
			return
		case <-deadline.C:
			if stopping() {
				return
			}
			if lastErr != nil {
				s.markLeaseLost(fmt.Errorf("%w: %w", ErrLeaseLost, lastErr))
			} else {
				s.markLeaseLost(ErrLeaseLost)
			}
			return
		case <-t.C:
			if stopping() {
				return
			}
			attemptStart := time.Now()
			remaining := s.ttl - attemptStart.Sub(lastRenewed)
			if remaining <= 0 {
				if stopping() {
					return
				}
				if lastErr != nil {
					s.markLeaseLost(fmt.Errorf("%w: %w", ErrLeaseLost, lastErr))
				} else {
					s.markLeaseLost(ErrLeaseLost)
				}
				return
			}
			ctx, cancel := context.WithTimeout(base, min(interval, remaining))
			res, err := s.w.ExecContext(ctx, `UPDATE leases SET expires_at = ? WHERE name = 'writer' AND holder = ?`,
				ts(attemptStart.UTC().Add(s.ttl)), s.holder)
			cancel()
			if err != nil {
				if stopping() {
					return
				}
				s.renewalErrs.Add(1)
				lastErr = err
				if time.Since(lastRenewed) >= s.ttl {
					s.markLeaseLost(fmt.Errorf("%w: %w", ErrLeaseLost, err))
					return
				}
				continue
			}
			n, raErr := res.RowsAffected()
			if raErr != nil {
				if stopping() {
					return
				}
				s.renewalErrs.Add(1)
				lastErr = raErr
				if time.Since(lastRenewed) >= s.ttl {
					s.markLeaseLost(fmt.Errorf("%w: %w", ErrLeaseLost, raErr))
					return
				}
				continue
			}
			if n == 0 {
				if stopping() {
					return
				}
				s.markLeaseLost(ErrLeaseLost)
				return
			}
			lastErr = nil
			lastRenewed = attemptStart
			s.leaseMu.Lock()
			s.leaseUntil = attemptStart.Add(s.ttl)
			s.leaseMu.Unlock()
			deadline.Reset(max(time.Until(lastRenewed.Add(s.ttl)), 0))
		}
	}
}

func ts(t time.Time) string { return t.UTC().Format(tsLayout) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// tx runs fn in a write transaction. It refuses to start or commit if the
// writer lease has been lost or expired locally.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	if err := s.checkLease(); err != nil {
		return err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return s.writeErr(err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := s.checkLease(); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.writeErr(err)
	}
	return nil
}
