//go:build acceptance

package acceptance

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// TestLeaseLostDrainsAndExitsNonZero verifies that if another process takes
// ownership of the SQLite writer lease while privo serve is running, the
// evicted process detects lease loss on its next heartbeat, drains and exits
// non-zero, does not delete the new holder's lease row, and can restart cleanly
// once the lease is released.
func TestLeaseLostDrainsAndExitsNonZero(t *testing.T) {
	// Enable the OAuth server so authServer.Prune runs inside siteWG and is
	// exercised during lease-loss drain and clean shutdown before st.Close().
	g := startGateway(t,
		"PRIVO_GITHUB_CLIENT_ID=test-client-id",
		"PRIVO_GITHUB_CLIENT_SECRET=test-client-secret",
		"PRIVO_OAUTH_SERVER=true",
	)

	// Confirm the running gateway is healthy before lease theft.
	if code, _ := g.raw(http.MethodGet, "/readyz", "", nil); code != http.StatusOK {
		t.Fatalf("GET /readyz = %d, want 200", code)
	}

	// Simulate another node taking over the writer lease after a stall/partition.
	dbPath := filepath.Join(g.dataDir, "privo.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatalf("open privo.db: %v", err)
	}
	defer func() { _ = db.Close() }()

	const newHolder = "takeover-node-holder"
	future := time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000000000Z")
	if _, err := db.ExecContext(context.Background(),
		`UPDATE leases SET holder = ?, expires_at = ? WHERE name = 'writer'`,
		newHolder, future); err != nil {
		t.Fatalf("replace writer lease: %v", err)
	}

	// Detach g.cmd before waiting so t.Cleanup(g.stop) does not wait twice.
	cmd := g.cmd
	g.cmd = nil
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case waitErr := <-done:
		if waitErr == nil {
			t.Fatalf("gateway exited 0 after losing writer lease, want non-zero exit\nlogs:\n%s", g.logs.String())
		}
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() == 0 {
			t.Fatalf("gateway wait error = %v, want non-zero ExitError", waitErr)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("gateway did not exit within 15s after losing writer lease\nlogs:\n%s", g.logs.String())
	}

	if !strings.Contains(g.logs.String(), "authorization server on") {
		t.Fatalf("logs missing authorization server startup (authServer.Prune was not active):\n%s", g.logs.String())
	}
	if !strings.Contains(g.logs.String(), "database writer lease lost") {
		t.Fatalf("logs missing lease-loss message:\n%s", g.logs.String())
	}

	// The evicted gateway must NOT have deleted the new holder's lease row.
	var holder string
	if err := db.QueryRowContext(context.Background(), `SELECT holder FROM leases WHERE name = 'writer'`).Scan(&holder); err != nil {
		t.Fatalf("new holder lease row missing after evicted gateway exit: %v", err)
	}
	if holder != newHolder {
		t.Fatalf("lease holder = %q, want %q", holder, newHolder)
	}

	// Release the simulated takeover lease and verify the gateway restarts cleanly.
	if _, err := db.ExecContext(context.Background(), `DELETE FROM leases WHERE name = 'writer'`); err != nil {
		t.Fatalf("release simulated lease: %v", err)
	}
	g.start()
	if code, _ := g.raw(http.MethodGet, "/readyz", "", nil); code != http.StatusOK {
		t.Fatalf("GET /readyz after restart = %d, want 200", code)
	}
}
