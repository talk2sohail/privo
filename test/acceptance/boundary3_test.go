//go:build acceptance

package acceptance

import (
	"context"
	"database/sql"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"
)

// TestInvalidPolicyDefaultFailsClosedEndToEnd verifies that if the org's
// policy.default setting in SQLite is corrupted to an unrecognized value, tool
// calls fail closed (denied) rather than failing open to allow.
func TestInvalidPolicyDefaultFailsClosedEndToEnd(t *testing.T) {
	g := startGateway(t)
	g.registerEcho("echo", nil, nil)
	g.acceptPins("echo")

	// Confirm the tool works before corruption.
	session := g.connect(g.agent)
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "echo__echo",
		Arguments: map[string]any{"text": "before"},
	})
	if err != nil {
		t.Fatalf("CallTool before corruption: %v", err)
	}
	if res.IsError {
		t.Fatalf("CallTool before corruption returned tool error: %+v", res.Content)
	}

	// Corrupt policy.default directly in SQLite.
	dbPath := filepath.Join(g.dataDir, "privo.db")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatalf("open privo.db: %v", err)
	}
	defer func() { _ = db.Close() }()

	var orgID string
	if err := db.QueryRowContext(context.Background(), `SELECT id FROM orgs LIMIT 1`).Scan(&orgID); err != nil {
		t.Fatalf("query org id: %v", err)
	}
	if _, err := db.ExecContext(context.Background(),
		`INSERT INTO settings (org_id, key, value) VALUES (?, 'policy.default', 'corrupted-value')
		 ON CONFLICT (org_id, key) DO UPDATE SET value = excluded.value`, orgID); err != nil {
		t.Fatalf("corrupt policy.default: %v", err)
	}

	// Calling the tool must now fail closed (denied).
	res, err = session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "echo__echo",
		Arguments: map[string]any{"text": "after"},
	})
	if err != nil {
		t.Fatalf("CallTool after corruption: %v", err)
	}
	if !res.IsError {
		t.Fatalf("CallTool with corrupted policy.default succeeded (fail-open!): %+v", res.Content)
	}
	var msg string
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			msg = tc.Text
		}
	}
	if !strings.Contains(msg, "Denied") {
		t.Fatalf("tool error = %q, want Denied", msg)
	}
}

// TestHealthcheckReadyzAndLiveFlag verifies the real privo healthcheck
// subcommand against a running gateway for /readyz (default), --live (/livez),
// and invalid arguments (exit 2).
func TestHealthcheckReadyzAndLiveFlag(t *testing.T) {
	g := startGateway(t)

	if out, err := g.command("healthcheck").CombinedOutput(); err != nil {
		t.Fatalf("privo healthcheck (default /readyz): %v: %s", err, out)
	}
	if out, err := g.command("healthcheck", "--live").CombinedOutput(); err != nil {
		t.Fatalf("privo healthcheck --live: %v: %s", err, out)
	}
	out, err := g.command("healthcheck", "--bogus").CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("privo healthcheck --bogus: err=%v out=%q, want exit 2", err, out)
	}
}
