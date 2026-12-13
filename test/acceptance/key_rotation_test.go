//go:build acceptance

package acceptance

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeRandomMasterKey(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(raw)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Boundary 6 (ADR 0003, ADR 0028): rotating the master key re-wraps org DEKs
// under the new key and endorses the retiring audit signing key, so removing
// PRIVO_MASTER_KEY_PREVIOUS_FILE never locks out the gateway or breaks audit
// verification.
func TestMasterKeyRotationSurvivesRetiringPreviousKey(t *testing.T) {
	// 1. Start gateway on Key A with encrypted upstream credentials and sealed audit.
	g1 := startGateway(t)
	oldKeyFile := masterKeyFileOf(g1.env)
	g1.registerEcho("echo", nil, map[string]string{"ROTATED_SECRET": "secret-before-rotation"})
	g1.acceptPins("echo")
	s1 := g1.connect(g1.agent)
	g1.eventually("echo listed on g1", 5*time.Second, func() bool { return slices.Contains(toolNames(t, s1), "echo__echo") })
	if got := callEcho(t, s1, "before-rotate"); got != "before-rotate" {
		t.Fatalf("call before rotate: %q", got)
	}
	g1.eventually("pre-rotation audit sealed", 15*time.Second, func() bool {
		out := g1.api(http.MethodGet, "/api/v1/audit/integrity", g1.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 1 && rep["unsealed"].(float64) == 0
	})

	snap1 := filepath.Join(t.TempDir(), "before-rotate.db")
	if out, err := g1.command("backup", "--to", snap1).CombinedOutput(); err != nil {
		t.Fatalf("backup g1: %v\n%s", err, out)
	}

	// 2. Rotate: restore into g2 with Key B + Previous=Key A and start `serve`.
	// Startup must automatically re-wrap org_keys under Key B and endorse Key A.
	newKeyFile := writeRandomMasterKey(t)
	g2 := newGateway(t, "PRIVO_MASTER_KEY_FILE="+newKeyFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+oldKeyFile)
	g2.owner, g2.agent = g1.owner, g1.agent
	if out, err := g2.command("restore", "--from", snap1).CombinedOutput(); err != nil {
		t.Fatalf("restore g2: %v\n%s", err, out)
	}
	g2.start()
	g2.eventually("echo up during rotation", 10*time.Second, func() bool { return g2.serverStatus("echo") == "up" })
	wantAdmin(g2, "key.rewrap:v1")

	snap2 := filepath.Join(t.TempDir(), "after-rotate.db")
	if out, err := g2.command("backup", "--to", snap2).CombinedOutput(); err != nil {
		t.Fatalf("backup g2: %v\n%s", err, out)
	}

	// 3. Retire Key A completely: start g3 with ONLY Key B (no PREVIOUS key).
	g3 := newGateway(t, "PRIVO_MASTER_KEY_FILE="+newKeyFile)
	g3.owner, g3.agent = g1.owner, g1.agent
	if out, err := g3.command("restore", "--from", snap2).CombinedOutput(); err != nil {
		t.Fatalf("restore g3: %v\n%s", err, out)
	}
	g3.start()
	g3.eventually("echo up after retiring previous key", 10*time.Second, func() bool { return g3.serverStatus("echo") == "up" })

	s3 := g3.connect(g3.agent)
	g3.eventually("echo listed on g3", 5*time.Second, func() bool { return slices.Contains(toolNames(t, s3), "echo__echo") })
	if got := callEcho(t, s3, "after-retire"); got != "after-retire" {
		t.Fatalf("call after retiring old key: %q", got)
	}
	g3.eventually("post-rotation audit sealed and verified with only new key", 15*time.Second, func() bool {
		out := g3.api(http.MethodGet, "/api/v1/audit/integrity", g3.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 2 && rep["unsealed"].(float64) == 0
	})
	if out, err := g3.command("audit", "verify").CombinedOutput(); err != nil || !strings.Contains(string(out), `"ok": true`) {
		t.Fatalf("privo audit verify with only new key: %v\n%s", err, out)
	}
}

func TestKeyRotateCLICommand(t *testing.T) {
	g1 := startGateway(t)
	oldKeyFile := masterKeyFileOf(g1.env)
	g1.registerEcho("echo", nil, map[string]string{"CLI_ROTATE_SECRET": "v1"})
	g1.acceptPins("echo")
	snap := filepath.Join(t.TempDir(), "cli-rotate.db")
	if out, err := g1.command("backup", "--to", snap).CombinedOutput(); err != nil {
		t.Fatalf("backup: %v\n%s", err, out)
	}

	newKeyFile := writeRandomMasterKey(t)
	g2 := newGateway(t, "PRIVO_MASTER_KEY_FILE="+newKeyFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+oldKeyFile)
	if out, err := g2.command("restore", "--from", snap).CombinedOutput(); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	out, err := g2.command("key", "rotate").CombinedOutput()
	if err != nil || !strings.Contains(string(out), `"rewrapped": 1`) || !strings.Contains(string(out), `"audit_key_endorsed": true`) {
		t.Fatalf("privo key rotate: %v\n%s", err, out)
	}

	// Start with ONLY newKeyFile (no PRIVO_MASTER_KEY_PREVIOUS_FILE) — must succeed.
	g3 := newGateway(t, "PRIVO_DATA_DIR="+g2.dataDir, "PRIVO_MASTER_KEY_FILE="+newKeyFile)
	g3.owner, g3.agent = g1.owner, g1.agent
	g3.start()
	g3.eventually("echo up after CLI key rotate", 10*time.Second, func() bool { return g3.serverStatus("echo") == "up" })
}
