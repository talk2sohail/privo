//go:build acceptance

package acceptance

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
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

// Threat: multi-hop KEK rotations (A -> B -> C) must preserve every encrypted
// secret class (server env credentials, encrypted audit payloads, personal
// tokens) and keep pre-rotation audit blocks verifiable with ONLY Key C via
// transitive endorsement, without ever logging key material.
func TestMasterKeyRotationMultiHopAndAllSecretClasses(t *testing.T) {
	// Era A: start gateway on Key A, enable encrypted audit argument recording,
	// make an encrypted call, and wait for Era A block to seal.
	gA := startGateway(t)
	keyAFile := masterKeyFileOf(gA.env)
	gA.registerEcho("echo", nil, map[string]string{"ERA_A_SECRET": "secret-era-a"})
	gA.acceptPins("echo")
	gA.api(http.MethodPatch, "/api/v1/settings/audit", gA.owner, map[string]any{"record_arguments": true}, http.StatusOK)

	sA := gA.connect(gA.agent)
	gA.eventually("echo listed on gA", 5*time.Second, func() bool { return slices.Contains(toolNames(t, sA), "echo__echo") })
	if got := callEcho(t, sA, "recorded-arg-era-a"); got != "recorded-arg-era-a" {
		t.Fatalf("call era A: %q", got)
	}
	gA.eventually("era A audit sealed", 15*time.Second, func() bool {
		out := gA.api(http.MethodGet, "/api/v1/audit/integrity", gA.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 1 && rep["unsealed"].(float64) == 0
	})
	snapA := filepath.Join(t.TempDir(), "era-a.db")
	if out, err := gA.command("backup", "--to", snapA).CombinedOutput(); err != nil {
		t.Fatalf("backup A: %v\n%s", err, out)
	}

	// Era B: rotate A -> B via startup, make an Era B call, wait for seal.
	keyBFile := writeRandomMasterKey(t)
	gB := newGateway(t, "PRIVO_MASTER_KEY_FILE="+keyBFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+keyAFile)
	gB.owner, gB.agent = gA.owner, gA.agent
	if out, err := gB.command("restore", "--from", snapA).CombinedOutput(); err != nil {
		t.Fatalf("restore B: %v\n%s", err, out)
	}
	gB.start()
	gB.eventually("echo up on gB", 10*time.Second, func() bool { return gB.serverStatus("echo") == "up" })
	sB := gB.connect(gB.agent)
	if got := callEcho(t, sB, "recorded-arg-era-b"); got != "recorded-arg-era-b" {
		t.Fatalf("call era B: %q", got)
	}
	gB.eventually("era B audit sealed", 15*time.Second, func() bool {
		out := gB.api(http.MethodGet, "/api/v1/audit/integrity", gB.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 2 && rep["unsealed"].(float64) == 0
	})
	snapB := filepath.Join(t.TempDir(), "era-b.db")
	if out, err := gB.command("backup", "--to", snapB).CombinedOutput(); err != nil {
		t.Fatalf("backup B: %v\n%s", err, out)
	}

	// Era C: rotate B -> C via CLI, then start with ONLY Key C (both A and B retired!).
	keyCFile := writeRandomMasterKey(t)
	gRot := newGateway(t, "PRIVO_MASTER_KEY_FILE="+keyCFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+keyBFile)
	if out, err := gRot.command("restore", "--from", snapB).CombinedOutput(); err != nil {
		t.Fatalf("restore C: %v\n%s", err, out)
	}
	rotOut, err := gRot.command("key", "rotate").CombinedOutput()
	if err != nil {
		t.Fatalf("key rotate B->C: %v\n%s", err, rotOut)
	}

	gC := newGateway(t, "PRIVO_DATA_DIR="+gRot.dataDir, "PRIVO_MASTER_KEY_FILE="+keyCFile)
	gC.owner, gC.agent = gA.owner, gA.agent
	gC.start()
	gC.eventually("echo up on gC (only Key C)", 10*time.Second, func() bool { return gC.serverStatus("echo") == "up" })
	sC := gC.connect(gC.agent)
	if got := callEcho(t, sC, "recorded-arg-era-c"); got != "recorded-arg-era-c" {
		t.Fatalf("call era C: %q", got)
	}

	// Verify encrypted Era A and Era B audit payloads still decrypt cleanly under Key C only.
	gC.eventually("era C audit sealed", 15*time.Second, func() bool {
		out := gC.api(http.MethodGet, "/api/v1/audit/integrity", gC.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 3 && rep["unsealed"].(float64) == 0
	})
	eventsJSON, _ := json.Marshal(callEvents(gC))
	for _, want := range []string{"recorded-arg-era-a", "recorded-arg-era-b", "recorded-arg-era-c"} {
		if !strings.Contains(string(eventsJSON), want) {
			t.Fatalf("encrypted audit payload %q missing after A->B->C rotation: %s", want, eventsJSON)
		}
	}

	// Verify `privo audit verify` passes with ONLY Key C and recognizes all 3 signing eras.
	verifyOut, err := gC.command("audit", "verify").CombinedOutput()
	if err != nil || !strings.Contains(string(verifyOut), `"ok": true`) {
		t.Fatalf("audit verify with ONLY Key C failed: %v\n%s", err, verifyOut)
	}

	// Secret hygiene: neither key file's base64 contents may appear in any process logs or CLI output.
	for _, kf := range []string{keyAFile, keyBFile, keyCFile} {
		raw, err := os.ReadFile(kf)
		if err != nil {
			t.Fatal(err)
		}
		sec := strings.TrimSpace(string(raw))
		for label, text := range map[string]string{
			"gB.logs":   gB.logs.String(),
			"gC.logs":   gC.logs.String(),
			"rotOut":    string(rotOut),
			"verifyOut": string(verifyOut),
		} {
			if strings.Contains(text, sec) {
				t.Fatalf("%s leaked master key material from %s", label, kf)
			}
		}
	}
}

// Threat: concurrent online rotation via `privo key rotate` while `privo serve`
// is handling live /mcp traffic must not hit SQLITE_BUSY or fail in-flight calls.
func TestMasterKeyRotationOnlineConcurrentWithLiveTraffic(t *testing.T) {
	g := startGateway(t)
	oldKeyFile := masterKeyFileOf(g.env)
	g.registerEcho("echo", nil, map[string]string{"LIVE_SECRET": "live-val"})
	g.acceptPins("echo")

	newKeyFile := writeRandomMasterKey(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	stopTraffic := make(chan struct{})

	// 4 concurrent MCP callers continuously calling echo__echo.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := g.connect(g.agent)
			for {
				select {
				case <-stopTraffic:
					return
				default:
					if got := callEcho(t, s, "ping"); got != "ping" {
						errs <- os.ErrInvalid
						return
					}
				}
			}
		}()
	}

	// Plain `privo key rotate` MUST refuse while `privo serve` holds the writer lease (R-01).
	rotCmd := newGateway(t, "PRIVO_DATA_DIR="+g.dataDir, "PRIVO_MASTER_KEY_FILE="+newKeyFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+oldKeyFile)
	if refuseOut, refuseErr := rotCmd.command("key", "rotate").CombinedOutput(); refuseErr == nil || !strings.Contains(string(refuseOut), "--online") {
		close(stopTraffic)
		wg.Wait()
		t.Fatalf("expected `privo key rotate` without --online to refuse live lease: err=%v out=%s", refuseErr, refuseOut)
	}

	// Explicit `--online` rotates cleanly while serving live traffic and emits the cache-expiry warning.
	out, err := rotCmd.command("key", "rotate", "--online").CombinedOutput()
	close(stopTraffic)
	wg.Wait()
	close(errs)

	if err != nil || !strings.Contains(string(out), `"rewrapped": 1`) || !strings.Contains(string(out), "5-minute DEK cache") {
		t.Fatalf("online `privo key rotate --online` failed while serving traffic: %v\n%s", err, out)
	}
	for e := range errs {
		t.Fatalf("live /mcp traffic failed during online key rotation: %v", e)
	}

	// Backup live DB and boot a fresh instance with ONLY newKeyFile.
	snap := filepath.Join(t.TempDir(), "online-rotated.db")
	if bOut, err := g.command("backup", "--to", snap).CombinedOutput(); err != nil {
		t.Fatalf("backup after online rotate: %v\n%s", err, bOut)
	}
	gNew := newGateway(t, "PRIVO_MASTER_KEY_FILE="+newKeyFile)
	gNew.owner, gNew.agent = g.owner, g.agent
	if rOut, err := gNew.command("restore", "--from", snap).CombinedOutput(); err != nil {
		t.Fatalf("restore: %v\n%s", err, rOut)
	}
	gNew.start()
	gNew.eventually("echo up after online rotation", 10*time.Second, func() bool { return gNew.serverStatus("echo") == "up" })
}

// Threat: wrong key, DB-write-only rollback of org_keys.wrapped_dek to old
// ciphertext, or tampering with audit_keys endorsements must all fail closed.
func TestMasterKeyRotationRollbackAndTamperFailClosed(t *testing.T) {
	g1 := startGateway(t)
	oldKeyFile := masterKeyFileOf(g1.env)
	g1.registerEcho("echo", nil, map[string]string{"ROLLBACK_SECRET": "val"})
	g1.acceptPins("echo")
	g1.eventually("era 1 sealed", 15*time.Second, func() bool {
		out := g1.api(http.MethodGet, "/api/v1/audit/integrity", g1.owner, nil, http.StatusOK)
		rep, _ := out["report"].(map[string]any)
		return rep["ok"] == true && rep["blocks"].(float64) >= 1
	})

	snapBefore := filepath.Join(t.TempDir(), "before.db")
	if out, err := g1.command("backup", "--to", snapBefore).CombinedOutput(); err != nil {
		t.Fatalf("backup before: %v\n%s", err, out)
	}
	// Capture the pre-rotation wrapped_dek blob from snapBefore.
	oldDB, err := sql.Open("sqlite", snapBefore)
	if err != nil {
		t.Fatal(err)
	}
	var oldWrapped []byte
	if err := oldDB.QueryRow(`SELECT wrapped_dek FROM org_keys WHERE version = 1`).Scan(&oldWrapped); err != nil {
		t.Fatal(err)
	}
	_ = oldDB.Close()

	// Rotate to Key B via CLI in an isolated dataDir.
	newKeyFile := writeRandomMasterKey(t)
	gRot := newGateway(t, "PRIVO_MASTER_KEY_FILE="+newKeyFile, "PRIVO_MASTER_KEY_PREVIOUS_FILE="+oldKeyFile)
	if out, err := gRot.command("restore", "--from", snapBefore).CombinedOutput(); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	if out, err := gRot.command("key", "rotate").CombinedOutput(); err != nil {
		t.Fatalf("key rotate: %v\n%s", err, out)
	}

	// 1. Starting with an unrelated wrong key fails closed immediately.
	wrongKeyFile := writeRandomMasterKey(t)
	gWrong := newGateway(t, "PRIVO_DATA_DIR="+gRot.dataDir, "PRIVO_MASTER_KEY_FILE="+wrongKeyFile)
	if out, err := gWrong.command("serve").CombinedOutput(); err == nil {
		t.Fatalf("expected serve to fail closed with wrong master key, got exit 0:\n%s", out)
	}

	// 2. DB-write-only attacker deletes the audit_keys endorsement row -> audit verify fails closed.
	dbPath := filepath.Join(gRot.dataDir, "privo.db")
	tamperDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tamperDB.Exec(`DELETE FROM audit_keys`); err != nil {
		t.Fatal(err)
	}
	_ = tamperDB.Close()

	gVerify := newGateway(t, "PRIVO_DATA_DIR="+gRot.dataDir, "PRIVO_MASTER_KEY_FILE="+newKeyFile)
	if out, err := gVerify.command("audit", "verify").CombinedOutput(); err == nil || strings.Contains(string(out), `"ok": true`) {
		t.Fatalf("expected audit verify to fail after deleting audit_keys endorsement: err=%v out=%s", err, out)
	}

	// 3. DB-write-only attacker rolls back org_keys.wrapped_dek to the old Key A blob -> serve with ONLY Key B fails closed.
	rollbackDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackDB.Exec(`UPDATE org_keys SET wrapped_dek = ? WHERE version = 1`, oldWrapped); err != nil {
		t.Fatal(err)
	}
	_ = rollbackDB.Close()

	gRollback := newGateway(t, "PRIVO_DATA_DIR="+gRot.dataDir, "PRIVO_MASTER_KEY_FILE="+newKeyFile)
	if out, err := gRollback.command("serve").CombinedOutput(); err == nil {
		t.Fatalf("expected serve with ONLY Key B to fail closed after wrapped_dek rollback:\n%s", out)
	}
}
