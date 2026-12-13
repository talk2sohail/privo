package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"privo.club/privo/internal/audit"
	"privo.club/privo/internal/keyring"
	"privo.club/privo/internal/store"
	"privo.club/privo/internal/vault"
)

func writeKeyFile(t *testing.T, dir, name string, key []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeyRotateCommandRewrapsDEKAndEndorsesAuditKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	oldFile := writeKeyFile(t, dir, "old.key", oldKEK)
	newFile := writeKeyFile(t, dir, "new.key", newKEK)

	// Initialize DB, org DEK, and a sealed audit block under oldKEK.
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	if err != nil {
		t.Fatal(err)
	}
	kr := keyring.New(st, vault.StaticKeyProvider(oldKEK, nil))
	if err := kr.EnsureOrgKey(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	v1, dek1, err := kr.Current(ctx, org.ID)
	if err != nil || v1 != 1 {
		t.Fatalf("initial DEK: v=%d err=%v", v1, err)
	}
	if err := st.InsertAudit(ctx, org.ID, store.AuditEvent{
		ID: "e1", CallID: "c1", Phase: "admin", Actor: "cli", ActorID: "cli", Action: "init", Decision: "allow", Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	sealerOld := &audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(oldKEK, nil), Org: org.ID}
	if n, err := sealerOld.SealOnce(ctx); err != nil || n != 1 {
		t.Fatalf("SealOnce: n=%d err=%v", n, err)
	}
	_ = st.Close()

	// Run `privo key rotate` with new key + previous=old key.
	getenv := func(k string) string {
		switch k {
		case "PRIVO_DATA_DIR":
			return dataDir
		case "PRIVO_MASTER_KEY_FILE":
			return newFile
		case "PRIVO_MASTER_KEY_PREVIOUS_FILE":
			return oldFile
		}
		return ""
	}
	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, getenv); code != 0 {
		t.Fatalf("key rotate exit %d: %s", code, errb.String())
	}
	var report struct {
		Rewrapped        int  `json:"rewrapped"`
		AlreadyCurrent   int  `json:"already_current"`
		AuditKeyEndorsed bool `json:"audit_key_endorsed"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("decode output %q: %v", out.String(), err)
	}
	if report.Rewrapped != 1 || report.AlreadyCurrent != 0 || !report.AuditKeyEndorsed {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Verify with ONLY newKEK (oldKEK completely retired!): DEK opens identically AND `audit verify` passes.
	st2, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	gotDEK, err := keyring.New(st2, vault.StaticKeyProvider(newKEK, nil)).DEK(ctx, org.ID, 1)
	if err != nil || !bytes.Equal(gotDEK, dek1) {
		t.Fatalf("DEK with new key only: match=%v err=%v", bytes.Equal(gotDEK, dek1), err)
	}
	_ = st2.Close()

	getenvNewOnly := func(k string) string {
		switch k {
		case "PRIVO_DATA_DIR":
			return dataDir
		case "PRIVO_MASTER_KEY_FILE":
			return newFile
		}
		return ""
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"audit", "verify"}, &out, &errb, getenvNewOnly); code != 0 {
		t.Fatalf("audit verify with ONLY new key failed (exit %d): stdout=%s stderr=%s", code, out.String(), errb.String())
	}

	// Bad subcommand exits 2 with usage.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "nope"}, &out, &errb, getenvNewOnly); code != 2 || !strings.Contains(errb.String(), "usage: privo key rotate") {
		t.Fatalf("bad subcommand: code=%d stderr=%q", code, errb.String())
	}
}

func TestKeyRotateFailsClosedOnMissingDBAndIdenticalKeys(t *testing.T) {
	dir := t.TempDir()
	emptyDataDir := filepath.Join(dir, "empty-data")
	k1, _ := vault.NewKey()
	k2, _ := vault.NewKey()
	f1 := writeKeyFile(t, dir, "k1.key", k1)
	f2 := writeKeyFile(t, dir, "k2.key", k2)

	// 1. Missing database must fail closed and must NOT create privo.db.
	var out, errb bytes.Buffer
	code := run([]string{"key", "rotate"}, &out, &errb, func(k string) string {
		switch k {
		case "PRIVO_DATA_DIR":
			return emptyDataDir
		case "PRIVO_MASTER_KEY_FILE":
			return f2
		case "PRIVO_MASTER_KEY_PREVIOUS_FILE":
			return f1
		}
		return ""
	})
	if code != 1 || !strings.Contains(errb.String(), "database not found") {
		t.Fatalf("missing DB: code=%d stderr=%q", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(emptyDataDir, "privo.db")); !os.IsNotExist(err) {
		t.Fatalf("privo key rotate created a database in an empty directory: err=%v", err)
	}

	// 2. Identical current and previous keys must fail closed with exit 2.
	out.Reset()
	errb.Reset()
	code = run([]string{"key", "rotate"}, &out, &errb, func(k string) string {
		switch k {
		case "PRIVO_DATA_DIR":
			return emptyDataDir
		case "PRIVO_MASTER_KEY_FILE":
			return f1
		case "PRIVO_MASTER_KEY_PREVIOUS_FILE":
			return f1
		}
		return ""
	})
	if code != 2 || !strings.Contains(errb.String(), "same key") {
		t.Fatalf("identical keys: code=%d stderr=%q", code, errb.String())
	}
}

func TestKeyRotateMultiHopEndorsementAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	keyC, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)
	fileC := writeKeyFile(t, dir, "c.key", keyC)

	// Era A: create DB, org DEK, sealed block 1 under Key A.
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.New(st, vault.StaticKeyProvider(keyA, nil)).EnsureOrgKey(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	_, dekOrig, err := keyring.New(st, vault.StaticKeyProvider(keyA, nil)).Current(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAudit(ctx, org.ID, store.AuditEvent{
		ID: "eA", CallID: "cA", Time: time.Now(), Phase: "admin", Actor: "cli", ActorID: "cli", Action: "era.a", Decision: "allow", Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(keyA, nil), Org: org.ID}).SealOnce(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Rotate A -> B, then seal Era B block under Key B only.
	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileB,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileA,
	})); code != 0 {
		t.Fatalf("rotate A->B exit %d: %s", code, errb.String())
	}
	st, err = store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAudit(ctx, org.ID, store.AuditEvent{
		ID: "eB", CallID: "cB", Time: time.Now(), Phase: "admin", Actor: "cli", ActorID: "cli", Action: "era.b", Decision: "allow", Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(keyB, nil), Org: org.ID}).SealOnce(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Rotate B -> C, then seal Era C block under Key C only.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileC,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileB,
	})); code != 0 {
		t.Fatalf("rotate B->C exit %d: %s", code, errb.String())
	}
	st, err = store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAudit(ctx, org.ID, store.AuditEvent{
		ID: "eC", CallID: "cC", Time: time.Now(), Phase: "admin", Actor: "cli", ActorID: "cli", Action: "era.c", Decision: "allow", Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(keyC, nil), Org: org.ID}).SealOnce(ctx); err != nil {
		t.Fatal(err)
	}
	gotDEK, err := keyring.New(st, vault.StaticKeyProvider(keyC, nil)).DEK(ctx, org.ID, 1)
	if err != nil || !bytes.Equal(gotDEK, dekOrig) {
		t.Fatalf("DEK after A->B->C with only Key C: match=%v err=%v", bytes.Equal(gotDEK, dekOrig), err)
	}
	_ = st.Close()

	// With ONLY Key C (both A and B retired), transitive endorsement verifies all 3 eras.
	onlyC := envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileC,
	})
	out.Reset()
	errb.Reset()
	if code := run([]string{"audit", "verify"}, &out, &errb, onlyC); code != 0 {
		t.Fatalf("audit verify with only Key C failed (exit %d): stdout=%s stderr=%s", code, out.String(), errb.String())
	}
	var rep audit.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.OK || rep.Blocks < 3 || len(rep.Keys) != 3 {
		t.Fatalf("unexpected multi-hop report: %+v (err=%v)", rep, err)
	}

	// Threat: DB-write attacker tampers with the endorsement signature for Key A.
	// audit verify MUST fail closed.
	rawDB, err := sql.Open("sqlite", filepath.Join(dataDir, "privo.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`UPDATE audit_keys SET signature = 'AAAA'`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	out.Reset()
	errb.Reset()
	if code := run([]string{"audit", "verify"}, &out, &errb, onlyC); code == 0 {
		t.Fatalf("expected audit verify to fail after endorsement signature tamper, got exit 0: %s", out.String())
	}
}

func TestKeyRotateCrashRecoveryAndSecretHygiene(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	wrongKey, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)
	fileWrong := writeKeyFile(t, dir, "wrong.key", wrongKey)

	// Initialize DB with two orgs so we verify multi-org rotation too.
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org1, _ := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	org2, _ := st.EnsureOrg(ctx, "second", "Second")
	krA := keyring.New(st, vault.StaticKeyProvider(keyA, nil))
	_ = krA.EnsureOrgKey(ctx, org1.ID)
	_ = krA.EnsureOrgKey(ctx, org2.ID)
	_, dek1, _ := krA.Current(ctx, org1.ID)
	_ = st.InsertAudit(ctx, org1.ID, store.AuditEvent{
		ID: "e1", CallID: "c1", Time: time.Now(), Phase: "admin", Actor: "cli", ActorID: "cli", Action: "init", Decision: "allow", Outcome: "ok",
	})
	_, _ = (&audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(keyA, nil), Org: org1.ID}).SealOnce(ctx)

	// Simulate crash: org1 DEK was rewrapped under keyB, but org2 was NOT rewrapped
	// and sealer.Endorse never ran!
	if _, err := keyring.New(st, vault.StaticKeyProvider(keyB, keyA)).RewrapLocal(ctx, org1.ID, "system", "system", "serve"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	secrets := []string{}
	for _, k := range [][]byte{keyA, keyB, wrongKey, dek1} {
		secrets = append(secrets, base64.StdEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k), hex.EncodeToString(k))
	}
	assertNoLeak := func(label, s string) {
		t.Helper()
		for _, sec := range secrets {
			if strings.Contains(s, sec) {
				t.Fatalf("%s leaked secret material: %q", label, s)
			}
		}
	}

	// Failure path (wrong previous key) fails closed and leaks no secrets.
	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileB,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileWrong,
	})); code != 1 {
		t.Fatalf("wrong previous key: code=%d stderr=%q", code, errb.String())
	}
	assertNoLeak("wrong-key stdout", out.String())
	assertNoLeak("wrong-key stderr", errb.String())

	// Recovery path: re-running `privo key rotate` finishes org2 AND endorses Key A for both orgs.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileB,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileA,
	})); code != 0 {
		t.Fatalf("recovery rotate exit %d: %s", code, errb.String())
	}
	assertNoLeak("recovery stdout", out.String())
	assertNoLeak("recovery stderr", errb.String())
	var report struct {
		Orgs             int  `json:"orgs"`
		Rewrapped        int  `json:"rewrapped"`
		AlreadyCurrent   int  `json:"already_current"`
		AuditKeyEndorsed bool `json:"audit_key_endorsed"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Orgs != 2 || report.Rewrapped != 1 || report.AlreadyCurrent != 1 || !report.AuditKeyEndorsed {
		t.Fatalf("unexpected recovery report: %+v", report)
	}

	// After retiring Key A, audit verify succeeds for org1 and org2 DEK opens under Key B alone.
	out.Reset()
	errb.Reset()
	if code := run([]string{"audit", "verify"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileB,
	})); code != 0 {
		t.Fatalf("audit verify after crash recovery failed: %s %s", out.String(), errb.String())
	}
	st2, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	if _, err := keyring.New(st2, vault.StaticKeyProvider(keyB, nil)).DEK(ctx, org2.ID, 1); err != nil {
		t.Fatalf("org2 DEK failed after recovery: %v", err)
	}
}

// R-01: `privo key rotate` refuses to run while another privo process holds the
// writer lease unless --online is passed, and warns about the 5-minute DEK cache.
func TestKeyRotateRefusesLiveLeaseWithoutOnlineFlag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)

	// Hold the writer lease open (simulating a running `privo serve`).
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	org, err := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.New(st, vault.StaticKeyProvider(keyA, nil)).EnsureOrgKey(ctx, org.ID); err != nil {
		t.Fatal(err)
	}

	env := envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileB,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileA,
	})
	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, env); code != 1 || !strings.Contains(errb.String(), "--online") {
		t.Fatalf("expected lease refusal without --online: code=%d stderr=%q", code, errb.String())
	}

	// Explicit --online succeeds and prints the cache-expiry warning.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate", "--online"}, &out, &errb, env); code != 0 {
		t.Fatalf("--online rotate failed: code=%d stderr=%q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "5-minute DEK cache") {
		t.Fatalf("expected cache-expiry warning on stderr, got %q", errb.String())
	}
}

// R-02: Swapped or mistaken CURRENT/PREVIOUS keys must NOT pollute audit_keys
// with an unused trust anchor and must warn the operator.
func TestKeyRotateSwappedOrUnusedPreviousDoesNotPolluteAuditKeys(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)

	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org, _ := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	_ = keyring.New(st, vault.StaticKeyProvider(keyA, nil)).EnsureOrgKey(ctx, org.ID)
	_ = st.Close()

	// Swapped: CURRENT=keyA (already wrapping DEK), PREVIOUS=keyB (never used).
	var out, errb bytes.Buffer
	code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileA,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileB,
	}))
	if code != 0 {
		t.Fatalf("swapped keys exit %d: %s", code, errb.String())
	}
	var rep rotationSummary
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Rewrapped != 0 || rep.AlreadyCurrent != 1 || rep.AuditKeyEndorsed {
		t.Fatalf("expected no rewrap and no endorsement on swapped keys, got %+v", rep)
	}
	if !strings.Contains(errb.String(), "swapped") {
		t.Fatalf("expected swapped-key warning on stderr, got %q", errb.String())
	}

	// Verify audit_keys is completely empty (unused keyB was NOT endorsed).
	st2, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	endorsements, err := st2.AuditKeyEndorsements(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(endorsements) != 0 {
		t.Fatalf("unused key polluted audit_keys: %+v", endorsements)
	}
}

// R-06: Re-running `privo key rotate` with genuine keys repairs a corrupted
// audit_keys endorsement row (UPSERT instead of DO NOTHING).
func TestKeyRotateRepairsCorruptedEndorsementOnRerun(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)

	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org, _ := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	_ = keyring.New(st, vault.StaticKeyProvider(keyA, nil)).EnsureOrgKey(ctx, org.ID)
	_ = st.InsertAudit(ctx, org.ID, store.AuditEvent{
		ID: "e1", CallID: "c1", Time: time.Now(), Phase: "admin", Actor: "cli", ActorID: "cli", Action: "init", Decision: "allow", Outcome: "ok",
	})
	_, _ = (&audit.Sealer{Store: st, Keys: vault.StaticKeyProvider(keyA, nil), Org: org.ID}).SealOnce(ctx)
	_ = st.Close()

	rotEnv := envMap(map[string]string{
		"PRIVO_DATA_DIR":                 dataDir,
		"PRIVO_MASTER_KEY_FILE":          fileB,
		"PRIVO_MASTER_KEY_PREVIOUS_FILE": fileA,
	})
	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, rotEnv); code != 0 {
		t.Fatalf("first rotate: %d %s", code, errb.String())
	}

	// Corrupt the stored endorsement signature in SQLite.
	rawDB, err := sql.Open("sqlite", filepath.Join(dataDir, "privo.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`UPDATE audit_keys SET signature = 'corrupted'`); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	// Re-running `privo key rotate` must overwrite and repair the bad signature.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate"}, &out, &errb, rotEnv); code != 0 {
		t.Fatalf("repair rotate: %d %s", code, errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"audit", "verify"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileB,
	})); code != 0 {
		t.Fatalf("audit verify failed after endorsement repair: %s %s", out.String(), errb.String())
	}
}

// R-07 (M4 & unset PREVIOUS): empty migrated DB fails closed; unset PREVIOUS
// succeeds when keys are already current and fails closed when keys need old KEK.
func TestKeyRotateEmptyOrgDBAndUnsetPreviousPaths(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	keyA, _ := vault.NewKey()
	keyB, _ := vault.NewKey()
	fileA := writeKeyFile(t, dir, "a.key", keyA)
	fileB := writeKeyFile(t, dir, "b.key", keyB)

	// 1. Migrated DB with 0 orgs must fail closed (M4).
	st, err := store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	var out, errb bytes.Buffer
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileA,
	})); code != 1 || !strings.Contains(errb.String(), "no organisations") {
		t.Fatalf("empty org DB: code=%d stderr=%q", code, errb.String())
	}

	// 2. Add org + key under keyA; unset PREVIOUS with keyA reports already current.
	st, err = store.Open(ctx, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	org, _ := st.EnsureOrg(ctx, DefaultOrgSlug, "Default")
	_ = keyring.New(st, vault.StaticKeyProvider(keyA, nil)).EnsureOrgKey(ctx, org.ID)
	_ = st.Close()

	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileA,
	})); code != 0 || !strings.Contains(errb.String(), "already wrapped") {
		t.Fatalf("already current without PREVIOUS: code=%d stderr=%q", code, errb.String())
	}

	// 3. Unset PREVIOUS with keyB (wrong key) fails closed.
	out.Reset()
	errb.Reset()
	if code := run([]string{"key", "rotate"}, &out, &errb, envMap(map[string]string{
		"PRIVO_DATA_DIR":        dataDir,
		"PRIVO_MASTER_KEY_FILE": fileB,
	})); code != 1 {
		t.Fatalf("missing PREVIOUS with new key: code=%d stderr=%q", code, errb.String())
	}
}
