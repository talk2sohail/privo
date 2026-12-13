package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
