package keyring

import (
	"bytes"
	"context"
	"testing"
	"time"

	"privo.club/privo/internal/store"
	"privo.club/privo/internal/vault"
)

func setup(t *testing.T) (*store.Store, store.OrgID) {
	t.Helper()
	s, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	org, err := s.EnsureOrg(context.Background(), "default", "Default")
	if err != nil {
		t.Fatal(err)
	}
	return s, org.ID
}

func TestEnsureAndUnwrap(t *testing.T) {
	ctx := context.Background()
	kek, _ := vault.NewKey()
	s, org := setup(t)
	kr := New(s, vault.StaticKeyProvider(kek, nil))
	if err := kr.EnsureOrgKey(ctx, org); err != nil {
		t.Fatal(err)
	}
	if err := kr.EnsureOrgKey(ctx, org); err != nil {
		t.Fatal("second EnsureOrgKey failed:", err)
	}
	v, dek, err := kr.Current(ctx, org)
	if err != nil || v != 1 || len(dek) != vault.KeySize {
		t.Fatalf("Current: v=%d len=%d err=%v", v, len(dek), err)
	}
	rec, _ := s.CurrentOrgKey(ctx, org)
	if rec.Provider != LocalProvider || bytes.Contains(rec.WrappedDEK, dek) {
		t.Fatal("stored key record is wrong or holds the plain DEK")
	}

	// A fresh keyring with the same KEK gets the same DEK.
	again, err := New(s, vault.StaticKeyProvider(kek, nil)).DEK(ctx, org, 1)
	if err != nil || !bytes.Equal(again, dek) {
		t.Fatalf("DEK mismatch: %v", err)
	}
	// Rotation: new KEK current, old KEK previous, still unwraps.
	newKEK, _ := vault.NewKey()
	rotated, err := New(s, vault.StaticKeyProvider(newKEK, kek)).DEK(ctx, org, 1)
	if err != nil || !bytes.Equal(rotated, dek) {
		t.Fatalf("unwrap during rotation: %v", err)
	}
	// Wrong KEK fails.
	if _, err := New(s, vault.StaticKeyProvider(newKEK, nil)).DEK(ctx, org, 1); err == nil {
		t.Fatal("wrong KEK unwrapped the DEK")
	}
}

func TestCacheExpires(t *testing.T) {
	ctx := context.Background()
	kek, _ := vault.NewKey()
	s, org := setup(t)
	kr := New(s, vault.StaticKeyProvider(kek, nil))
	_ = kr.EnsureOrgKey(ctx, org)
	now := time.Now()
	kr.now = func() time.Time { return now }
	if _, err := kr.DEK(ctx, org, 1); err != nil {
		t.Fatal(err)
	}
	if kr.cached(org, 1) == nil {
		t.Fatal("DEK not cached")
	}
	now = now.Add(DefaultCacheTTL + time.Second)
	if kr.cached(org, 1) != nil {
		t.Fatal("DEK cached past its lifetime")
	}
}

func TestRewrapLocalRotatesKEKAndRetiresPrevious(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	s, org := setup(t)

	// Create org DEK v1 and v2 under oldKEK, plus one non-local key row that must be skipped.
	krOld := New(s, vault.StaticKeyProvider(oldKEK, nil))
	if err := krOld.EnsureOrgKey(ctx, org); err != nil {
		t.Fatal(err)
	}
	v1, dek1, err := krOld.Current(ctx, org)
	if err != nil || v1 != 1 {
		t.Fatalf("v1=%d err=%v", v1, err)
	}
	dek2, _ := vault.NewKey()
	wrapped2, err := vault.WrapDEK(oldKEK, dek2, string(org), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 2, Provider: LocalProvider, KeyRef: "master", WrappedDEK: wrapped2}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 3, Provider: "aws-kms", KeyRef: "arn:aws:kms:us-east-1:123:key/abc", WrappedDEK: []byte("opaque")}); err != nil {
		t.Fatal(err)
	}

	// Rewrap with newKEK + previous=oldKEK.
	krRot := New(s, vault.StaticKeyProvider(newKEK, oldKEK))
	res, err := krRot.RewrapLocal(ctx, org, "cli", "cli", "cli")
	if err != nil {
		t.Fatalf("RewrapLocal: %v", err)
	}
	if res.Rewrapped != 2 || res.AlreadyCurrent != 0 || res.SkippedNonLocal != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Idempotent second call re-wraps nothing.
	res2, err := krRot.RewrapLocal(ctx, org, "cli", "cli", "cli")
	if err != nil {
		t.Fatalf("second RewrapLocal: %v", err)
	}
	if res2.Rewrapped != 0 || res2.AlreadyCurrent != 2 || res2.SkippedNonLocal != 1 {
		t.Fatalf("second result: %+v", res2)
	}

	// Retiring oldKEK completely: fresh keyring with ONLY newKEK unwraps both DEKs identically.
	krNewOnly := New(s, vault.StaticKeyProvider(newKEK, nil))
	got1, err := krNewOnly.DEK(ctx, org, 1)
	if err != nil || !bytes.Equal(got1, dek1) {
		t.Fatalf("DEK v1 after retiring old KEK: match=%v err=%v", bytes.Equal(got1, dek1), err)
	}
	got2, err := krNewOnly.DEK(ctx, org, 2)
	if err != nil || !bytes.Equal(got2, dek2) {
		t.Fatalf("DEK v2 after retiring old KEK: match=%v err=%v", bytes.Equal(got2, dek2), err)
	}

	// Old KEK alone can no longer unwrap the re-wrapped DEKs.
	if _, err := New(s, vault.StaticKeyProvider(oldKEK, nil)).DEK(ctx, org, 1); err == nil {
		t.Fatal("retired old KEK still unwrapped v1")
	}

	// Rewrap events were audited.
	evs, err := s.RecentAdminEvents(ctx, org, 10)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ev := range evs {
		seen[ev.Action] = true
	}
	if !seen["key.rewrap:v1"] || !seen["key.rewrap:v2"] {
		t.Fatalf("expected key.rewrap:v1 and v2 in audit, got %v", seen)
	}
}

func TestRewrapLocalFailsWithoutPreviousKey(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	wrongKEK, _ := vault.NewKey()
	s, org := setup(t)

	if err := New(s, vault.StaticKeyProvider(oldKEK, nil)).EnsureOrgKey(ctx, org); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s, vault.StaticKeyProvider(wrongKEK, nil)).RewrapLocal(ctx, org, "cli", "cli", "cli"); err == nil {
		t.Fatal("expected RewrapLocal to fail when current key cannot unwrap and previous is unset")
	}
}
