package keyring

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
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

func TestRewrapLocalCrossTenantIsolationAndSwapRejection(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	s, orgA := setup(t)
	orgBRec, err := s.EnsureOrg(ctx, "other-org", "Other Org")
	if err != nil {
		t.Fatal(err)
	}
	orgB := orgBRec.ID

	krOld := New(s, vault.StaticKeyProvider(oldKEK, nil))
	if err := krOld.EnsureOrgKey(ctx, orgA); err != nil {
		t.Fatal(err)
	}
	if err := krOld.EnsureOrgKey(ctx, orgB); err != nil {
		t.Fatal(err)
	}
	orgBBefore, err := s.CurrentOrgKey(ctx, orgB)
	if err != nil {
		t.Fatal(err)
	}

	// Rewrap only orgA; orgB's wrapped_dek must remain completely untouched.
	res, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).RewrapLocal(ctx, orgA, "cli", "cli", "cli")
	if err != nil || res.Rewrapped != 1 {
		t.Fatalf("RewrapLocal orgA: res=%+v err=%v", res, err)
	}
	orgBAfter, err := s.CurrentOrgKey(ctx, orgB)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orgBBefore.WrappedDEK, orgBAfter.WrappedDEK) {
		t.Fatal("rewrapping orgA modified orgB's wrapped_dek")
	}

	// Threat: DB-write attacker copies orgA's newly wrapped DEK into orgB.
	// AAD org binding must reject it during both unwrap and rewrap.
	orgARec, err := s.CurrentOrgKey(ctx, orgA)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateOrgKeyWrappedDEK(ctx, orgB, 1, orgBBefore.WrappedDEK, orgARec.WrappedDEK, store.AuditEvent{}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).DEK(ctx, orgB, 1); err == nil {
		t.Fatal("cross-org swapped wrapped_dek unwrapped")
	}
	if _, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).RewrapLocal(ctx, orgB, "cli", "cli", "cli"); err == nil {
		t.Fatal("RewrapLocal accepted cross-org swapped wrapped_dek")
	}
}

func TestRewrapLocalPartialStateAndSQLNonLocalGuard(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	s, org := setup(t)

	// Simulate partial crash recovery: v1 already wrapped under newKEK, v2 still under oldKEK,
	// v3 is a non-local KMS row.
	dek1, _ := vault.NewKey()
	dek2, _ := vault.NewKey()
	w1, _ := vault.WrapDEK(newKEK, dek1, string(org), 1)
	w2, _ := vault.WrapDEK(oldKEK, dek2, string(org), 2)
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 1, Provider: LocalProvider, KeyRef: "master", WrappedDEK: w1}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 2, Provider: LocalProvider, KeyRef: "master", WrappedDEK: w2}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 3, Provider: "aws-kms", KeyRef: "kms-arn", WrappedDEK: []byte("kms-blob")}); err != nil {
		t.Fatal(err)
	}

	// Defense-in-depth SQL guard: UpdateOrgKeyWrappedDEK must refuse non-local rows.
	if err := s.UpdateOrgKeyWrappedDEK(ctx, org, 3, []byte("kms-blob"), []byte("overwritten"), store.AuditEvent{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound updating non-local org_key row, got %v", err)
	}

	// Completing the interrupted rotation must leave v1 untouched, rewrap v2, and skip v3.
	res, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).RewrapLocal(ctx, org, "cli", "cli", "cli")
	if err != nil {
		t.Fatalf("partial recovery RewrapLocal: %v", err)
	}
	if res.AlreadyCurrent != 1 || res.Rewrapped != 1 || res.SkippedNonLocal != 1 {
		t.Fatalf("unexpected recovery result: %+v", res)
	}

	// Verify v1 ciphertext was not gratuitously rewritten, v2 opens with newKEK only, and v3 is intact.
	rec1, _ := s.OrgKeyVersion(ctx, org, 1)
	if !bytes.Equal(rec1.WrappedDEK, w1) {
		t.Fatal("already-current v1 wrapped_dek was unexpectedly rewritten")
	}
	got2, err := New(s, vault.StaticKeyProvider(newKEK, nil)).DEK(ctx, org, 2)
	if err != nil || !bytes.Equal(got2, dek2) {
		t.Fatalf("v2 after recovery: match=%v err=%v", bytes.Equal(got2, dek2), err)
	}
	rec3, _ := s.OrgKeyVersion(ctx, org, 3)
	if string(rec3.WrappedDEK) != "kms-blob" {
		t.Fatalf("non-local v3 modified: %q", rec3.WrappedDEK)
	}
}

func TestRewrapLocalConcurrentWithReadsUnderRace(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	s, org := setup(t)

	krInit := New(s, vault.StaticKeyProvider(oldKEK, nil))
	if err := krInit.EnsureOrgKey(ctx, org); err != nil {
		t.Fatal(err)
	}
	_, wantDEK, err := krInit.Current(ctx, org)
	if err != nil {
		t.Fatal(err)
	}

	kr := New(s, vault.StaticKeyProvider(newKEK, oldKEK))
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				got, err := kr.DEK(ctx, org, 1)
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(got, wantDEK) {
					errs <- errors.New("DEK mismatch during concurrent rewrap")
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := kr.RewrapLocal(ctx, org, "system", "system", "serve"); err != nil {
			errs <- err
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestRewrapLocalDoesNotLeakKeyMaterialInErrorsOrAudit(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	wrongKEK, _ := vault.NewKey()
	s, org := setup(t)

	krInit := New(s, vault.StaticKeyProvider(oldKEK, nil))
	if err := krInit.EnsureOrgKey(ctx, org); err != nil {
		t.Fatal(err)
	}
	_, dek, err := krInit.Current(ctx, org)
	if err != nil {
		t.Fatal(err)
	}

	secrets := make([]string, 0, 9)
	for _, k := range [][]byte{oldKEK, newKEK, wrongKEK, dek} {
		secrets = append(secrets, base64.StdEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k), hex.EncodeToString(k))
	}

	// Failure path must never leak key material in errors.
	_, err = New(s, vault.StaticKeyProvider(newKEK, wrongKEK)).RewrapLocal(ctx, org, "cli", "cli", "cli")
	if err == nil {
		t.Fatal("expected failure with wrong previous key")
	}
	for _, sec := range secrets {
		if strings.Contains(err.Error(), sec) {
			t.Fatalf("error leaked key material: %q", err.Error())
		}
	}

	// Success path must never leak key material in audit rows.
	if _, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).RewrapLocal(ctx, org, "cli", "cli", "cli"); err != nil {
		t.Fatal(err)
	}
	evs, err := s.RecentAdminEvents(ctx, org, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		blob := ev.Action + " " + ev.Actor + " " + ev.Outcome + " " + string(ev.Payload)
		for _, sec := range secrets {
			if strings.Contains(blob, sec) {
				t.Fatalf("audit event leaked key material: %+v", ev)
			}
		}
	}
}

// R-05: UpdateOrgKeyWrappedDEK enforces compare-and-swap on the previous ciphertext,
// and RewrapLocal validates all local key versions in memory before modifying any row.
func TestRewrapLocalCASConflictAndAllOrNothingValidation(t *testing.T) {
	ctx := context.Background()
	oldKEK, _ := vault.NewKey()
	newKEK, _ := vault.NewKey()
	s, org := setup(t)

	dek1, _ := vault.NewKey()
	w1, _ := vault.WrapDEK(oldKEK, dek1, string(org), 1)
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 1, Provider: LocalProvider, KeyRef: "master", WrappedDEK: w1}); err != nil {
		t.Fatal(err)
	}
	// Corrupted v2 cannot unwrap under either key.
	if err := s.InsertOrgKey(ctx, org, store.OrgKey{Version: 2, Provider: LocalProvider, KeyRef: "master", WrappedDEK: []byte("corrupted")}); err != nil {
		t.Fatal(err)
	}

	// CAS conflict when expectedOldWrapped does not match current row.
	if err := s.UpdateOrgKeyWrappedDEK(ctx, org, 1, []byte("stale-ciphertext"), w1, store.AuditEvent{}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale CAS, got %v", err)
	}

	// RewrapLocal must abort on v2 BEFORE modifying v1 (no split-key state).
	if _, err := New(s, vault.StaticKeyProvider(newKEK, oldKEK)).RewrapLocal(ctx, org, "cli", "cli", "cli"); err == nil {
		t.Fatal("expected RewrapLocal to fail on corrupted v2")
	}
	rec1, err := s.OrgKeyVersion(ctx, org, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec1.WrappedDEK, w1) {
		t.Fatal("v1 was modified even though v2 failed validation")
	}
}

// R-07 (M9): RewrapLocal fails closed when the local provider is nil or has no Current key.
func TestRewrapLocalNilOrEmptyProviderFailsClosed(t *testing.T) {
	ctx := context.Background()
	s, org := setup(t)
	if _, err := New(s, nil).RewrapLocal(ctx, org, "cli", "cli", "cli"); err == nil {
		t.Fatal("expected error for nil local provider")
	}
	if _, err := New(s, vault.StaticKeyProvider(nil, nil)).RewrapLocal(ctx, org, "cli", "cli", "cli"); err == nil {
		t.Fatal("expected error for empty Current key")
	}
}
