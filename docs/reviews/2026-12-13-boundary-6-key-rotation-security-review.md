# Security review: Boundary 6 — master key rotation (2026-12-13)

- **Date:** 2026-12-13
- **Reviewer:** independent read-only review agent
- **Branch / scope:** `feat/boundary-6-key-rotation` (PR #94) vs `origin/main` — `internal/vault`, `internal/keyring`, `internal/store`, `internal/audit`, `cmd/privo/key.go`, `cmd/privo/serve.go`, acceptance tests (`test/acceptance/key_rotation_test.go`), and documentation (`docs/site/installation/operations.md`, `docs/site/security/secrets.md`, `docs/adr/0003-secrets-and-authentication.md`).
- **Method:** separate read-only review pass against the full diff and adjacent cryptographic/store/audit boundaries; adversarial threat modeling across DB-write-only, operator-misconfiguration, concurrent-traffic, crash-recovery, and secret-hygiene attacker positions; 20-point single-check mutation audit; `go test -race`, `FuzzOpenAndUnwrapDEK`, and black-box acceptance verification.

**Result: 0 Critical, 1 High, 3 Medium, 2 Low, 2 Info — all fixed in the same PR with named regression tests.**

## Findings (all fixed)

1. **R-01 (High): online `privo key rotate` against a running `privo serve` holding only the retiring master key creates a delayed outage once the 5-minute DEK cache expires.**
   - **Scenario:** `privo serve` loads `PRIVO_MASTER_KEY_FILE=keyA` once at startup and caches unwrapped DEKs for `DefaultCacheTTL` (5 minutes). Running `privo key rotate` via `OpenShared` overwrote `org_keys.wrapped_dek` with Key B ciphertext while `serve` stayed live; after 5 minutes (or immediately for an uncached version), `serve` failed decryption with `vault.ErrDecrypt`. In addition, `store.Open` fell back to `OpenShared` on any error rather than only `store.ErrLeaseHeld`.
   - **Fixed:** `cmd/privo/key.go` now fails closed whenever `errors.Is(err, store.ErrLeaseHeld)` unless `--online` is explicitly passed, never falls back on non-lease errors, and emits a loud stderr warning about the 5-minute DEK cache when `--online` is used. `docs/site/installation/operations.md` documents the two safe paths (rolling restart with both keys, or offline CLI rotation).
   - **Tests:** `TestKeyRotateRefusesLiveLeaseWithoutOnlineFlag`, `TestMasterKeyRotationOnlineConcurrentWithLiveTraffic`.

2. **R-02 (Medium): swapped or mistaken `PRIVO_MASTER_KEY` / `PRIVO_MASTER_KEY_PREVIOUS` silently succeeded and permanently endorsed an unused key in `audit_keys`.**
   - **Scenario:** when DEKs were already wrapped under `Current()`, `RewrapLocal` returned `Rewrapped: 0, AlreadyCurrent: 1`, and both `key.go` and `serve.go` (plus `audit.Sealer.Run`) unconditionally endorsed `Previous()` in `audit_keys`, creating a permanent trusted audit signer from an unused/swapped key and printing "rotation complete".
   - **Fixed:** added `Store.AuditKeySeen` and `audit.Sealer.EndorseIfUsed`; both `rotateAllOrgs` (shared by `key.go` and `serve.go`) and `Sealer.Run` now endorse `Previous()` only when it unwrapped a DEK (`Rewrapped > 0`) or actually appears in `audit_blocks`, `audit_prunes`, or `audit_keys.endorsed_by`. When `Previous()` is set with 0 rewraps and 0 endorsements, both CLI and `serve` warn that the keys may be swapped.
   - **Test:** `TestKeyRotateSwappedOrUnusedPreviousDoesNotPolluteAuditKeys`.

3. **R-03 (Medium): startup rotation in `serve.go` rotated only `DefaultOrgSlug` (diverging from `privo key rotate`) and separated `RewrapLocal` from `Endorse` across 90 lines.**
   - **Fixed:** extracted shared `rotateAllOrgs` in `cmd/privo/key.go` and called it once at startup in `cmd/privo/serve.go` immediately after `EnsureOrgKey`, covering every org in `ListOrgs` and logging `orgs`, `rewrapped`, `already_current`, `skipped_non_local`, and `audit_key_endorsed`.
   - **Tests:** `TestKeyRotateCrashRecoveryAndSecretHygiene`, `TestMasterKeyRotationSurvivesRetiringPreviousKey`.

4. **R-04 (Medium): `docs/site/security/secrets.md` contradicted Boundary 6 and `operations.md` omitted the KEK-vs-DEK compromise boundary.**
   - **Fixed:** updated `docs/site/security/secrets.md` (with version 0.21.0) to reflect completed KEK rotation while preserving the distinction between KEK rotation and credential/DEK rotation when a leaked master key was exposed alongside a database copy; linked it from `docs/site/installation/operations.md`.

5. **R-05 (Low): `UpdateOrgKeyWrappedDEK` lacked compare-and-swap on `wrapped_dek`, and `RewrapLocal` wrote version-by-version before validating all local versions.**
   - **Fixed:** `RewrapLocal` now unwraps and wraps every local version in memory before writing any SQLite row; `UpdateOrgKeyWrappedDEK` enforces `WHERE org_id = ? AND version = ? AND provider = 'local' AND wrapped_dek = ?`, returning `store.ErrConflict` on concurrent modification.
   - **Test:** `TestRewrapLocalCASConflictAndAllOrNothingValidation`.

6. **R-06 (Low): `AddAuditKeyEndorsement` `DO NOTHING` blocked repairing a corrupted endorsement; missing env-var warning for `PRIVO_MASTER_KEY_PREVIOUS`; empty `*_FILE` silently treated as unset.**
   - **Fixed:** switched `AddAuditKeyEndorsement` to `ON CONFLICT ... DO UPDATE`; added `/proc/<pid>/environ` warning for `PRIVO_MASTER_KEY_PREVIOUS` in `serve.go`; `vault.loadKey` now fails closed (`vault: <NAME>_FILE is empty`) when a key file path is configured but empty.
   - **Tests:** `TestKeyRotateRepairsCorruptedEndorsementOnRerun`, `TestLoadKeyProviderFailsClosedOnEmptyFileAndUnsetsPrevious`.

7. **R-07 (Info): mutation-audit test gaps (`len(orgs) == 0`, nil/empty local provider, unset `PREVIOUS` CLI paths, `os.Unsetenv("PRIVO_MASTER_KEY_PREVIOUS")`).**
   - **Fixed:** closed with `TestKeyRotateEmptyOrgDBAndUnsetPreviousPaths`, `TestRewrapLocalNilOrEmptyProviderFailsClosed`, and `TestLoadKeyProviderFailsClosedOnEmptyFileAndUnsetsPrevious`.

8. **R-08 (Info): ADR 0003 "As built" note and `operations.md` version stamp.**
   - **Fixed:** updated `docs/adr/0003-secrets-and-authentication.md` and `docs/site/installation/operations.md`.

## Single-check mutation audit summary

All 20 security and fail-closed guards added across `cmd/privo/key.go`, `cmd/privo/serve.go`, `internal/keyring/keyring.go`, `internal/store/orgs.go`, `internal/store/audit_chain.go`, and `internal/vault/keyprovider.go` were audited. The 4 initial gaps (`len(orgs) == 0`, nil/empty provider, empty `_FILE`, `PRIVO_MASTER_KEY_PREVIOUS` unset) were closed with targeted tests above.

## Checked and found sound

- **DEK wrapping cryptography & AAD binding (`internal/vault/vault.go`):** AES-256-GCM with fresh 96-bit random nonces, strict 32-byte key checks, opaque `ErrDecrypt`, and unambiguous `org_id` + `version` AAD (`dekAAD`). Verified with unit tests and `FuzzOpenAndUnwrapDEK` (162k+ execs, 0 crashes/bypasses).
- **Non-local (KMS) provider protection:** enforced in both Go (`rec.Provider != LocalProvider`) and SQL (`AND provider = 'local'`).
- **Audit endorsement verification (`internal/audit/chain.go`):** HKDF-derived per-org Ed25519 signing keys, domain-separated `endorseHash`, transitive cycle-safe `withEndorsed`, fail-closed on missing or tampered rows. Verified across 3-hop rotation (Key A -> Key B -> Key C) with Keys A and B retired.
- **Secret hygiene & file permissions:** `LoadKeyProvider` unsets both master key env vars; neither raw, base64, nor hex KEK/DEK values appear in errors, CLI output, logs, or audit events on success or failure; `0700`/`0600` DB permissions preserved; missing DB never creates a stray `privo.db`.
