## Summary

<!-- What problem or trust-boundary finding does this PR solve? Link the issue or ADR. -->

## Threat Model & Verification Matrix

<!-- Required for any change touching auth, secrets, tenancy, config, egress, or the request pipeline (CLAUDE.md). -->

| Attacker Position | Attack Vector | Defense / Invariant | Named Adversarial Test | Residual Risk |
|---|---|---|---|---|
| <!-- e.g. Unauthenticated internet --> | | | | |

## Verification Checklist

- [ ] **Adversarial & negative tests:** Every threat row above has a named unit or black-box acceptance test proving fail-closed behavior (bypasses, spoofing, DoS/bounds, fault/crash recovery, races under `-race`).
- [ ] **Single-check mutation audit:** Verified that removing/disabling each new security guard fails at least one test.
- [ ] **Secret hygiene:** Verified raw keys/tokens/credentials never appear in stdout, stderr, logs, error bodies, DB plaintext, or audit rows (on both success and failure).
- [ ] **Audit & tenancy coverage:** Every new store query takes typed `OrgID` and scopes by `org_id`; security-relevant actions emit audit events.
- [ ] **Independent security review:** For changes touching auth, secrets, tenancy, or the request pipeline, a separate read-only review pass is committed under `docs/reviews/YYYY-MM-DD-<topic>-security-review.md` and all actionable findings are fixed.
- [ ] **Tracker & docs updated:** `docs/todo.md` updated with threat note + tasks; `docs/site/` updated (`make docs` passes); config registry synced (`internal/config/settings.go`, `docs/site/installation/configuration.md`, `docs/privo.example.yaml`).
- [ ] **Checks run locally:** `go vet ./...`, `go test -race ./...`, relevant `test/acceptance` (`-tags acceptance`), and `make docs`.
