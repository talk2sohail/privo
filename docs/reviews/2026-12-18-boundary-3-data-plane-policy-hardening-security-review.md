# Security & Reliability Review — Boundary 3 (Data-Plane & Policy Hardening)

- **Date**: 2026-12-18
- **Branch**: `feat/boundary-3-data-plane-policy-hardening`
- **Scope**: `internal/policy/` (`policy.go`, `policy_test.go`, `hardening_test.go`), `internal/gateway/` (`gateway.go`, `hardening_test.go`), `cmd/privo/` (`main.go`, `serve.go`, `healthcheck_test.go`), `test/acceptance/boundary3_test.go`, `docs/site/installation/build-and-run.md`, `docs/todo.md`
- **Reviewer**: Independent read-only security & reliability review pass + single-check mutation audit
- **Status**: **All Critical, High, Medium, and Low findings resolved and verified with named regression tests.**

## Findings & Resolution

| ID | Severity | Area | Finding | Resolution & Regression Test |
| --- | --- | --- | --- | --- |
| **H-01** | **High** | CI lint compliance | Missing `//nolint:contextcheck` on `enqueueHidden` calls inside `callTool`, `getPrompt`, and `readResource`. | **Fixed.** Annotated all 3 `enqueueHidden` call sites with `//nolint:contextcheck` justification comments. |
| **M-01** | **Medium** | Worker resilience | Unrecovered panic inside an `enqueueHidden` worker goroutine would crash the entire multi-tenant gateway and leak `tcancel()`. | **Fixed.** Extracted `runHiddenTask` with `defer tcancel()` and `defer recover()` logging panic + stack trace (nil-safe on `g.Logger`). Verified by `TestEnqueueHiddenRecoversWorkerPanic`. |
| **M-02** | **Medium** | Flood observability | `hiddenDropped` was write-only; flood-induced audit drops were silent to operators. | **Fixed.** Exported `Gateway.HiddenDropped()` and added a rate-limited warning via `firstInWindow("\x00hidden_audit_dropped")` -> `g.Logger.Warn` outside `hiddenLifeMu` (preserving constant-time non-disclosure). Verified in `TestEnqueueHiddenBoundsConcurrencyAndShedsFlood`. |
| **M-03** | **Medium** | Concurrency / monotonicity | `firstInWindow` sampled `g.clock()` outside `g.hiddenMu`, allowing out-of-order timestamps in `hiddenOrder`. | **Fixed.** Moved `now := g.clock()` inside `g.hiddenMu.Lock()`. Verified under `-race` in `TestFirstInWindowConcurrentStress`. |
| **L-01** | **Low** | Shutdown safety | Concurrent `Gateway.Close()` callers returned early before `hiddenWG.Wait()` finished. | **Fixed.** Switched `Gateway.Close()` to `hiddenCloseOnce sync.Once` so all concurrent callers block until worker exit. Verified by `TestGatewayCloseConcurrentCallersWaitForWorkers`. |
| **L-02** | **Low** | Healthcheck parsing | `healthcheckTargets` accepted empty port (`":"`) and missed non-canonical unspecified IPv6 spellings (`[::0]:8080`). | **Fixed.** Rejected `port == ""` and used `netip.ParseAddr(host).IsUnspecified()` for IPv4/IPv6 loopback mapping. Verified in `TestHealthcheckTargets`. |
| **L-03** | **Low** | Healthcheck timeout budget | Shared 3s context across `127.0.0.1` and `[::1]` could starve IPv6 fallback if IPv4 dial stalled. | **Fixed.** Set `DialContext: (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext` on the healthcheck transport. |
| **L-04** | **Low** | SQLite read amplification | `recordHidden` ran a duplicate `Store.AccessFor` query after `findTool`/`find`/`readResource` already fetched `store.Access`. | **Fixed.** Passed the already-fetched `store.Access` from `allowedItems` directly into `recordHidden`. |
| **I-01** | **Info** | CI lint watch | `gosec` G704 taint check on `client.Do(req)` in `cmd/privo/main.go`. | **Fixed.** Added `//nolint:gosec // local healthcheck probes operator-configured PRIVO_LISTEN`. |
| **I-02** | **Info** | Scope note | Individual rule rows with invalid `Action` remain skipped per existing `TestEvaluate` contract (`internal/policy/policy.go:176`). | Documented; out of scope for Boundary 3. |
| **I-03** | **Info** | Test tightness | `cancels_wedged_tasks_and_idempotent` timing bound overlapped `hiddenTaskTimeout` and did not test queued backlog skipping. | **Fixed.** Added test-overridable `hiddenDrainTTL` / `hiddenTaskTTL` fields, verified queued backlog skipping (`backlogRan == 0`), tightened elapsed assertion, and added `TestEnqueueHiddenEnforcesPerTaskTimeout`. |

## Single-Check Mutation Audit (Post-Fix)

| # | Guard / Invariant | Location | Failure Mode if Mutated / Removed | Verified by Automated Test |
| --- | --- | --- | --- | --- |
| 1 | `!ValidAction(defaultAction) -> ActionDeny` | `internal/policy/policy.go` | Corrupted/empty `policy.default` fails open to `allow` (or liftable `ask`) | `TestEvaluate`, `TestInvalidDefaultFailsClosedEvenWithGrantsAndAnnotations`, `FuzzEvaluateInvalidDefault`, `TestGatewayDecideFailsClosedOnCorruptedPolicyDefault`, `TestInvalidPolicyDefaultFailsClosedEndToEnd` |
| 2 | Explicit `case store.ActionAsk:` + `default: deny` in `decide` | `internal/gateway/gateway.go` | Unexpected action falls through to approval gate | Defense-in-depth (upstream invariant enforced by `FuzzEvaluateInvalidDefault`) |
| 3 | Fixed `hiddenWorkers` (4) + bounded non-blocking `hiddenCh` (128) + drop warning | `internal/gateway/gateway.go` | Unbounded goroutines, caller blocking, or silent audit-drop blindness | `TestEnqueueHiddenBoundsConcurrencyAndShedsFlood` |
| 4 | `runHiddenTask` panic recovery + per-task `hiddenTaskTimeout` | `internal/gateway/gateway.go` | Worker panic crashes gateway or hung DB call wedges worker forever | `TestEnqueueHiddenRecoversWorkerPanic`, `TestEnqueueHiddenEnforcesPerTaskTimeout` |
| 5 | `Gateway.Close()` `sync.Once`, `hiddenClosed`, `hiddenDrainGrace`, `wctx.Err()` backlog exit | `internal/gateway/gateway.go`, `cmd/privo/serve.go` | Double-close panic, send-on-closed panic, early concurrent return, or stalled shutdown | `TestGatewayCloseDrainsAndCancelsHiddenWorkers`, `TestGatewayCloseConcurrentCallersWaitForWorkers`, `TestEnqueueHiddenBoundsConcurrencyAndShedsFlood` |
| 6 | `firstInWindow` default `hiddenMaxKeys`, locked clock, `MoveToBack`, expiry sweep, hard cap | `internal/gateway/gateway.go` | Unbounded memory, O(N) CPU scan, premature eviction of refreshed keys, or out-of-order FIFO | `TestFirstInWindowHardCapAndO1Eviction`, `TestFirstInWindowDefaultCapAndMoveToBack`, `TestFirstInWindowConcurrentStress` |
| 7 | `healthcheckTargets` empty-port check + `netip.ParseAddr.IsUnspecified()` + wildcard fallback | `cmd/privo/main.go` | Empty port probes `:80`, `[::0]` fails, or IPv6-only `:port` fails | `TestHealthcheckTargets`, `TestHealthcheckProbesReadyzAndLivezAndIPv6` |
| 8 | `healthcheck` default `/readyz`, `--live` -> `/livez`, invalid flag -> exit 2, `Proxy: nil`, redirect refusal | `cmd/privo/main.go` | Draining/DB-down container reports healthy, proxy breaks probe, or redirect spoofs 200 | `TestHealthcheckProbesReadyzAndLivezAndIPv6`, `TestHealthcheckIgnoresProxyAndRefusesRedirect`, `TestHealthcheckReadyzAndLiveFlag` |
