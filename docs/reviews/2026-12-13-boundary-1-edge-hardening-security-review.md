# Security review: Boundary 1 — edge & reverse-proxy hardening (2026-12-13)

- **Date:** 2026-12-13
- **Reviewer:** independent read-only review agent
- **Branch / scope:** `feat/boundary-1-edge-hardening` (PR #92) vs `origin/main` — `internal/limit`, `internal/clientip`, `internal/gateway/edge.go`, `internal/server/server.go`, `internal/web` (fragment redemption, `redeem.js`, `sameOrigin`, public auth rate limits), `internal/oauthserver`, `internal/config`, `internal/telemetry`, `cmd/privo/serve.go`, `e2e/src/scenarios/11-edge-boundary-hardening.ts`, `test/acceptance/edge_test.go`, and docs.
- **Method:** separate read-only review pass against the full diff and adjacent HTTP/OAuth/browser boundaries; adversarial threat modeling across unauthenticated DoS, header spoofing, IPv6 rotation, chunked/SSE framing, CSRF/XSS/oracle/secret-hygiene, and config wiring; 32-point single-check mutation audit; `go test -race`, `FuzzClientIPFrom`, and real-binary acceptance verification.

**Result: 0 Critical, 0 High, 2 Medium, 4 Low, 3 Info — all actionable findings (E-01 through E-06 and E-08) fixed in the same PR with named regression tests.**

## Findings (all actionable findings fixed)

1. **E-01 (Medium): `GET /oauth/authorize` was not per-IP rate-limited, and `PRIVO_RATE_LIMIT_RPS=0` silently disabled public auth rate limiting while `oauthserver` hardcoded 20 RPS.**
   - **Scenario:** unauthenticated floods against `GET /oauth/authorize` bypassed per-IP throttling; setting `PRIVO_RATE_LIMIT_RPS=0` to disable `/mcp` per-caller throttling silently turned off per-IP rate limiting on `/admin/setup`, `/admin/invite`, `/auth/github/start`, and `/auth/github/callback`; `POST /oauth/register` did not run `allowAddress` before JSON decoding or report `OnReject("rate_limit")`.
   - **Fixed:** added `allowPublicIP` to `authorizePage`; added `publicAuthRateLimitRPS` in `cmd/privo/serve.go` so public auth/OAuth per-IP limits stay fail-closed at `DefaultRateLimitRPS` (20) when `PRIVO_RATE_LIMIT_RPS=0` and wire consistently into both `web.Options` and `oauthserver.Options.PublicRateLimitRPS`; added `allowAddress` and `OnReject("rate_limit")` to `POST /oauth/register`.
   - **Tests:** `TestPublicAuthRateLimitCoversSignInCallbackAuthorizeAndPreservesOriginOrder`, `TestOAuthPublicEndpointsRateLimited`, `TestHTTPSWithoutTrustedProxiesWarnsAndPublicRPSFailsClosed`.

2. **E-02 (Medium): single-check mutation audit identified untested security guards.**
   - **Fixed:** added dedicated regression tests covering all 8 gaps:
     - `POST /oauth/token`, `/oauth/revoke`, `/oauth/register` 429 + `OnReject` (`TestOAuthPublicEndpointsRateLimited`)
     - Multi-token 2x per-user GCRA cap and shared per-user `KeyedInFlight` (`TestEdgePerUserMultiTokenLimitsAndStage2FailClosed`)
     - `POST /auth/github/start`, `GET /auth/github/callback`, `GET /oauth/authorize` 429 (`TestPublicAuthRateLimitCoversSignInCallbackAuthorizeAndPreservesOriginOrder`)
     - `privo_http_rejected_total{reason=...}` Prometheus output (`TestMetricsText`)
     - `/version` exemption during global `PRIVO_MAX_INFLIGHT` saturation (`TestMaxInFlightSheddingExemptsHealth`)
     - HTTPS startup warning when `PRIVO_TRUSTED_PROXIES` is empty (`TestHTTPSWithoutTrustedProxiesWarnsAndPublicRPSFailsClosed`).

3. **E-03 (Low): `NewGCRA` accepted `NaN`/`Inf`/overflow durations, `clientip.Key` did not `Unmap()`, and empty keys failed open.**
   - **Fixed:** `NewGCRA` rejects `NaN`/`Inf`/`<= 0` and guards duration overflow; `clientip.Key` calls `a.Unmap()` before checking `Is4()`; `allowPublicIP` and `allowAddress` map empty keys to `"unknown"`; `stage2Wrap` fails closed with `401` if authenticated token info is absent.
   - **Tests:** `TestGCRANilUnlimited`, `TestKey`, `TestEdgePerUserMultiTokenLimitsAndStage2FailClosed`.

4. **E-04 (Low): `maxBytesResponseWriter` edge cases (silent handler after `MaxBytesError`, stale `Content-Length`, non-atomic `tooLarge`, `Flush` before `WriteHeader`).**
   - **Fixed:** switched `tooLarge` to `atomic.Bool`; `edgeWrap` emits 413 if `tr.tooLarge.Load() && !tw.wroteHdr`; 413 rewrite deletes `Content-Length`; `Flush()` initializes headers before flushing.
   - **Test:** `TestEdgeMaxBytesSilentHandlerAndContentLengthCleanup`.

5. **E-05 (Low): documentation drift in `docs/todo.md`, `configuration.md`, and `app.css`.**
   - **Fixed:** corrected the 3 test names in `docs/todo.md`, synced `PRIVO_RATE_LIMIT_RPS` fail-closed public-auth behavior in `docs/site/installation/configuration.md`, and updated the comment in `internal/web/assets/app.css`.

6. **E-06 (Low): cross-origin browser POSTs could drain a victim IP's rate-limit budget before `sameOrigin` rejected them.**
   - **Fixed:** added `checkOrigin` and ran it before `allowPublicIP` on `setupPage`, `invitePage`, and `start`.
   - **Test:** `TestPublicAuthRateLimitCoversSignInCallbackAuthorizeAndPreservesOriginOrder`.

7. **E-08 (Info): wrap `window.history.replaceState` in `try/catch` in `redeem.js`.**
   - **Fixed:** wrapped in `internal/web/assets/redeem.js` so restricted browser environments still submit cleanly.

8. **Accepted / follow-up Info notes:**
   - **E-07 (Info):** `/readyz` intentionally bypasses `PRIVO_MAX_INFLIGHT` for orchestrator probes; adding `singleflight`/short caching on `st.Ping` is tracked as a follow-up.
   - **E-09 (Info):** deterministic 503 shedding under saturation is proven in `internal/server/server_test.go` (`TestMaxInFlightSheddingExemptsHealth`); real-binary acceptance verifies chunked 413, no legacy-path secret reflection, health availability under load, and `assertServing`.

## Single-check mutation audit summary

All 32 security and fail-closed guards added across `internal/limit`, `internal/clientip`, `internal/gateway`, `internal/server`, `internal/web`, `internal/oauthserver`, `internal/config`, `internal/telemetry`, and `cmd/privo` were audited. All 8 gaps identified in the initial pass were closed with named tests above.

## Checked and found sound

- **Min-heap GCRA invariants (`internal/limit/limit.go`):** `O(log N)` heap updates/evictions with monotonic timestamps, bounded at `DefaultMaxKeys` (10,000), preserving active high-TAT abusers under 25,000-key spray floods (`TestGCRAMinHeapFloodPreservesActiveAbuserAndStaysBounded`, `TestGCRAConcurrentFloodUnderRace`).
- **Panic release safety & `KeyedInFlight` memory:** `defer Release()` in `edgeMiddleware` and `stage2Wrap`; `KeyedInFlight` deletes entries at `<= 0` and sits behind global `PRIVO_MAX_INFLIGHT` and bearer auth.
- **Zero-alloc right-to-left XFF parsing (`internal/clientip/clientip.go`):** ignores XFF for untrusted peers, scans right-to-left via `LastIndexByte` without splitting, stops at invalid or first untrusted hop, collapses IPv6 to `/64` (`FuzzClientIPFrom`: 325k+ execs, 0 crashes/bypasses).
- **Decompression bombs & `MaxBytesReader` connection hygiene (`internal/gateway/edge.go`):** neither Privo nor `go-sdk` decompresses request bodies; underlying `w` is passed to `http.MaxBytesReader` preserving `net/http` close-after-reply hygiene; `Flush()`/`Unwrap()` preserve SSE.
- **Fragment redemption & browser security (`redeem.html`, `redeem.js`, `web.go`, `signin.go`, `connect.go`):** tokens travel only in `#fragment`, scrubbed via `history.replaceState`, redeemed via same-origin POST (`Sec-Fetch-Site` + `Origin`); strict `script-src 'self'` on landing pages and scriptless CSP on POST results; uniform 404 oracle; zero token leakage into logs/404s; legacy path routes removed.
- **Config registry & E2E probe sync:** `settings.go`, `privo.example.yaml`, `configuration.md`, and `e2e/src/scenarios/11-edge-boundary-hardening.ts` are all consistent.
