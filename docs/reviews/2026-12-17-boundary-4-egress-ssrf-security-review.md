# Security review: Boundary 4 — outbound egress & SSRF hardening (2026-12-17)

- **Date:** 2026-12-17
- **Reviewer:** independent read-only review agent
- **Branch / scope:** `feat/boundary-4-egress-ssrf-hardening` vs `origin/main` — `internal/egress` (`egress.go`, `proxy.go`, `egress_test.go`), `internal/config` (`settings.go`, `config.go`, `file.go`, `egress_test.go`), `internal/oauthserver/server.go`, `cmd/privo/serve.go`, `test/acceptance/egress_test.go`, and docs (`docs/site/security/egress.md`, `docs/site/installation/configuration.md`, `docs/privo.example.yaml`, `docs/adr/0008-egress-and-ssrf.md`, `docs/todo.md`).
- **Method:** separate read-only review pass against the full diff, all `egress` callers, and Go 1.27.5 `net/http/transport.go` proxy/CONNECT/connection-pooling mechanics; adversarial threat modeling across SSRF/IMDS encodings, DNS rebinding, split-DNS corporate proxies, TLS/CA loading, and credential hygiene; 37-point single-check mutation audit; `go test -race`, `FuzzEgressParsersAndCheckURL`, and real-binary acceptance verification.

**Result: 0 Critical, 1 High, 3 Medium, 3 Low, 1 Info — all findings fixed in the same PR with named regression tests.**

## Findings (all fixed)

1. **E-01 (High): trailing-dot and double-dot bypass of IP literal, cloud-metadata, and obfuscated-IPv4 checks in `isObfuscatedIPLiteral`, `normalizeHost`, `ParseProxyURL`, and `validateProxiedTarget`.**
   - **Scenario:** `http://169.254.169.254./latest/meta-data`, `http://0xa9fea9fe./`, `http://127.0.0.1.:8080/`, `http://127.1./`, and `http://metadata.google.internal../` evaded `netip.ParseAddr` and `isObfuscatedIPLiteral` because trailing dots were not trimmed before IP classification; with `PRIVO_EGRESS_PROXY`, `validateProxiedTarget` received NXDOMAIN from local DNS and forwarded the request to the proxy.
   - **Fixed:** `isObfuscatedIPLiteral` and `normalizeHost` now reject consecutive/leading dots, strip trailing dots before `netip.ParseAddr` and obfuscated-IP checks, and explicitly reject trailing dots on IP literals; `validateProxiedTarget` and `CheckURL` apply the same normalization before any DNS lookup.
   - **Tests:** `TestCheckURLAndRedirectHostileInputs`, `TestExplicitProxyEnforcesSSRFAndNoProxy`.

2. **E-02 (Medium): IPv4-compatible IPv6 (`::/96`), SIIT IPv4-translated IPv6 (`::ffff:0:0:0/96`), and deprecated site-local IPv6 (`fec0::/10`) bypassed `nonPublic` and `isCloudMetadata`.**
   - **Scenario:** `::169.254.169.254`, `::127.0.0.1`, `::ffff:0:169.254.169.254`, and `fec0::1` were not matched by `Unmap()` or `blockedPrefixes` and passed `Policy.Check`/`CheckURL`.
   - **Fixed:** `nonPublic` now blocks all IPv6 addresses outside IANA global unicast `2000::/3` plus `2001:2::/48`, `2001:10::/28`, and `2001:20::/28`; `isCloudMetadata` also extracts and checks embedded IPv4 addresses inside `::/96` and `::ffff:0:0:0/96` and adds AWS EKS Pod Identity Agent (`169.254.170.23/32`, `fd00:ec2::23/128`).
   - **Test:** `TestNonGlobalAndEmbeddedIPv6Blocked`.

3. **E-03 (Medium): `validateProxiedTarget` failed open on *all* DNS errors (not just NXDOMAIN), and `Policy.CheckURL` broke public server registration in split-DNS corporate VPCs.**
   - **Scenario:** transient DNS timeouts, `SERVFAIL`, or `context.Canceled` on an internal hostname allowed traffic through `PRIVO_EGRESS_PROXY`; meanwhile `control.API` calling `CheckURL` failed with 422 on split-DNS public hostnames that only the proxy can resolve.
   - **Fixed:** `validateProxiedTarget` now fails open **only** when `errors.As(err, &dnsErr) && dnsErr.IsNotFound`, failing closed on `SERVFAIL`/timeout/empty-answer; `Policy` carries `Proxy`/`NoProxy` so `CheckURL` uses `validateProxiedTarget` for proxied targets while keeping local private/metadata resolutions blocked.
   - **Test:** `TestProxiedDNSValidationFailClosedAndSplitDNS`.

4. **E-04 (Medium): `NewDocumentClientWithOptions` inherited `NoProxy`, and `docs/todo.md` / `egress.md` omitted the `PRIVO_EGRESS_PROXY` + `PRIVO_OAUTH_CLIENTS=any` residual risk.**
   - **Fixed:** `NewDocumentClientWithOptions` now zeroes `o.NoProxy = egress.NoProxy{}` in addition to `o.Policy = egress.Policy{}`; updated `docs/todo.md` and `docs/site/security/egress.md` to document the split-DNS proxy caveat for `PRIVO_OAUTH_CLIENTS=any`.
   - **Test:** `TestNewDocumentClientIgnoresAllowLists`.

5. **E-05 (Low): `ParseProxyURL` wrapped `*url.Error` verbatim (leaking embedded passwords on malformed URLs), and `config.Describe` printed raw `PRIVO_EGRESS_PROXY`.**
   - **Fixed:** `ParseProxyURL` unwraps `ue.Err` without echoing `ue.URL`; `config.Describe` redacts `PRIVO_EGRESS_PROXY` whenever it contains `@`.
   - **Tests:** `TestExplicitProxyEnforcesSSRFAndNoProxy`, `TestEgressConfigValidation`.

6. **E-06 (Low): `LoadRootCAs` lacked regular-file and size limits (FIFO hang / OOM) and ran twice (inside `config.Load` and `serve.go`, coupling non-server CLIs to CA mounts).**
   - **Fixed:** `LoadRootCAs` stats the path, requires `fi.Mode().IsRegular()`, and caps reads at `MaxCABundleBytes` (4 MiB); `config.Load` records `CACertFile` without performing file I/O so `serve.go` loads it once and `healthcheck`/`token`/`backup`/`audit` remain decoupled.
   - **Test:** `TestCustomRootCABundleAndTLS12Minimum`.

7. **E-07 (Low): mutation-audit test gaps (M16, M21, M25, M26, M34, M35) and test-name drift in `docs/todo.md`.**
   - **Fixed:** added deterministic stub-DNS tests (`TestProxiedDNSValidationFailClosedAndSplitDNS`), HTTPS->HTTP downgrade test (`TestRedirectHTTPSDowngradeBlocked`), real HTTPS `CONNECT` tunnel test (`TestHTTPSConnectTunnelThroughCorporateProxy`), tightened `CheckURL` assertions to `errors.Is(err, ErrBlocked)`, and aligned `docs/todo.md` with `TestEgressRealBinaryScopedAllowHostAndCustomCA`.

8. **E-08 (Info): `ParseNoProxy` `/0` and `host:port` rejection, extra IMDS hostnames (`metadata`, `metadata.tencentyun.com`), `<= 0` timeout guards in `NewClient`, ADR 0008 heading.**
   - **Fixed:** applied across `proxy.go`, `egress.go`, `server.go`, and `docs/adr/0008-egress-and-ssrf.md`.

## Single-check mutation audit summary

All 37 security and fail-closed guards across `internal/egress`, `internal/config`, `internal/oauthserver`, and `cmd/privo/serve.go` were audited. Every uncovered guard identified in the initial pass (`M16`, `M21`, `M25`, `M26`, `M34`, `M35`) was closed with targeted deterministic tests above.

## Checked and found sound

- **Go 1.27.5 `net/http.Transport` context & `CONNECT` pooling:** `getConn` preserves `dialModeKey{}` into `DialContext` for both plain HTTP proxying and HTTPS `CONNECT` tunneling; `connectMethod.key()` separates proxied vs. direct keep-alive pools so `NoProxy` and proxied connections never collide.
- **Scoped `PRIVO_EGRESS_ALLOW_HOSTS`:** normalizes implicit ports (`80`/`443`), uppercase hostnames, and IPv6 literals consistently across `ParseAllowHosts`, `CheckURL`, and `DialContext`; wrong ports and DNS rebinding from unrelated hostnames resolving to the same internal IP are blocked at dial time.
- **Ambient proxy isolation & all production callers:** `HTTP_PROXY`/`HTTPS_PROXY` are strictly ignored; every outbound production client (`upstream`, `upstreamauth`, `githubauth`, `oauthserver` documents) routes through `egress.NewClient` with `MinVersion: tls.VersionTLS12`.
- **Config registry parity:** all 4 new settings (`PRIVO_EGRESS_ALLOW_HOSTS`, `PRIVO_EGRESS_PROXY`, `PRIVO_EGRESS_NO_PROXY`, `PRIVO_CA_CERT_FILE`) pass `internal/config/registry_test.go` and `make docs`.
