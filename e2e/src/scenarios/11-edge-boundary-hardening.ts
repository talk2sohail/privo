import { makeCell, type CellResult, type Finding, type Scenario } from "./types.js";

const OVERSIZED_MCP_BODY_BYTES = 2 * 1024 * 1024 + 64 * 1024; // 2 MiB + 64 KiB
const DUMMY_SETUP_TOKEN = `privo_setup_${"A".repeat(43)}`;
const DUMMY_INVITE_TOKEN = `privo_invite_${"A".repeat(43)}`;

export function parseHstsMaxAge(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const match = headerValue.match(/max-age=(\d+)/i);
  if (!match) return null;
  const parsed = Number.parseInt(match[1]!, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * Scenario 11: Boundary 1 (Edge / Ingress & Client-to-Gateway) hardening checks.
 *
 * Verifies:
 *  1. Global security headers (X-Content-Type-Options: nosniff, HSTS on HTTPS)
 *     and unbuffered SSE hint (X-Accel-Buffering: no) on /mcp.
 *  2. Hard HTTP request body cap (413 Request Entity Too Large) on /mcp before decoding.
 *  3. Setup and invite tokens are refused in URL paths (404) and redeemed via
 *     clean GET + static redeem.js + same-origin POST body.
 *  4. On mutating release targets (staging), per-caller GCRA rate limiting on /mcp
 *     returns 429 Too Many Requests with Retry-After using an isolated throwaway token.
 */
export const scenario11EdgeBoundaryHardening: Scenario = {
  id: "11-edge-boundary-hardening",
  title: "Edge Hardening (Headers, /mcp Body Cap, Rate Limits, Fragment Links)",
  suites: ["smoke", "release"],
  mutatesTarget: false,

  async run(ctx): Promise<CellResult[]> {
    const start = Date.now();
    const findings: Finding[] = [];
    const notes: string[] = [];
    const baseUrl = ctx.api.baseUrl.replace(/\/+$/, "");
    const isHttps = baseUrl.startsWith("https://");

    const addFinding = (category: Finding["category"], summary: string, detail?: string) => {
      findings.push({
        scenarioId: this.id,
        clientId: "control-plane",
        category,
        summary,
        detail,
      });
    };

    // 1. Global security headers on /version and /mcp
    const [version, unauthMcp] = await Promise.all([
      ctx.api.version(),
      ctx.api.raw("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "ping" }, { auth: false }),
    ]);

    if (version.headers.get("x-content-type-options")?.toLowerCase() !== "nosniff") {
      addFinding("P0_BLOCKER", "/version missing X-Content-Type-Options: nosniff");
    }
    if (isHttps) {
      const hsts = version.headers.get("strict-transport-security");
      const maxAge = parseHstsMaxAge(hsts);
      if (maxAge === null || maxAge < 31536000) {
        addFinding(
          "P0_BLOCKER",
          `HTTPS target missing Strict-Transport-Security >= 31536000 (got ${hsts ?? "none"})`,
        );
      } else {
        notes.push(`hsts=${maxAge}`);
      }
    }

    const accelBuffering = unauthMcp.headers.get("x-accel-buffering")?.toLowerCase();
    if (accelBuffering !== "no") {
      addFinding(
        "UX_CLIENT_GAP",
        `/mcp missing X-Accel-Buffering: no header (got ${accelBuffering ?? "none"})`,
        "Reverse proxies such as Nginx or Ingress-Nginx may buffer MCP SSE streams without this header.",
      );
    } else {
      notes.push("unbuffered-sse");
    }

    // 2. Hard HTTP request body cap on /mcp (413 Request Entity Too Large)
    try {
      const oversizedPayload = "a".repeat(OVERSIZED_MCP_BODY_BYTES);
      const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: oversizedPayload,
        signal: AbortSignal.timeout(20_000),
      });
      await res.text().catch(() => "");
      if (res.status !== 413) {
        addFinding(
          "P0_BLOCKER",
          `Oversized POST /mcp (${OVERSIZED_MCP_BODY_BYTES} bytes) returned ${res.status}, expected 413`,
        );
      } else {
        notes.push("mcp-413");
      }
    } catch (err) {
      addFinding(
        "P0_BLOCKER",
        "Oversized POST /mcp probe failed with network error",
        err instanceof Error ? err.message : String(err),
      );
    }

    // 3. Setup and invite tokens never accepted in URL paths; fragment redemption works
    const [legacySetup, legacyInvite, setupLanding, inviteLanding] = await Promise.all([
      fetch(`${baseUrl}/admin/setup/${DUMMY_SETUP_TOKEN}`, { redirect: "manual", signal: AbortSignal.timeout(15_000) }),
      fetch(`${baseUrl}/admin/invite/${DUMMY_INVITE_TOKEN}`, { redirect: "manual", signal: AbortSignal.timeout(15_000) }),
      fetch(`${baseUrl}/admin/setup`, { redirect: "manual", signal: AbortSignal.timeout(15_000) }),
      fetch(`${baseUrl}/admin/invite`, { redirect: "manual", signal: AbortSignal.timeout(15_000) }),
    ]);

    const [legacySetupBody, legacyInviteBody, setupLandingBody, inviteLandingBody] = await Promise.all([
      legacySetup.text(),
      legacyInvite.text(),
      setupLanding.text(),
      inviteLanding.text(),
    ]);

    const webDisabled = setupLanding.status === 503;
    if (webDisabled) {
      notes.push("web-signin=off");
    } else {
      if (legacySetup.status !== 404) {
        addFinding(
          "P0_BLOCKER",
          `Legacy path-token GET /admin/setup/<token> returned ${legacySetup.status}, expected 404`,
          legacySetupBody.slice(0, 200),
        );
      }
      if (legacyInvite.status !== 404) {
        addFinding(
          "P0_BLOCKER",
          `Legacy path-token GET /admin/invite/<token> returned ${legacyInvite.status}, expected 404`,
          legacyInviteBody.slice(0, 200),
        );
      }

      for (const [label, res, body] of [
        ["/admin/setup", setupLanding, setupLandingBody],
        ["/admin/invite", inviteLanding, inviteLandingBody],
      ] as const) {
        const csp = res.headers.get("content-security-policy") ?? "";
        if (res.status !== 200 || !body.includes("/admin/assets/redeem.js") || !csp.includes("script-src 'self'")) {
          addFinding(
            "P0_BLOCKER",
            `GET ${label} did not serve expected fragment redemption page (status=${res.status})`,
            `CSP: ${csp}`,
          );
        }
      }

      const redeemJs = await fetch(`${baseUrl}/admin/assets/redeem.js`, { signal: AbortSignal.timeout(15_000) });
      const redeemJsText = await redeemJs.text();
      if (
        redeemJs.status !== 200 ||
        !redeemJs.headers.get("content-type")?.includes("javascript") ||
        !redeemJsText.includes("replaceState")
      ) {
        addFinding(
          "P0_BLOCKER",
          `GET /admin/assets/redeem.js invalid (status=${redeemJs.status})`,
          redeemJsText.slice(0, 200),
        );
      }

      // Cross-origin POST /admin/setup must be rejected with 403
      const crossOrigin = await fetch(`${baseUrl}/admin/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://evil.example",
        },
        body: `token=${encodeURIComponent(DUMMY_SETUP_TOKEN)}`,
        signal: AbortSignal.timeout(15_000),
      });
      await crossOrigin.text().catch(() => "");
      if (crossOrigin.status !== 403) {
        addFinding(
          "P0_BLOCKER",
          `Cross-origin POST /admin/setup returned ${crossOrigin.status}, expected 403`,
        );
      }

      // Same-origin POST /admin/setup with unknown token returns 404 and strict scriptless CSP
      const sameOrigin = await fetch(`${baseUrl}/admin/setup`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: new URL(baseUrl).origin,
        },
        body: `token=${encodeURIComponent(DUMMY_SETUP_TOKEN)}`,
        signal: AbortSignal.timeout(15_000),
      });
      await sameOrigin.text().catch(() => "");
      const postCsp = sameOrigin.headers.get("content-security-policy") ?? "";
      if (sameOrigin.status !== 404 || postCsp.includes("script-src")) {
        addFinding(
          "P0_BLOCKER",
          `Same-origin POST /admin/setup with unknown token returned status=${sameOrigin.status}, CSP=${postCsp}`,
        );
      } else {
        notes.push("fragment-redeem");
      }
    }

    // 4. Staging-only rate-limit burst verification with an isolated throwaway token
    if (ctx.target.allowMutations && ctx.suite === "release") {
      try {
        const tempTok = await ctx.fixtures.createToken({
          label: "edge-ratelimit",
          role: "member",
          kind: "gateway",
          person: `probe-ratelimit-${ctx.fixtures.runId}`,
        });
        const pingBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
        let saw429 = false;
        let sawRetryAfter = false;

        // Default burst is 60 (3 * 20 rps); fire 80 rapid requests in small parallel waves.
        for (let wave = 0; wave < 4 && !saw429; wave++) {
          const responses = await Promise.all(
            Array.from({ length: 20 }, () =>
              fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                  Authorization: `Bearer ${tempTok.token}`,
                  "Content-Type": "application/json",
                  Accept: "application/json, text/event-stream",
                },
                body: pingBody,
                signal: AbortSignal.timeout(15_000),
              }),
            ),
          );
          for (const res of responses) {
            await res.text().catch(() => "");
            if (res.status === 429) {
              saw429 = true;
              if (res.headers.get("retry-after")) {
                sawRetryAfter = true;
              }
            }
          }
        }

        if (!saw429) {
          addFinding(
            "UX_CLIENT_GAP",
            "80-request burst on /mcp did not trigger 429 (PRIVO_RATE_LIMIT_RPS may be disabled or >25)",
          );
        } else if (!sawRetryAfter) {
          addFinding("P0_BLOCKER", "429 response from /mcp missing Retry-After header");
        } else {
          notes.push("mcp-429");
        }
      } catch (err) {
        addFinding(
          "P0_BLOCKER",
          "Failed to run /mcp rate-limit burst check on staging",
          err instanceof Error ? err.message : String(err),
        );
      }
    }

    const hasBlocker = findings.some((f) => f.category === "P0_BLOCKER");
    const hasGap = findings.some((f) => f.category === "UX_CLIENT_GAP");
    return [
      makeCell(this, "control-plane", {
        status: hasBlocker ? "FAIL" : hasGap ? "UX_GAP" : "PASS",
        durationMs: Date.now() - start,
        summary: hasBlocker
          ? findings.find((f) => f.category === "P0_BLOCKER")!.summary
          : `Edge hardened (${notes.join(", ")})`,
        findings,
      }),
    ];
  },
};
