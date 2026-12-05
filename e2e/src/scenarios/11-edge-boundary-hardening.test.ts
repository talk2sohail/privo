import { describe, expect, it } from "vitest";
import { parseHstsMaxAge, scenario11EdgeBoundaryHardening } from "./11-edge-boundary-hardening.js";
import { ALL_SCENARIOS, selectScenarios } from "./index.js";

describe("scenario 11: edge boundary hardening", () => {
  it("is registered in both smoke and release suites", () => {
    expect(ALL_SCENARIOS.some((s) => s.id === "11-edge-boundary-hardening")).toBe(true);
    expect(selectScenarios("smoke").some((s) => s.id === "11-edge-boundary-hardening")).toBe(true);
    expect(selectScenarios("release").some((s) => s.id === "11-edge-boundary-hardening")).toBe(true);
    expect(scenario11EdgeBoundaryHardening.mutatesTarget).toBe(false);
  });

  it("parses Strict-Transport-Security max-age values", () => {
    expect(parseHstsMaxAge("max-age=31536000")).toBe(31536000);
    expect(parseHstsMaxAge("max-age=63072000; includeSubDomains")).toBe(63072000);
    expect(parseHstsMaxAge("MAX-AGE=86400")).toBe(86400);
    expect(parseHstsMaxAge("includeSubDomains")).toBeNull();
    expect(parseHstsMaxAge(null)).toBeNull();
  });
});
