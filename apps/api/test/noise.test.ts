import { describe, expect, it } from "vitest";
import { NOISE_PROFILES, NoiseGovernor, noiseProfileFromEnv } from "../src/agent/noise.js";

describe("noise governor", () => {
  it("is off unless a supported profile is configured", () => {
    expect(noiseProfileFromEnv({} as NodeJS.ProcessEnv)).toBeNull();
    expect(noiseProfileFromEnv({ ARTEX_X_NOISE_PROFILE: "quiet" } as NodeJS.ProcessEnv)?.name).toBe("quiet");
    expect(noiseProfileFromEnv({ ARTEX_X_NOISE_PROFILE: "turbo" } as NodeJS.ProcessEnv)).toBeNull();
  });

  it("backoffs a host after a 429 response", async () => {
    let now = 0;
    const g = new NoiseGovernor(
      { ...NOISE_PROFILES.aggressive, jitterMs: 0, backoffBaseMs: 1000, backoffMaxMs: 4000 },
      () => now,
    );
    const lease = await g.acquire(["http://target.example/api"]);
    lease.release("HTTP/1.1 429 Too Many Requests");
    expect(g.isBackedOff("target.example")).toBe(true);
    now = 1001;
    expect(g.isBackedOff("target.example")).toBe(false);
  });
});
