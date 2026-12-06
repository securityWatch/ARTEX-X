import { afterEach, describe, expect, it, vi } from "vitest";
import { HttpError, isBillingError, isBillingMessage, OpenAIProvider } from "../src/llm/openai.js";
import type { ProviderConfig } from "../src/llm/types.js";

// A gateway budget/quota rejection is a HARD failure: the key is capped or out of
// funds and every call keeps failing until it is topped up. The provider must not
// burn its retry budget (which made a task look "stuck running" against a dead
// key), and the shared matcher is what the engine uses to fail the task fast.

const cfg: ProviderConfig = {
  format: "openai",
  model: "deepseek-flash",
  baseUrl: "https://gw.local/v1",
  apiKey: "sk-test",
  maxRetries: 3,
};

const BILLING_BODY =
  '{"error":{"message":"Budget has been exceeded! Key=artex-x-V3.0工具调研 (sk-...ROmw) Current cost: 50.0004, limit 50"}}';

describe("billing classification", () => {
  it("recognises the gateway budget-exceeded body and known quota phrasings", () => {
    expect(isBillingMessage(BILLING_BODY)).toBe(true);
    expect(isBillingMessage("Budget has been exceeded")).toBe(true);
    expect(isBillingMessage("insufficient_quota")).toBe(true);
    expect(isBillingMessage("You exceeded your current quota, please check your plan")).toBe(true);
    expect(isBillingMessage("账户余额不足")).toBe(true);
  });

  it("does not mistake a normal rate-limit / server / generic error for billing", () => {
    expect(isBillingMessage("Rate limit reached, please retry later")).toBe(false);
    expect(isBillingMessage("internal server error")).toBe(false);
    expect(isBillingMessage("")).toBe(false);
  });

  it("isBillingError covers 402 and billing 429, but not plain 429 / 5xx / non-HTTP", () => {
    expect(isBillingError(new HttpError(402, ""))).toBe(true);
    expect(isBillingError(new HttpError(429, BILLING_BODY))).toBe(true);
    expect(isBillingError(new HttpError(429, "Rate limit reached"))).toBe(false);
    expect(isBillingError(new HttpError(500, "boom"))).toBe(false);
    expect(isBillingError(new Error("network down"))).toBe(false);
  });
});

describe("OpenAIProvider billing handling", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("does NOT retry a billing 429 — fails on the first attempt", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", async () => {
      calls += 1;
      return new Response(BILLING_BODY, { status: 429 });
    });

    const provider = new OpenAIProvider(cfg);
    const gen = provider.stream({ messages: [{ role: "user", content: "hi" }], tools: [] });
    await expect(gen.next()).rejects.toBeInstanceOf(HttpError);
    expect(calls).toBe(1);
  });

  it("still retries a plain (non-billing) 5xx before giving up", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", async () => {
      calls += 1;
      return new Response("upstream hiccup", { status: 502 });
    });

    const provider = new OpenAIProvider({ ...cfg, maxRetries: 1 });
    const gen = provider.stream({ messages: [{ role: "user", content: "hi" }], tools: [] });
    await expect(gen.next()).rejects.toBeInstanceOf(HttpError);
    expect(calls).toBe(2); // initial + one retry
  });
});
