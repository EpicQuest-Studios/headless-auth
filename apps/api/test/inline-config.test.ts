import { describe, expect, it } from "vitest";
import { version } from "../package.json";
import { buildApp } from "../src/app.js";
import { createTestHarness, jsonRequest, pkcePair, type TestHarness } from "./helpers.js";

const ORIGIN = "http://localhost:4000";
const getConfig = (h: Pick<TestHarness, "app">, origin: string | null = ORIGIN) =>
  h.app.request("http://test.local/v1/inline/config", {
    headers: { "x-real-ip": "203.0.113.7", ...(origin ? { origin } : {}) },
  });

describe("GET /v1/inline/config", () => {
  it("describes a passkey-only deployment", async () => {
    const res = await getConfig(await createTestHarness());
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe(ORIGIN);
    expect(await res.json()).toEqual({
      methods: ["passkey"],
      registration: "open",
      password_min_length: 12,
      login_pow: false,
      version,
    });
  });

  it("reports every enabled method and the registration mode", async () => {
    const h = await createTestHarness({
      PASSWORD_AUTH_ENABLED: true,
      EMAIL_AUTH_ENABLED: true,
      PASSWORD_MIN_LENGTH: 16,
      REGISTRATION_MODE: "invite",
      POW_ENABLED: true,
    });
    expect(await (await getConfig(h)).json()).toEqual({
      methods: ["passkey", "password", "email"],
      registration: "invite",
      password_min_length: 16,
      login_pow: true,
      version,
    });
  });

  it("reports login_pow only when proof-of-work covers passkey sign-in", async () => {
    const h = await createTestHarness({ POW_ENABLED: true, POW_PROTECT: "register,password" });
    expect(await (await getConfig(h)).json()).toMatchObject({ login_pow: false });
  });

  it("refuses origins that are not allowed", async () => {
    const res = await getConfig(await createTestHarness(), "https://evil.example");
    expect(res.status).toBe(403);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
    expect(await res.json()).toMatchObject({ error: { code: "invalid_origin" } });
  });

  it("lets 120 page loads a minute through from one address", async () => {
    const { env, db } = await createTestHarness();
    const h = { app: buildApp({ env, db }) };
    const statuses: number[] = [];
    for (let i = 0; i < 121; i++) statuses.push((await getConfig(h)).status);
    expect(statuses.slice(0, 120).every((status) => status === 200)).toBe(true);
    expect(statuses[120]).toBe(429);
  });
});

describe("passkey options rate limit", () => {
  it("allows 120 a minute, because autofill asks on every page load", async () => {
    const { env, db } = await createTestHarness();
    const app = buildApp({ env, db });
    const post = async (path: string, body: unknown) =>
      (await jsonRequest(app, path, body, { origin: ORIGIN, headers: { "x-real-ip": "203.0.113.8" } }))
        .status;
    const init = {
      client_id: env.CLIENT_ID,
      redirect_uri: `${ORIGIN}/callback`,
      code_challenge: pkcePair().challenge,
    };
    const statuses: number[] = [];
    for (let i = 0; i < 121; i++) statuses.push(await post("/v1/inline/auth/options", init));
    expect(statuses.slice(0, 120).every((status) => status === 200)).toBe(true);
    expect(statuses[120]).toBe(429);

    // Verify keeps its own, lower limit.
    const verifies: number[] = [];
    for (let i = 0; i < 31; i++) verifies.push(await post("/v1/inline/auth/verify", {}));
    expect(verifies.indexOf(429)).toBe(30);
  });
});

describe("token rate limit", () => {
  it("follows TOKEN_RATE_LIMIT_PER_MINUTE and leaves operator endpoints at 300", async () => {
    const { env, db } = await createTestHarness({ TOKEN_RATE_LIMIT_PER_MINUTE: 305 });
    const app = buildApp({ env, db });
    const statuses: number[] = [];
    for (let i = 0; i < 306; i++) statuses.push((await jsonRequest(app, "/v1/token", {})).status);
    expect(statuses.indexOf(429)).toBe(305);

    const operator: number[] = [];
    for (let i = 0; i < 301; i++) {
      operator.push((await app.request("http://test.local/v1/stats")).status);
    }
    expect(operator.indexOf(429)).toBe(300);
  });
});
