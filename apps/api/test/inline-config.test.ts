import { describe, expect, it } from "vitest";
import { buildApp } from "../src/app.js";
import { createTestHarness, type TestHarness } from "./helpers.js";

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
