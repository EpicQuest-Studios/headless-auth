import { afterEach, describe, expect, it } from "vitest";
import { rateLimitIp } from "../src/lib/client-ip.js";
import { createEmailHarness, jsonRequest, pkcePair, type EmailHarness } from "./helpers.js";

const ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "an entirely different passphrase";

let h: EmailHarness;
afterEach(() => h?.db.close());

const post = async (ip: string, path: string, body: Record<string, unknown>) => {
  const res = await jsonRequest(h.app, `/v1/inline/password/${path}`, body, {
    origin: ORIGIN,
    headers: { "x-real-ip": ip },
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
};
const flow = () => ({ redirect_uri: REDIRECT_URI, code_challenge: pkcePair().challenge });
const register = (username: string, ip = "192.0.2.1") =>
  post(ip, "register", { ...flow(), username, password: PASSWORD });
const login = (ip: string, identifier: string, password: string, deviceToken?: unknown) =>
  post(ip, "login", {
    ...flow(),
    identifier,
    password,
    ...(deviceToken ? { device_token: deviceToken } : {}),
  });
/** Uses up the account-wide limit from many addresses. */
async function lockOut(identifier: string) {
  for (let i = 0; i < 20; i++) await login(`198.51.100.${i + 1}`, identifier, "wrong password");
  expect((await login("198.51.100.200", identifier, PASSWORD)).status).toBe(429);
}

describe("rateLimitIp", () => {
  it.each([
    ["203.0.113.7", "203.0.113.7"],
    ["2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"],
    ["2001:0DB8:0001:0002:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"],
    ["2001:db8::1", "2001:db8:0:0::/64"],
    ["::1", "0:0:0:0::/64"],
    ["fe80::1%eth0", "fe80:0:0:0::/64"],
    // The same IPv4 client on a dual-stack socket.
    ["::ffff:203.0.113.7", "203.0.113.7"],
    ["::ffff:cb00:7107", "203.0.113.7"],
    [null, "unknown"],
  ])("groups %s as %s", (ip, expected) => {
    expect(rateLimitIp(ip)).toBe(expected);
  });
});

describe("sign-in limits", () => {
  it("counts a whole IPv6 /64 as one address", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    await register("alice");
    const statuses: number[] = [];
    for (let i = 1; i <= 6; i++) {
      statuses.push((await login(`2001:db8:1:2::${i}`, "alice", "wrong password")).status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
    expect((await login("2001:db8:1:3::1", "alice", PASSWORD)).status).toBe(200);
  });

  it("keeps the full address in the audit log", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    await register("alice", "2001:db8:1:2::5");
    expect(
      await h.db.all("SELECT ip FROM audit_events WHERE action = 'password.registered'"),
    ).toEqual([{ ip: "2001:db8:1:2::5" }]);
  });

  it("lets a device that signed in before through a lockout caused by others", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    await register("alice");
    const { device_token } = (await login("192.0.2.2", "alice", PASSWORD)).body;
    expect(device_token).toMatch(/^dvt_/);
    await lockOut("alice");
    const known = await login("192.0.2.3", "alice", PASSWORD, device_token);
    expect(known.status).toBe(200);
    expect(known.body.device_token).toMatch(/^dvt_/);
  });

  it("gives a known device its own limit across addresses", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    const { device_token } = (await register("alice")).body;
    const statuses: number[] = [];
    for (let i = 1; i <= 11; i++) {
      statuses.push((await login(`203.0.113.${i}`, "alice", "wrong password", device_token)).status);
    }
    expect(statuses).toEqual([...Array(10).fill(401), 429]);
    // Those guesses did not touch everyone else's limit.
    expect((await login("203.0.113.50", "alice", PASSWORD)).status).toBe(200);
  });

  it("ignores a token that is altered, expired or for another account", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    await register("alice");
    const mallory = (await register("mallory")).body.device_token as string;
    const alice = (await login("192.0.2.2", "alice", PASSWORD)).body.device_token as string;
    await lockOut("alice");
    const [device, expires, mac] = alice.slice(4).split(".") as [string, string, string];
    for (const [i, token] of [
      mallory,
      `dvt_${device}.${Number(expires) + 1}.${mac}`,
      `dvt_x.${expires}.${mac}`,
      `dvt_${device}.${expires}`,
      "junk",
    ].entries()) {
      expect((await login(`192.0.2.${20 + i}`, "alice", PASSWORD, token)).status, token).toBe(429);
    }
  });

  it("stops trusting old devices after a password reset, and trusts the one that reset", async () => {
    h = await createEmailHarness({}, { rateLimiter: true });
    const old = (await register("alice")).body.device_token;
    await h.db.run(
      "UPDATE users SET email = 'alice@example.com', email_verified_at = 1 WHERE username = 'alice'",
    );
    await post("192.0.2.4", "reset/start", { email: "alice@example.com" });
    const reset = await post("192.0.2.4", "reset/confirm", {
      email: "alice@example.com",
      token: h.email.sent.at(-1)!.message.code,
      password: NEW_PASSWORD,
    });
    expect(reset.body).toMatchObject({ ok: true, password_reset: true });
    await lockOut("alice");
    expect((await login("192.0.2.5", "alice", NEW_PASSWORD, old)).status).toBe(429);
    expect((await login("192.0.2.6", "alice", NEW_PASSWORD, reset.body.device_token)).status).toBe(200);
  });
});
