import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getUserByUsername } from "@headless-auth/db";
import {
  createEmailHarness,
  createTestHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

const ORIGIN = "http://localhost:4000";
const GOOD = "correct horse battery staple";

let h: EmailHarness;
let dir: string | undefined;
afterEach(async () => {
  await h?.db.close();
  if (dir) rmSync(dir, { recursive: true });
  dir = undefined;
});

const send = async (path: string, body: unknown, headers: Record<string, string> = {}) => {
  const res = await jsonRequest(h.app, path, body, { origin: ORIGIN, headers });
  const json = (await res.json()) as { error?: { code: string } } & Record<string, unknown>;
  return { status: res.status, code: json.error?.code, body: json };
};
const register = (username: string, password: string) =>
  send("/v1/inline/password/register", {
    redirect_uri: `${ORIGIN}/callback`,
    code_challenge: pkcePair().challenge,
    username,
    password,
  });
const refused = { status: 400, code: "password_too_common" };

describe("common passwords", () => {
  it("are refused at sign-up, including the username and service name", async () => {
    h = await createEmailHarness({ RP_NAME: "Acme Bank" });
    for (const password of ["password1234", "marianne2025", "acmebank1234"]) {
      expect(await register("marianne", password), password).toMatchObject(refused);
    }
    expect(await getUserByUsername(h.db, "marianne")).toBeUndefined();
    expect((await register("marianne", GOOD)).status).toBe(201);
  });

  it("are refused when setting a password, against the stored and the new username", async () => {
    h = await createEmailHarness();
    await register("marianne", GOOD);
    const sub = (await getUserByUsername(h.db, "marianne"))!.pairwise_sub!;
    const auth = { authorization: `Bearer ${await mintAccountToken(h, { sub })}` };
    const set = (body: object) => send("/v1/inline/password/set", body, auth);
    expect(await set({ password: "password1234" })).toMatchObject(refused);
    expect(await set({ password: "marianne2025" })).toMatchObject(refused);
    expect(await set({ username: "katarina", password: "katarina2025" })).toMatchObject(refused);
    expect((await set({ password: "tricycle-harbour-98" })).status).toBe(200);
  });

  it("are refused at reset without using up the code", async () => {
    h = await createEmailHarness();
    await register("marianne", GOOD);
    await h.db.run("UPDATE users SET email = 'm.kovac@example.com', email_verified_at = 1");
    await send("/v1/inline/password/reset/start", { email: "m.kovac@example.com" });
    const token = h.email.sent.at(-1)!.message.code;
    const confirm = (password: string) =>
      send("/v1/inline/password/reset/confirm", { email: "m.kovac@example.com", token, password });
    expect(await confirm("password1234")).toMatchObject(refused);
    expect(await confirm("kovac1234567")).toMatchObject(refused);
    expect(await confirm("marianne2025")).toMatchObject(refused);
    expect((await confirm("tricycle-harbour-98")).status).toBe(200);
  });

  it("are refused when an operator creates a user", async () => {
    h = await createEmailHarness();
    const create = (password: string) =>
      send("/v1/users", { username: "marianne", password }, { authorization: operatorAuth(h) });
    expect(await create("marianne2025")).toMatchObject(refused);
    expect((await create(GOOD)).status).toBe(201);
  });
});

describe("PASSWORD_BLOCKLIST_FILE", () => {
  it("adds passwords, one per line", async () => {
    dir = mkdtempSync(join(tmpdir(), "headless-auth-blocklist-"));
    const file = join(dir, "blocklist.txt");
    writeFileSync(file, "Tricycle-Harbour-98\r\n\nunrelated entry\n");
    h = await createEmailHarness({ PASSWORD_BLOCKLIST_FILE: file });
    expect(await register("marianne", "tricycle-harbour-98")).toMatchObject(refused);
    expect((await register("marianne", GOOD)).status).toBe(201);
  });

  it("stops start-up when the file cannot be read", async () => {
    await expect(
      createTestHarness({ PASSWORD_BLOCKLIST_FILE: "/nonexistent/list.txt" }),
    ).rejects.toThrow("PASSWORD_BLOCKLIST_FILE /nonexistent/list.txt could not be read");
  });
});
