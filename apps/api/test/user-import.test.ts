import { argon2Sync } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  getPasswordCredentialByUserId,
  getUserByUsername,
  pruneExpired,
} from "@headless-auth/db";
import {
  createEmailHarness,
  jsonRequest,
  operatorAuth,
  pkcePair,
  type EmailHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const REDIRECT_URI = `${RP_ORIGIN}/callback`;
const PASSWORD = "correct horse battery staple";
// bcrypt of "U*U"
const BCRYPT_HASH = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";

interface ImportResponse {
  created: number;
  conflicts: number;
  invalid: number;
  results: { index: number; ref?: string; status: string; sub?: string; code?: string }[];
}

describe("creating and importing users", () => {
  let h: EmailHarness;
  beforeEach(async () => {
    h = await createEmailHarness({ REGISTRATION_MODE: "closed" });
  });
  afterEach(async () => {
    await h.db.close();
  });

  const operator = (path: string, body: unknown) =>
    jsonRequest(h.app, path, body, { headers: { authorization: operatorAuth(h) } });
  const importUsers = async (users: unknown[]) => {
    const res = await operator("/v1/users/import", { users });
    expect(res.status).toBe(200);
    return (await res.json()) as ImportResponse;
  };
  const errorCode = async (res: Response) =>
    ((await res.json()) as { error: { code: string } }).error.code;
  const login = (identifier: string, password: string) =>
    jsonRequest(
      h.app,
      "/v1/inline/password/login",
      { identifier, password, redirect_uri: REDIRECT_URI, code_challenge: pkcePair().challenge },
      { origin: RP_ORIGIN },
    );
  const storedHash = async (username: string) => {
    const user = await getUserByUsername(h.db, username);
    return getPasswordCredentialByUserId(h.db, user!.id);
  };

  it("creates a user who can sign in, even while registration is closed", async () => {
    const res = await operator("/v1/users", {
      username: "Alice",
      email: "Alice@Example.com",
      email_verified: true,
      password: PASSWORD,
    });
    expect(res.status).toBe(201);
    const body = (await res.json()) as { sub: string };
    expect(body).toEqual({
      sub: expect.any(String),
      kind: "human",
      username: "alice",
      email: "alice@example.com",
      emailVerified: true,
      status: "active",
    });
    expect((await getUserByUsername(h.db, "alice"))?.pairwise_sub).toBe(body.sub);
    expect((await login("alice", PASSWORD)).status).toBe(200);
    expect((await login("alice@example.com", PASSWORD)).status).toBe(200);
  });

  it("rejects users who could never sign in, and unverified emails", async () => {
    const cases: [Record<string, unknown>, number, string][] = [
      [{ username: "nologin" }, 400, "no_sign_in_method"],
      [{ password: PASSWORD }, 400, "no_sign_in_method"],
      [{ email: "a@example.com", password: PASSWORD }, 400, "email_not_verified"],
      [{ username: "weak", password: "short" }, 400, "password_too_weak"],
      [{ username: "bad name", password: PASSWORD }, 400, "bad_request"],
      [{ username: "both", password: PASSWORD, password_hash: BCRYPT_HASH }, 400, "bad_request"],
      [{ username: "md5", password_hash: "5f4dcc3b5aa765d61d8327deb882cf99" }, 400, "unsupported_password_hash"],
    ];
    for (const [body, status, code] of cases) {
      const res = await operator("/v1/users", body);
      expect([res.status, await errorCode(res)], JSON.stringify(body)).toEqual([status, code]);
    }
  });

  it("does not count a sign-in method the server has switched off", async () => {
    await h.db.close();
    h = await createEmailHarness({ EMAIL_AUTH_ENABLED: false });
    const res = await operator("/v1/users", { email: "a@example.com", email_verified: true });
    expect(await errorCode(res)).toBe("no_sign_in_method");
  });

  it("reports a taken username or email", async () => {
    const user = { username: "alice", email: "alice@example.com", email_verified: true };
    expect((await operator("/v1/users", user)).status).toBe(201);
    const username = await operator("/v1/users", { username: "ALICE", password: PASSWORD });
    expect([username.status, await errorCode(username)]).toEqual([409, "username_taken"]);
    const email = await operator("/v1/users", { ...user, username: "other" });
    expect([email.status, await errorCode(email)]).toEqual([409, "email_taken"]);
  });

  it("imports row by row and maps your IDs to subs", async () => {
    const rows = [
      { ref: "42", username: "alice", password_hash: BCRYPT_HASH },
      { ref: "43", email: "bob@example.com", email_verified: true },
      { ref: "44", username: "alice", password_hash: BCRYPT_HASH },
      { ref: "45", username: "carol", password: PASSWORD },
      { ref: "46", email: "dave@example.com" },
      "not an object",
    ];
    const report = await importUsers(rows);
    expect(report).toMatchObject({ created: 2, conflicts: 1, invalid: 3 });
    expect(report.results).toMatchObject([
      { index: 0, ref: "42", status: "created", sub: expect.any(String) },
      { index: 1, ref: "43", status: "created", sub: expect.any(String) },
      { index: 2, ref: "44", status: "conflict", code: "username_taken" },
      { index: 3, ref: "45", status: "invalid", code: "bad_request" },
      { index: 4, ref: "46", status: "invalid", code: "email_not_verified" },
      { index: 5, status: "invalid", code: "bad_request" },
    ]);
    expect((await getUserByUsername(h.db, "alice"))?.pairwise_sub).toBe(report.results[0]!.sub);

    // Running the same file again changes nothing.
    expect(await importUsers(rows)).toMatchObject({ created: 0, conflicts: 3, invalid: 3 });
  });

  it("signs imported bcrypt users in and moves them to argon2id", async () => {
    await importUsers([{ username: "alice", password_hash: BCRYPT_HASH }]);
    expect((await login("alice", "wrong")).status).toBe(401);
    expect((await storedHash("alice"))?.algorithm).toBe("bcrypt");

    expect((await login("alice", "U*U")).status).toBe(200);
    const upgraded = await storedHash("alice");
    expect(upgraded?.algorithm).toBe("argon2id");
    expect(upgraded?.password_hash).toMatch(/^\$argon2id\$/);
    expect((await login("alice", "U*U")).status).toBe(200);
    expect((await login("alice", "wrong")).status).toBe(401);
  });

  it("replaces a weak imported argon2id hash at the next sign-in, and refuses a costly one", async () => {
    const salt = Buffer.alloc(16, 7);
    const derived = argon2Sync("argon2id", {
      message: "old password",
      nonce: salt,
      parallelism: 1,
      tagLength: 32,
      memory: 1024,
      passes: 1,
    });
    const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");
    const phc = (settings: string) => `$argon2id$v=19$${settings}$${b64(salt)}$${b64(derived)}`;
    const report = await importUsers([
      { username: "alice", password_hash: phc("m=1024,t=1,p=1") },
      { username: "bob", password_hash: phc("m=1048576,t=64,p=1") },
    ]);
    expect(report.results).toMatchObject([
      { status: "created" },
      { status: "invalid", code: "unsupported_password_hash" },
    ]);

    expect((await login("alice", "wrong")).status).toBe(401);
    expect((await storedHash("alice"))?.password_hash).toContain("$m=1024,");
    expect((await login("alice", "old password")).status).toBe(200);
    expect((await storedHash("alice"))?.password_hash).toContain("$m=19456,t=2,p=1$");
    expect((await login("alice", "old password")).status).toBe(200);
  });

  it("keeps imported users out of the orphan cleanup", async () => {
    await importUsers([
      { username: "alice", password_hash: BCRYPT_HASH },
      { email: "bob@example.com", email_verified: true },
    ]);
    const inTwoDays = Date.now() + 2 * 24 * 60 * 60 * 1000;
    expect((await pruneExpired(h.db, inTwoDays)).orphanUsers).toBe(0);
  });

  it("never echoes or audits what was imported", async () => {
    const res = await operator("/v1/users/import", {
      users: [
        { ref: "1", username: "alice", email: "alice@example.com", email_verified: true, password_hash: BCRYPT_HASH },
        { ref: "2", username: "alice", email: "alice@example.com", email_verified: true, password_hash: BCRYPT_HASH },
        { ref: "3", username: "bob", password_hash: "secret-legacy-hash" },
      ],
    });
    const audit = await h.app.request("http://test.local/v1/audit?action=user.created", {
      headers: { authorization: operatorAuth(h) },
    });
    const auditText = await audit.text();
    expect((JSON.parse(auditText) as { events: unknown[] }).events).toHaveLength(1);
    const text = (await res.text()) + auditText;
    for (const secret of ["alice@example.com", BCRYPT_HASH, "secret-legacy-hash"]) {
      expect(text).not.toContain(secret);
    }
  });

  it("accepts a full batch, but not more users or bytes than the limits", async () => {
    const row = (i: number) => ({
      ref: `${i}`.padEnd(256, "x"),
      username: `user-${i}`,
      password_hash: BCRYPT_HASH,
    });
    const batch = Array.from({ length: 500 }, (_, i) => row(i));
    expect(JSON.stringify(batch).length).toBeGreaterThan(64 * 1024);
    expect((await importUsers(batch)).created).toBe(500);
    expect((await operator("/v1/users/import", { users: [...batch, row(500)] })).status).toBe(400);
    expect((await operator("/v1/users/import", { users: [] })).status).toBe(400);
    const tooBig = { users: [{ ref: "x".repeat(1024 * 1024) }] };
    expect((await operator("/v1/users/import", tooBig)).status).toBe(413);
    // The larger limit applies to the import only.
    expect((await operator("/v1/users", { username: "x".repeat(70_000) })).status).toBe(413);
  });

  it("requires the operator token", async () => {
    for (const path of ["/v1/users", "/v1/users/import"]) {
      const res = await jsonRequest(h.app, path, { username: "alice", password: PASSWORD });
      expect(res.status).toBe(401);
    }
  });
});
