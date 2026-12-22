import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { derivePairwiseSub, userIdBytes, uuidv7 } from "@headless-auth/crypto";
import { getUserByEmail, insertUser, listUsers } from "@headless-auth/db";
import {
  createEmailHarness,
  createTestHarness,
  jsonRequest,
  pkcePair,
  type EmailHarness,
  type TestHarness,
} from "./helpers.js";

const RP_ORIGIN = "http://localhost:4000";
const OWNER = "owner@example.com";
const FREE = "nobody@example.com";

async function seedOwner(h: TestHarness, status = "active") {
  const id = uuidv7();
  const pairwiseSub = derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(id));
  await insertUser(h.db, { id, pairwiseSub, email: OWNER, emailVerifiedAt: Date.now(), status });
  return { id, sub: pairwiseSub };
}

const register = (h: TestHarness, email: string, extra: Record<string, unknown> = {}) =>
  jsonRequest(
    h.app,
    "/v1/inline/password/register",
    {
      email,
      password: "correct horse battery staple",
      redirect_uri: `${RP_ORIGIN}/callback`,
      code_challenge: pkcePair().challenge,
      ...extra,
    },
    { origin: RP_ORIGIN, headers: { "x-real-ip": "198.51.100.1" } },
  );

/** What the caller can see, with the random parts blanked out. */
async function visible(res: Response) {
  const body = (await res.json()) as Record<string, unknown>;
  return {
    status: res.status,
    body: {
      ...body,
      code: typeof body.code,
      device_token: typeof body.device_token,
      redirect: String(body.redirect).replace(/code=[^&]+/, "code="),
    },
  };
}

describe("a taken email address", () => {
  let h: EmailHarness;
  beforeEach(async () => {
    h = await createEmailHarness();
  });
  afterEach(async () => {
    await h.db.close();
  });
  const mails = () => h.email.sent.map(({ kind, message }) => [kind, message.to]);

  it("gives sign-up the same answer as a free one and mails the owner", async () => {
    const owner = await seedOwner(h);
    const taken = await visible(await register(h, OWNER, { username: "alice" }));
    const free = await visible(await register(h, FREE, { username: "bobby" }));
    expect(taken).toEqual(free);
    expect(taken).toMatchObject({ status: 201, body: { email_verification_required: true } });
    expect(mails()).toEqual([
      ["address_in_use", OWNER],
      ["verify_email", FREE],
    ]);
    expect(h.email.sent[0]!.message.code).toBeUndefined();

    expect((await getUserByEmail(h.db, OWNER))!.id).toBe(owner.id);
    expect((await listUsers(h.db)).find((user) => user.username === "alice")!.email).toBeNull();
  });

  it("leaves the same rows behind, so a later look cannot tell either", async () => {
    await seedOwner(h);
    await register(h, OWNER);
    await register(h, FREE);
    const rows = await h.db.all<{ email: string; purpose: string }>(
      "SELECT email, purpose FROM email_verifications ORDER BY email",
    );
    expect(rows).toEqual([
      { email: FREE, purpose: "verify_email" },
      { email: OWNER, purpose: "verify_email" },
    ]);
  });

  it("gives a verification start the same answer and mails the owner", async () => {
    await seedOwner(h);
    await register(h, FREE, { username: "alice" });
    const caller = (await listUsers(h.db)).find((user) => user.username === "alice")!;
    h.email.sent.length = 0;
    const start = (email: string) =>
      jsonRequest(h.app, "/v1/inline/email/verify/start", {
        client_id: h.env.CLIENT_ID,
        client_secret: h.env.CLIENT_SECRET,
        sub: caller.pairwise_sub,
        email,
      });
    for (const email of [OWNER, "other@example.com"]) {
      const res = await start(email);
      expect([res.status, await res.json()]).toEqual([202, { ok: true }]);
    }
    expect(mails()).toEqual([
      ["address_in_use", OWNER],
      ["verify_email", "other@example.com"],
    ]);
  });

  it("still says when a username is taken", async () => {
    expect((await register(h, OWNER, { username: "alice" })).status).toBe(201);
    const again = await register(h, FREE, { username: "alice" });
    expect(again.status).toBe(409);
    expect(((await again.json()) as { error: { code: string } }).error.code).toBe("username_taken");
  });
});

it("mails the owner at most once a day about their address", async () => {
  const h = await createEmailHarness({}, { rateLimiter: true });
  await seedOwner(h);
  for (let i = 0; i < 3; i += 1) expect((await register(h, OWNER)).status).toBe(201);
  expect(h.email.sent.map(({ kind }) => kind)).toEqual(["address_in_use"]);
});

it("ignores the address when email sign-in is off, taken or not", async () => {
  const h = await createTestHarness({ PASSWORD_AUTH_ENABLED: true });
  await seedOwner(h);
  const taken = await visible(await register(h, OWNER, { username: "alice" }));
  const free = await visible(await register(h, FREE, { username: "bobby" }));
  expect(taken).toEqual(free);
  expect(taken).toMatchObject({ status: 201, body: { email_verification_required: false } });
});
