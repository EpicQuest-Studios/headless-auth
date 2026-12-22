import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  derivePairwiseSub,
  openSecret,
  totpCode,
  totpStep,
  userIdBytes,
  uuidv7,
} from "@headless-auth/crypto";
import {
  confirmTotpCredential,
  getTotpCredential,
  insertCredential,
  insertUser,
  upsertPendingTotpCredential,
} from "@headless-auth/db";
import { createAuthEmailComposer } from "../src/lib/email-copy.js";
import { parseEmailTemplates } from "../src/lib/email-templates.js";
import {
  createEmailHarness,
  jsonRequest,
  mintAccountToken,
  operatorAuth,
  type EmailHarness,
} from "./helpers.js";

const PASSWORD = "correct horse battery staple";

async function seedUser(h: EmailHarness, input: { email?: string; verified?: boolean } = {}) {
  const id = uuidv7();
  const sub = derivePairwiseSub(h.env.APP_SUB_PEPPER, h.env.CLIENT_ID, userIdBytes(id));
  await insertUser(h.db, {
    id,
    pairwiseSub: sub,
    email: input.email ?? null,
    emailVerifiedAt: input.email && input.verified !== false ? Date.now() : null,
  });
  return { id, sub };
}

async function seedPasskey(h: EmailHarness, userId: string) {
  const credentialId = randomBytes(16).toString("base64url");
  await insertCredential(h.db, {
    id: uuidv7(),
    userId,
    credentialId,
    publicKey: new Uint8Array([1]),
    counter: 0,
    transports: [],
    aaguid: null,
    backupEligible: null,
    backupState: null,
    deviceName: null,
  });
  return credentialId;
}

const asBackend = (h: EmailHarness, sub: string) => ({
  client_id: h.env.CLIENT_ID,
  client_secret: h.env.CLIENT_SECRET,
  sub,
});

async function verifyEmail(h: EmailHarness, sub: string, email: string) {
  const start = await jsonRequest(h.app, "/v1/inline/email/verify/start", {
    ...asBackend(h, sub),
    email,
  });
  expect(start.status).toBe(202);
  const token = h.email.sent.at(-1)!.message.code;
  const confirm = await jsonRequest(h.app, "/v1/inline/email/verify/confirm", {
    ...asBackend(h, sub),
    email,
    token,
  });
  expect(confirm.status).toBe(200);
}

const kindsTo = (h: EmailHarness, to: string) =>
  h.email.sent.filter(({ message }) => message.to === to).map(({ kind }) => kind);

describe("security notices", () => {
  it("tells the old address when the email changes, without naming the new one", async () => {
    const h = await createEmailHarness({ EMAIL_LINK_URL: "https://app.example.com/auth" });
    const { sub } = await seedUser(h, { email: "old@example.com" });
    await verifyEmail(h, sub, "new@example.com");

    expect(kindsTo(h, "old@example.com")).toEqual(["email_changed"]);
    expect(kindsTo(h, "new@example.com")).toEqual(["verify_email"]);
    const { message } = h.email.sent.at(-1)!;
    expect(message.code).toBeUndefined();
    expect(message.link).toBeUndefined();
    expect(message.html).not.toContain("<a ");
    expect(message.text + message.html).not.toContain("new@example.com");
  });

  it("sends nothing when an address is added or confirmed again", async () => {
    const h = await createEmailHarness();
    const { sub } = await seedUser(h);
    await verifyEmail(h, sub, "first@example.com");
    await verifyEmail(h, sub, "first@example.com");
    expect(kindsTo(h, "first@example.com")).toEqual(["verify_email", "verify_email"]);
  });

  it("reports a password that was set and one that was reset", async () => {
    const h = await createEmailHarness();
    const { sub } = await seedUser(h, { email: "a@example.com" });
    const set = await jsonRequest(h.app, "/v1/inline/password/set", {
      ...asBackend(h, sub),
      password: PASSWORD,
    });
    expect(set.status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual(["password_changed"]);

    await jsonRequest(h.app, "/v1/inline/password/reset/start", { email: "a@example.com" });
    const reset = await jsonRequest(h.app, "/v1/inline/password/reset/confirm", {
      email: "a@example.com",
      token: h.email.sent.at(-1)!.message.code,
      password: `${PASSWORD} again`,
    });
    expect(reset.status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual([
      "password_changed",
      "password_reset",
      "password_changed",
    ]);
  });

  it("reports a removed passkey, whoever removed it, and nothing when the removal failed", async () => {
    const h = await createEmailHarness();
    const user = await seedUser(h, { email: "a@example.com" });
    const [first, second] = [await seedPasskey(h, user.id), await seedPasskey(h, user.id)];
    const own = await h.app.request(`http://test.local/v1/inline/account/credentials/${first}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${await mintAccountToken(h, { sub: user.sub })}` },
    });
    expect(own.status).toBe(200);
    const remove = () =>
      h.app.request(`http://test.local/v1/users/${user.sub}/credentials/${second}`, {
        method: "DELETE",
        headers: { authorization: operatorAuth(h) },
      });
    expect((await remove()).status).toBe(200);
    expect((await remove()).status).toBe(404);
    expect(kindsTo(h, "a@example.com")).toEqual(["passkey_removed", "passkey_removed"]);
  });

  it("reports that two-step sign-in was turned off", async () => {
    const h = await createEmailHarness();
    const user = await seedUser(h, { email: "a@example.com" });
    await upsertPendingTotpCredential(h.db, { userId: user.id, secret: "sealed" });
    await confirmTotpCredential(h.db, user.id, "sealed", 1);
    const reset = await h.app.request(`http://test.local/v1/users/${user.sub}/totp`, {
      method: "DELETE",
      headers: { authorization: operatorAuth(h) },
    });
    expect(reset.status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual(["totp_disabled"]);
  });

  it("reports that two-step sign-in was turned on and recovery codes were replaced", async () => {
    const h = await createEmailHarness({ TOTP_ENABLED: true });
    const user = await seedUser(h, { email: "a@example.com" });
    const headers = { authorization: `Bearer ${await mintAccountToken(h, { sub: user.sub })}` };
    const post = (path: string, body: unknown = {}) =>
      jsonRequest(h.app, `/v1/inline/account/${path}`, body, { headers });

    expect((await post("totp/enroll")).status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual([]);
    const { secret } = (await getTotpCredential(h.db, user.id))!;
    const opened = openSecret(secret, h.env.TOTP_ENCRYPTION_KEY, {
      context: "totp-secret",
      aad: user.id,
    });
    const code = totpCode(opened, totpStep(Date.now()));
    expect((await post("totp/confirm", { code })).status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual(["totp_enabled"]);

    expect((await post("recovery-codes/rotate")).status).toBe(200);
    expect(kindsTo(h, "a@example.com")).toEqual(["totp_enabled", "recovery_codes_rotated"]);
  });

  it("never writes to an address that is missing or unverified", async () => {
    const h = await createEmailHarness();
    for (const input of [{}, { email: "typo@example.com", verified: false }]) {
      const { sub } = await seedUser(h, input);
      const set = await jsonRequest(h.app, "/v1/inline/password/set", {
        ...asBackend(h, sub),
        password: PASSWORD,
      });
      expect(set.status).toBe(200);
    }
    expect(h.email.sent).toEqual([]);
  });

  it("can be reworded, but has no code, expiry or button to configure", async () => {
    const h = await createEmailHarness({ EMAIL_BRAND_NAME: "Acme" });
    const composer = createAuthEmailComposer(
      h.env,
      parseEmailTemplates({ password_changed: { subject: "{{brand}}: neues Passwort" } }),
    );
    const message = composer.notice({ kind: "password_changed", to: "a@example.com" });
    expect(message.subject).toBe("Acme: neues Passwort");
    expect(message.text).toContain("If this wasn't you");

    for (const template of [
      { body: "Valid for {{expires_minutes}} minutes" },
      { button: true },
      { button_label: "Open" },
      { link_url: "https://app.example.com" },
    ]) {
      expect(() => parseEmailTemplates({ password_changed: template })).toThrow(/password_changed/);
    }
  });
});
