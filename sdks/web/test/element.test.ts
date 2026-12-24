// @vitest-environment happy-dom
// @vitest-environment-options {"happyDOM":{"url":"https://rp.test/"}}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SDK_VERSION, type HeadlessAuthLogin } from "../src/index.js";

type Reply = [status: number, body: unknown];

const done = { ok: true, code: "pkc_1", redirect: "https://rp.test/callback?code=pkc_1" };
const totp = { ok: true, totp_required: true, totp_token: "tt_1", expires_in: 300 };
const failure = (code: string): unknown => ({ error: { code, message: `${code} message` } });
const everything = {
  methods: ["passkey", "password", "email"],
  registration: "open",
  password_min_length: 12,
  login_pow: false,
};
const creation = {
  requestId: "r",
  bindToken: "b",
  options: { challenge: "AAAA", rp: { name: "RP" }, user: { id: "AAAA", name: "x", displayName: "x" } },
};
const credential = {
  toJSON: () => ({ id: "cred" }),
};

let replies: Record<string, Reply[]>;
let sent: { path: string; body: Record<string, unknown> }[];
let events: { type: string; detail: Record<string, unknown> }[];
let element: HeadlessAuthLogin;

const root = () => element.shadowRoot!;
const visible = <T extends HTMLElement>(selector: string) => [...root().querySelectorAll<T>(selector)];

// Hashing is the only work here that leaves the thread, so a busy machine can take any time over it.
let hashes = 0;
let hashing = 0;
const digest = crypto.subtle.digest.bind(crypto.subtle);
crypto.subtle.digest = async (...args: Parameters<SubtleCrypto["digest"]>) => {
  hashes += 1;
  hashing += 1;
  return digest(...args).finally(() => (hashing -= 1));
};
/** Waits until the element has nothing left to do: a pause in which no hash ran. */
async function settle() {
  let before: number;
  do {
    before = hashes;
    await new Promise((resolve) => setTimeout(resolve, 20));
  } while (hashing > 0 || hashes !== before);
}

function field(label: string): HTMLInputElement {
  const match = visible<HTMLLabelElement>("label").find((el) => el.textContent === label);
  const input = match && root().getElementById(match.htmlFor);
  if (!input) throw new Error(`no field "${label}" in: ${labels().join(", ")}`);
  return input as HTMLInputElement;
}
const labels = () => visible("label").map((el) => el.textContent);
const buttons = () => visible("button").map((el) => el.textContent);
function button(text: string): HTMLButtonElement {
  const match = visible<HTMLButtonElement>("button").find((el) => el.textContent === text);
  if (!match) throw new Error(`no button "${text}" in: ${buttons().join(", ")}`);
  return match;
}
async function press(text: string) {
  button(text).click();
  await settle();
}
const type = (label: string, value: string) => {
  field(label).value = value;
};
const alertText = () => root().querySelector('[role="alert"]')!.textContent;
const statusText = () => root().querySelector('[role="status"]')!.textContent;
const focused = () => root().activeElement as HTMLElement | null;

async function mount(config: Reply | Reply[], attributes: Record<string, string> = {}) {
  replies.config = (typeof config[0] === "number" ? [config] : config) as Reply[];
  element = document.createElement("headless-auth-login") as HeadlessAuthLogin;
  for (const [name, value] of Object.entries({
    "api-url": "http://api.test",
    "client-id": "default",
    ...attributes,
  })) {
    element.setAttribute(name, value);
  }
  for (const name of ["success", "error"]) {
    element.addEventListener(`headless-auth-${name}`, (event) => {
      event.preventDefault(); // stay on the page
      events.push({ type: name, detail: (event as CustomEvent).detail });
    });
  }
  document.body.append(element);
  await settle();
}

beforeEach(() => {
  replies = {};
  sent = [];
  events = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    const path = new URL(url).pathname.replace("/v1/inline/", "");
    if (path !== "config") sent.push({ path, body: JSON.parse(String(init.body)) });
    const reply = replies[path]?.shift();
    if (!reply) throw new Error(`unexpected request to ${path}`);
    return new Response(JSON.stringify(reply[1]), { status: reply[0] });
  });
  vi.stubGlobal("PublicKeyCredential", class {});
  vi.stubGlobal("navigator", {
    credentials: { create: async () => credential, get: async () => credential },
  });
});
afterEach(() => {
  element.remove();
  vi.unstubAllGlobals();
});

describe("what it offers", () => {
  it("shows only a passkey button when passkeys are the only method", async () => {
    await mount([200, { ...everything, methods: ["passkey"] }]);
    expect(labels()).toEqual([]);
    expect(buttons()).toEqual(["Sign in with a passkey", "Create an account", "Lost your passkey?"]);
  });

  it("shows every enabled method with autocomplete hints for password managers", async () => {
    await mount([200, everything]);
    expect(field("Username or email").autocomplete).toContain("username");
    expect(field("Password").autocomplete).toBe("current-password");
    expect(buttons()).toEqual(
      expect.arrayContaining(["Sign in", "Forgot password?", "Email me a code", "Sign in with a passkey"]),
    );
  });

  it("can be narrowed with the methods attribute", async () => {
    await mount([200, everything], { methods: "password" });
    expect(buttons()).not.toContain("Sign in with a passkey");
    expect(buttons()).not.toContain("Email me a code");
    expect(labels()).toEqual(["Username or email", "Password"]);
  });

  it("offers no sign-up when registration is closed", async () => {
    await mount([200, { ...everything, registration: "closed" }]);
    expect(buttons()).not.toContain("Create an account");
  });

  it("tells the developer when the SDK and the server have different versions", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await mount([200, { ...everything, version: SDK_VERSION }]);
    element.remove();
    await mount([200, everything]);
    expect(warn).not.toHaveBeenCalled();
    element.remove();
    await mount([200, { ...everything, version: "99.0.0" }]);
    expect(warn).toHaveBeenCalledOnce();
    expect(warn.mock.calls[0]![0]).toMatch(`${SDK_VERSION} but the server is 99.0.0`);
    expect(alertText()).toBe("");
    warn.mockRestore();
  });

  it("explains a failed load and lets the user retry", async () => {
    await mount([
      [500, failure("internal")],
      [200, everything],
    ]);
    const message = "Something went wrong. Try again.";
    expect(alertText()).toBe(message);
    expect(events).toEqual([{ type: "error", detail: { message, code: "internal" } }]);
    await press("Try again");
    expect(alertText()).toBe("");
    expect(labels()).toContain("Password");
  });

  it("leaves the page's focus alone until the user acts", async () => {
    await mount([200, everything]);
    expect(focused()).toBeNull();
    await press("Create an account");
    expect(focused()).toBe(field("Account name (optional)"));
  });
});

describe("password", () => {
  it("signs in once, even when submitted twice", async () => {
    await mount([200, everything]);
    replies["password/login"] = [[200, done]];
    type("Username or email", "alice");
    type("Password", "secret");
    button("Sign in").click();
    button("Sign in").click();
    await settle();
    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({ path: "password/login", body: { identifier: "alice", password: "secret" } });
    expect(events).toMatchObject([{ type: "success", detail: { code: "pkc_1" } }]);
  });

  it("announces a wrong password and returns to the field", async () => {
    await mount([200, everything]);
    replies["password/login"] = [[401, failure("invalid_credentials")]];
    type("Username or email", "alice");
    type("Password", "wrong");
    await press("Sign in");
    expect(alertText()).toBe("That username or password isn’t right.");
    expect(focused()).toBe(field("Password"));
    expect(field("Password").getAttribute("aria-invalid")).toBe("true");
    expect(events).toMatchObject([{ type: "error", detail: { code: "invalid_credentials" } }]);
  });

  it("creates an account and passes on that the email is unverified", async () => {
    await mount([200, { ...everything, registration: "invite" }], { "invite-token": "pki_1" });
    replies["password/register"] = [[201, { ...done, email_verification_required: true }]];
    await press("Create an account");
    await press("Use a password instead");
    expect(field("Invite token").value).toBe("pki_1");
    expect(field("Password").autocomplete).toBe("new-password");
    expect(field("Password").minLength).toBe(12);
    type("Username", "alice");
    type("Email (optional)", "a@example.com");
    type("Password", "correct horse battery");
    await press("Create account");
    expect(sent[0]).toMatchObject({
      path: "password/register",
      body: { username: "alice", email: "a@example.com", invite_token: "pki_1" },
    });
    expect(events).toMatchObject([{ type: "success", detail: { emailVerificationRequired: true } }]);
  });

  it("resets a forgotten password, then asks to sign in", async () => {
    await mount([200, everything]);
    replies["password/reset/start"] = [[202, { ok: true }]];
    replies["password/reset/confirm"] = [[200, { ok: true, password_reset: true }]];
    await press("Forgot password?");
    type("Email", "a@example.com");
    await press("Send reset code");
    expect(statusText()).toMatch(/if .*a@example\.com.* has an account/i);
    expect(focused()).toBe(field("Code from the email"));
    type("Code from the email", "prt_1");
    type("New password", "correct horse battery");
    await press("Set new password");
    expect(sent[1]).toMatchObject({
      path: "password/reset/confirm",
      body: { email: "a@example.com", token: "prt_1", password: "correct horse battery" },
    });
    expect(statusText()).toMatch(/password changed/i);
    expect(buttons()).toContain("Sign in");
    expect(events).toEqual([]);
  });

  it("can reveal the password and hides it again on submit", async () => {
    await mount([200, everything]);
    replies["password/login"] = [[401, failure("invalid_credentials")]];
    type("Username or email", "alice");
    type("Password", "wrong");
    await press("Show");
    expect(field("Password").type).toBe("text");
    await press("Sign in");
    expect(field("Password").type).toBe("password");
  });
});

describe("second factor", () => {
  const reachTotp = async () => {
    await mount([200, everything]);
    replies["password/login"] = [[200, totp]];
    type("Username or email", "alice");
    type("Password", "secret");
    await press("Sign in");
  };

  it("asks for the authenticator code", async () => {
    await reachTotp();
    expect(events).toEqual([]);
    expect(field("Authenticator code").autocomplete).toBe("one-time-code");
    expect(focused()).toBe(field("Authenticator code"));
    replies["totp/verify"] = [
      [401, failure("invalid_code")],
      [200, done],
    ];
    type("Authenticator code", "000000");
    await press("Verify");
    expect(alertText()).toBe("That code isn’t right, or it has expired.");
    type("Authenticator code", "123456");
    await press("Verify");
    expect(alertText()).toBe("");
    expect(sent[2]).toMatchObject({ path: "totp/verify", body: { totp_token: "tt_1", code: "123456" } });
    expect(events.at(-1)).toMatchObject({ type: "success", detail: { code: "pkc_1" } });
  });

  it("accepts a recovery code instead", async () => {
    await reachTotp();
    replies["totp/verify"] = [[200, done]];
    await press("Use a recovery code");
    type("Recovery code", "pkr-1234");
    await press("Verify");
    expect(sent[1]!.body).toMatchObject({ recovery_code: "pkr-1234" });
    expect(events).toMatchObject([{ type: "success" }]);
  });

  it("starts over when the attempt has expired", async () => {
    await reachTotp();
    replies["totp/verify"] = [[401, failure("invalid_totp_token")]];
    type("Authenticator code", "123456");
    await press("Verify");
    expect(labels()).toContain("Password");
    expect(alertText()).toBe("That took too long. Sign in again.");
  });
});

describe("email code", () => {
  it("sends a code and signs in with it", async () => {
    await mount([200, { ...everything, methods: ["passkey", "email"] }]);
    replies["email/login/start"] = [[202, { ok: true }]];
    replies["email/login/confirm"] = [[200, done]];
    type("Email", "a@example.com");
    await press("Email me a code");
    expect(statusText()).toMatch(/if .*a@example\.com.* has an account/i);
    type("Code from the email", "eml_1");
    await press("Sign in");
    expect(sent.map(({ path }) => path)).toEqual(["email/login/start", "email/login/confirm"]);
    expect(events).toMatchObject([{ type: "success", detail: { code: "pkc_1" } }]);
  });
});

describe("passkey", () => {
  it("names the new passkey and shows recovery codes before finishing", async () => {
    await mount([200, { ...everything, methods: ["passkey"] }]);
    replies["register/options"] = [[201, creation]];
    replies["register/verify"] = [[200, { ...done, recoveryCodes: ["pkr-1", "pkr-2"] }]];
    await press("Create an account");
    type("Account name (optional)", "Alice");
    await press("Create passkey");
    expect(sent[0]!.body).toMatchObject({ account_name: "Alice" });
    expect(root().textContent).toContain("pkr-2");
    expect(events).toEqual([]);
    expect(button("Continue").disabled).toBe(true);
    root().querySelector<HTMLInputElement>('input[type="checkbox"]')!.click();
    await press("Continue");
    expect(events).toMatchObject([{ type: "success", detail: { recoveryCodes: ["pkr-1", "pkr-2"] } }]);
  });

  it("says so when recovery removed the old password", async () => {
    await mount([200, everything]);
    replies["recover/options"] = [[201, creation]];
    replies["recover/verify"] = [
      [200, { ...done, recoveryCodes: ["pkr-1"], passwordRemoved: true }],
    ];
    await press("Lost your passkey?");
    type("Recovery code", "pkr-1234");
    await press("Create a new passkey");
    expect(root().textContent).toContain("Your old password no longer works");
    root().querySelector<HTMLInputElement>('input[type="checkbox"]')!.click();
    await press("Continue");
    expect(events).toMatchObject([{ type: "success", detail: { passwordRemoved: true } }]);
  });

  it("shows the email and TOTP that recovery left on the account", async () => {
    await mount([200, everything]);
    replies["recover/options"] = [[201, creation]];
    const left = { email: "<b>a@example.com", totpEnabled: true };
    replies["recover/verify"] = [[200, { ...done, recoveryCodes: ["pkr-1"], ...left }]];
    await press("Lost your passkey?");
    type("Recovery code", "pkr-1234");
    await press("Create a new passkey");
    // As text: the address may be one an attacker chose.
    expect(root().textContent).toContain("<b>a@example.com");
    expect(root().textContent).toContain("authenticator app");
    root().querySelector<HTMLInputElement>('input[type="checkbox"]')!.click();
    await press("Continue");
    expect(events).toMatchObject([{ type: "success", detail: left }]);
  });

  it("mentions neither when recovery left none", async () => {
    await mount([200, everything]);
    replies["recover/options"] = [[201, creation]];
    replies["recover/verify"] = [
      [200, { ...done, recoveryCodes: ["pkr-1"], email: null, totpEnabled: false }],
    ];
    await press("Lost your passkey?");
    type("Recovery code", "pkr-1234");
    await press("Create a new passkey");
    expect(root().textContent).not.toMatch(/authenticator app|this account uses/i);
  });

  it("recovers an account with a recovery code", async () => {
    await mount([200, everything]);
    replies["recover/options"] = [[201, creation]];
    replies["recover/verify"] = [[200, done]];
    await press("Lost your passkey?");
    type("Recovery code", "pkr-1234");
    await press("Create a new passkey");
    expect(sent[0]).toMatchObject({ path: "recover/options", body: { recovery_code: "pkr-1234" } });
    expect(events).toMatchObject([{ type: "success" }]);
  });

  it("explains a dismissed prompt", async () => {
    await mount([200, everything]);
    replies["auth/options"] = [[200, creation]];
    vi.stubGlobal("navigator", {
      credentials: { get: () => Promise.reject(new DOMException("raw text", "NotAllowedError")) },
    });
    await press("Sign in with a passkey");
    expect(alertText()).toMatch(/closed or timed out/i);
  });
});

describe("passkey autofill", () => {
  let prompts: { mediation?: string; signal?: AbortSignal; pick: (value: unknown) => void }[];

  beforeEach(() => {
    prompts = [];
    replies["auth/options"] = Array.from({ length: 5 }, (): Reply => [200, creation]);
    vi.stubGlobal(
      "PublicKeyCredential",
      Object.assign(class {}, { isConditionalMediationAvailable: async () => true }),
    );
    vi.stubGlobal("navigator", {
      credentials: {
        get: (request: { mediation?: string; signal?: AbortSignal }) =>
          new Promise((resolve, reject) => {
            prompts.push({ ...request, pick: resolve });
            request.signal?.addEventListener("abort", () =>
              reject(new DOMException("aborted", "AbortError")),
            );
          }),
      },
    });
  });

  it("offers passkeys in the username field", async () => {
    await mount([200, everything]);
    expect(field("Username or email").autocomplete).toBe("username webauthn");
    expect(prompts).toMatchObject([{ mediation: "conditional" }]);
    replies["auth/verify"] = [[200, done]];
    prompts[0]!.pick(credential);
    await settle();
    expect(events).toMatchObject([{ type: "success", detail: { code: "pkc_1" } }]);
  });

  it("stays off without a field to fill, or when it would cost proof-of-work", async () => {
    await mount([200, { ...everything, methods: ["passkey"] }]);
    element.remove();
    await mount([200, { ...everything, login_pow: true }]);
    element.remove();
    await mount([200, everything], { methods: "password" });
    expect(prompts).toEqual([]);
    expect(sent).toEqual([]);
  });

  it("gives way to the passkey button and comes back when that is dismissed", async () => {
    await mount([200, everything]);
    button("Sign in with a passkey").click();
    expect(prompts[0]!.signal!.aborted).toBe(true);
    await settle();
    expect(prompts).toHaveLength(2);
    expect(prompts[1]!.mediation).toBeUndefined();
    prompts[1]!.pick(Promise.reject(new DOMException("closed", "NotAllowedError")));
    await settle();
    expect(prompts).toHaveLength(3);
    expect(prompts[2]!.mediation).toBe("conditional");
    expect(alertText()).toMatch(/closed or timed out/i);
  });

  it("gives way to a submitted form, so two sign-ins cannot both finish", async () => {
    await mount([200, everything]);
    replies["password/login"] = [[401, { error: { code: "invalid_credentials", message: "no" } }]];
    type("Username or email", "alice");
    type("Password", "wrong password");
    button("Sign in").click();
    expect(prompts[0]!.signal!.aborted).toBe(true);
    await settle();
    // Back for the next try.
    expect(prompts).toHaveLength(2);
    expect(prompts[1]!.mediation).toBe("conditional");
  });

  it("stops when the user goes to another screen or the element is removed", async () => {
    await mount([200, everything]);
    await press("Create an account");
    expect(prompts[0]!.signal!.aborted).toBe(true);
    await press("Have an account? Sign in");
    expect(prompts).toHaveLength(2);
    element.remove();
    expect(prompts[1]!.signal!.aborted).toBe(true);
    expect(events).toEqual([]);
  });
});
