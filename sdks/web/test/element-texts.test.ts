// @vitest-environment happy-dom
// @vitest-environment-options {"happyDOM":{"url":"https://rp.test/"}}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import "../src/index.js";
import type { HeadlessAuthLogin, LoginTexts } from "../src/index.js";
import { DEFAULT_TEXTS } from "../src/texts.js";

type Reply = [status: number, body: unknown];
const EMAIL = "ann@example.com";
const done = {
  ok: true,
  code: "pkc_1",
  redirect: "https://rp.test/callback?code=pkc_1",
};
const totp = { ok: true, totp_required: true, totp_token: "tt_1", expires_in: 300 };
const failure = (code: string) => ({ error: { code, message: `${code} in English` } });
const config = {
  methods: ["passkey", "password", "email"],
  registration: "invite",
  password_min_length: 12,
  login_pow: false,
};
const creation = {
  requestId: "r",
  bindToken: "b",
  options: { challenge: "AAAA", rp: { name: "RP" }, user: { id: "AAAA", name: "x", displayName: "x" } },
};

/** Every text replaced by its own key, so whatever stays English stands out. */
const marked = Object.fromEntries(
  Object.entries(DEFAULT_TEXTS).map(([key, text]) => [
    key,
    `«${[key, ...(text.match(/\{\w+\}/g) ?? [])].join(" ")}»`,
  ]),
) as LoginTexts;

let element: HeadlessAuthLogin;
let replies: Record<string, Reply[]>;
let credentials: { create: () => Promise<unknown>; get: () => Promise<unknown> };
let clipboard: { writeText: () => Promise<void> };
let seen: Set<string>;

const root = () => element.shadowRoot!;
const all = <T extends HTMLElement>(selector: string) => [...root().querySelectorAll<T>(selector)];
const settle = async () => {
  for (let i = 0; i < 4; i++) await new Promise((resolve) => setTimeout(resolve, 10));
};

/** Everything the element says right now, on screen or to a screen reader. */
function spoken(): string[] {
  const texts: string[] = [];
  const walk = (node: Node) => {
    if (node.nodeType === 3 && node.textContent!.trim()) texts.push(node.textContent!);
    if ((node as Element).localName === "style") return;
    for (const name of ["aria-label", "title", "placeholder", "alt"]) {
      const value = (node as Element).getAttribute?.(name);
      if (value) texts.push(value);
    }
    node.childNodes.forEach(walk);
  };
  walk(root());
  return texts;
}
function check() {
  for (const text of spoken()) {
    if (text.startsWith("pkr-")) continue; // a recovery code
    expect(text).toMatch(/^«.*»$/);
    seen.add(text.replace(/^«([\w.]+).*$/, "$1"));
  }
}
async function press(key: string) {
  const match = all<HTMLButtonElement>("button").find((el) => el.textContent === `«${key}»`);
  if (!match) throw new Error(`no button ${key} in ${all("button").map((el) => el.textContent)}`);
  match.click();
  await settle();
  check();
}
const fill = (values: Record<string, string>) => {
  for (const [name, value] of Object.entries(values)) {
    root().querySelector<HTMLInputElement>(`input[name="${name}"]`)!.value = value;
  }
};
function create(texts?: LoginTexts) {
  element = document.createElement("headless-auth-login") as HeadlessAuthLogin;
  element.setAttribute("api-url", "http://api.test");
  element.setAttribute("client-id", "default");
  element.addEventListener("headless-auth-success", (event) => event.preventDefault());
  if (texts) element.texts = texts;
}
async function mount(texts?: LoginTexts, reply: Reply = [200, config]) {
  create(texts);
  replies.config = [reply];
  document.body.append(element);
  await settle();
}

beforeEach(() => {
  seen = new Set();
  replies = {};
  const credential = { toJSON: () => ({ id: "cred" }) };
  credentials = { create: async () => credential, get: async () => credential };
  clipboard = { writeText: async () => {} };
  vi.stubGlobal("PublicKeyCredential", class {});
  vi.stubGlobal("navigator", { credentials, clipboard });
  vi.stubGlobal("fetch", async (url: string) => {
    const path = new URL(url).pathname.replace("/v1/inline/", "");
    const reply = replies[path]?.shift();
    if (!reply) throw new Error(`unexpected request to ${path}`);
    return new Response(JSON.stringify(reply[1]), { status: reply[0] });
  });
});
afterEach(() => {
  element.remove();
  vi.unstubAllGlobals();
});

describe("texts", () => {
  it("can all be replaced, on every screen", async () => {
    create(marked);
    element.showBadge = true;
    let load!: (reply: Response) => void;
    const fetching = globalThis.fetch;
    vi.stubGlobal("fetch", () => new Promise((resolve) => (load = resolve)));
    document.body.append(element);
    await settle();
    check(); // loading
    load(new Response(JSON.stringify(failure("internal")), { status: 500 }));
    vi.stubGlobal("fetch", fetching);
    await settle();
    check(); // could not load
    replies.config = [[200, config]];
    await press("action.retry");

    // Passwords, shown and hidden.
    await press("action.show");
    await press("action.hide");
    await press("action.forgotPassword");
    replies["password/reset/start"] = [[202, { ok: true }]];
    fill({ email: EMAIL });
    await press("forgot.submit");
    replies["password/reset/confirm"] = [[200, { ok: true }]];
    fill({ code: "prt_1", password: "correct horse battery" });
    await press("reset.submit");

    // Emailed code.
    await press("action.emailCode");
    replies["email/login/start"] = [[202, { ok: true }]];
    fill({ email: EMAIL });
    await press("email.submit");
    await press("action.newCode");
    await press("action.back");

    // TOTP and every error with a text of its own.
    replies["password/login"] = [[200, totp]];
    fill({ identifier: "ann", password: "secret" });
    await press("signin.submit");
    await press("action.useRecoveryCode");
    await press("action.useAuthenticator");
    for (const key of Object.keys(DEFAULT_TEXTS)) {
      const code = key.match(/^error\.(\w+)$/)?.[1];
      if (!code || ["passkey_dismissed", "unknown", "invalid_totp_token"].includes(code)) continue;
      replies["totp/verify"] = [[400, failure(code)]];
      fill({ code: "123456" });
      await press("totp.submit");
      expect(root().querySelector('[role="alert"]')!.textContent).toBe(`«error.${code}»`);
    }
    replies["totp/verify"] = [[401, failure("invalid_totp_token")]];
    fill({ code: "123456" });
    await press("totp.submit");

    // Passkeys.
    let answer!: (value: unknown) => void;
    credentials.get = () => new Promise((resolve) => (answer = resolve));
    replies["auth/options"] = [[200, creation]];
    await press("action.passkey");
    answer(Promise.reject(new DOMException("raw text", "NotAllowedError")));
    await settle();
    check();
    await press("action.createAccount");
    await press("action.usePassword");
    await press("action.usePasskey");
    await press("action.haveAccount");
    await press("action.lostPasskey");
    replies["recover/options"] = [[201, creation]];
    replies["recover/verify"] = [
      [200, { ...done, recoveryCodes: ["pkr-1"], passwordRemoved: true, email: EMAIL, totpEnabled: true }],
    ];
    fill({ code: "pkr-0" });
    await press("recover.submit");
    await press("codes.copy");
    clipboard.writeText = () => Promise.reject(new Error("blocked"));
    await press("codes.copy");
    root().querySelector<HTMLInputElement>('input[type="checkbox"]')!.click();
    await press("codes.continue");

    // Nothing documented that is never shown. These two show only in passing or not in the page.
    const elsewhere = ["status.browserCheck", "codes.fileName"];
    expect(Object.keys(DEFAULT_TEXTS).filter((key) => !seen.has(key))).toEqual(elsewhere);
  });

  it("cover the wait for proof-of-work and the name of the downloaded file", async () => {
    await mount({ ...marked, "codes.fileName": "codes-de.txt" });
    const files: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      files.push(this.download);
    });
    // Takes more than the 1024 tries after which progress is reported.
    const pow = { challengeId: "c", challenge: "challenge-15", difficulty: 10 };
    replies["recover/options"] = [
      [403, { error: { code: "pow_required", message: "x", pow } }],
      [201, creation],
    ];
    replies["recover/verify"] = [[200, { ...done, recoveryCodes: ["pkr-1"] }]];
    await press("action.lostPasskey");
    fill({ code: "pkr-0" });
    const status = root().querySelector('[role="status"]')!;
    const said = new Set<string | null>();
    const observer = new MutationObserver((changes) => {
      for (const { addedNodes } of changes) addedNodes.forEach((node) => said.add(node.textContent));
    });
    observer.observe(status, { childList: true });
    await press("recover.submit");
    observer.disconnect();
    expect(said).toContain("«status.browserCheck»");
    await press("codes.download");
    expect(files).toEqual(["codes-de.txt"]);
    vi.restoreAllMocks();
  });

  it("stay English where nothing else is given, and come back when reset", async () => {
    await mount({ "signin.title": "Anmelden" });
    expect(spoken()).toContain("Anmelden");
    expect(spoken()).toContain("Password");
    expect(element.texts).toEqual({ "signin.title": "Anmelden" });
    element.texts = {};
    expect(spoken()).not.toContain("Anmelden");
    expect(spoken()).toContain("Forgot password?");
  });

  it("change without losing what was typed, the focus or the message", async () => {
    await mount();
    replies["password/login"] = [[401, failure("invalid_credentials")]];
    fill({ identifier: "ann", password: "wrong" });
    all<HTMLButtonElement>('button[type="submit"]')[0]!.click();
    await settle();
    const password = root().querySelector<HTMLInputElement>('input[name="password"]')!;
    expect(root().activeElement).toBe(password);
    element.texts = { "error.invalid_credentials": "Falsch.", "field.password": "Passwort" };
    expect(root().querySelector('[role="alert"]')!.textContent).toBe("Falsch.");
    expect(spoken()).toContain("Passwort");
    expect(root().querySelector('input[name="password"]')).toBe(password);
    expect([password.value, password.getAttribute("aria-invalid")]).toEqual(["wrong", "true"]);
    expect(root().activeElement).toBe(password);
  });

  it("are shown as text, never as HTML", async () => {
    await mount({ "signin.title": "<img src=x onerror=alert(1)>" });
    expect(root().querySelector("img")).toBeNull();
    expect(spoken()).toContain("<img src=x onerror=alert(1)>");
  });

  it("can be given for any server error, with one for all the rest", async () => {
    await mount({ "error.internal": "Serverfehler." }, [500, failure("internal")]);
    expect(root().querySelector('[role="alert"]')!.textContent).toBe("Serverfehler.");
    element.remove();
    await mount({ "error.unknown": "Etwas ging schief." }, [500, failure("internal")]);
    expect(root().querySelector('[role="alert"]')!.textContent).toBe("Etwas ging schief.");
    element.remove();
  });

  it("never show the server's own words, which go to the console for the developer", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const messages: string[] = [];
    document.addEventListener(
      "headless-auth-error",
      (event) => messages.push((event as CustomEvent).detail.message),
      { once: true },
    );
    await mount({ "signin.title": "Anmelden" }, [403, failure("invalid_origin")]);
    expect(root().querySelector('[role="alert"]')!.textContent).toBe(DEFAULT_TEXTS["error.unknown"]);
    expect(messages).toEqual([DEFAULT_TEXTS["error.unknown"]]);
    expect(logged.mock.calls).toEqual([["headless-auth: invalid_origin: invalid_origin in English"]]);
    // Changing the language writes the alert again, but it is still one failure.
    element.texts = { "error.unknown": "Etwas ging schief." };
    expect(root().querySelector('[role="alert"]')!.textContent).toBe("Etwas ging schief.");
    expect(logged).toHaveBeenCalledOnce();
    element.remove();

    logged.mockClear();
    const fetching = globalThis.fetch;
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
    await mount();
    vi.stubGlobal("fetch", fetching);
    expect(root().querySelector('[role="alert"]')!.textContent).toBe(DEFAULT_TEXTS["error.unknown"]);
    expect(logged.mock.calls).toEqual([["headless-auth: TypeError: Failed to fetch"]]);
    element.remove();

    // What the user can act on is explained on the page, so it is no news for the console.
    logged.mockClear();
    await mount({}, [429, failure("rate_limited")]);
    expect(root().querySelector('[role="alert"]')!.textContent).toBe(DEFAULT_TEXTS["error.rate_limited"]);
    expect(logged).not.toHaveBeenCalled();
    logged.mockRestore();
  });

  it("keep the passkey button's label attribute first", async () => {
    await mount({ "action.passkey": "Mit Passkey" });
    expect(spoken()).toContain("Mit Passkey");
    element.label = "Los";
    expect(spoken()).toContain("Los");
    expect(spoken()).not.toContain("Mit Passkey");
  });

  it("work when set before the element's script has loaded", async () => {
    replies.config = [[200, config]];
    create();
    // What is left on the object when the page sets it before the browser knows the element.
    const value = { "signin.title": "Anmelden" };
    Object.defineProperty(element, "texts", { value, configurable: true, writable: true });
    document.body.append(element);
    await settle();
    expect(Object.hasOwn(element, "texts")).toBe(false);
    expect(spoken()).toContain("Anmelden");
  });
});
