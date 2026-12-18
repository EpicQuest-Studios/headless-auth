import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { envSchema, type Env } from "@headless-auth/config";
import { createAuthEmailComposer } from "../src/lib/email-copy.js";
import { loadEmailTemplates, parseEmailTemplates } from "../src/lib/email-templates.js";

const CODE = "eml_SECRETCODE0123456789abcdefghijk";
const EXPIRES = Date.now() + 15 * 60_000 + 5_000;

const makeEnv = (overrides: Record<string, unknown> = {}): Env =>
  envSchema.parse({ NODE_ENV: "test", DATABASE_URL: ":memory:", ...overrides });

const compose = (
  env: Env,
  templates: unknown = {},
  kind: "verify_email" | "password_reset" | "email_login" = "email_login",
) =>
  createAuthEmailComposer(env, parseEmailTemplates(templates)).compose({
    kind,
    to: "person@example.com",
    userId: "u1",
    code: CODE,
    expiresAt: EXPIRES,
  });

describe("built-in emails", () => {
  it.each(["verify_email", "password_reset", "email_login"] as const)(
    "%s carries the code in the text and the html and names the brand",
    (kind) => {
      const message = compose(makeEnv({ EMAIL_BRAND_NAME: "Acme" }), {}, kind);
      expect(message).toMatchObject({ kind, to: "person@example.com", userId: "u1", code: CODE });
      expect(message.id).toMatch(/^[0-9a-f-]{36}$/);
      expect(message.expiresAt).toBe(EXPIRES);
      expect(message.subject).toContain("Acme");
      expect(message.text).toContain(CODE);
      expect(message.html).toContain(CODE);
      expect(message.text).toContain("15 minutes");
      expect(message.link).toBeUndefined();
    },
  );

  it("falls back to RP_NAME for the brand and passes EMAIL_FROM along", () => {
    const message = compose(makeEnv({ RP_NAME: "My App", EMAIL_FROM: "My App <auth@example.com>" }));
    expect(message.subject).toContain("My App");
    expect(message.from).toBe("My App <auth@example.com>");
  });

  it("escapes a hostile brand name in the html", () => {
    const message = compose(makeEnv({ EMAIL_BRAND_NAME: `<img src=x onerror=alert(1)> & "Co"` }));
    expect(message.html).not.toContain("<img src=x");
    expect(message.html).toContain("&lt;img src=x onerror=alert(1)&gt; &amp; &quot;Co&quot;");
  });
});

describe("the link", () => {
  const env = makeEnv({ EMAIL_LINK_URL: "https://app.example.com/auth" });

  it("opens your app with the kind and the code in the fragment, and shows a button", () => {
    const message = compose(env);
    const url = `https://app.example.com/auth#type=email_login&code=${CODE}`;
    expect(message.link).toBe(url);
    expect(message.text).toContain(url);
    expect(message.html).toContain(`href="${url.replaceAll("&", "&amp;")}"`);
    expect(message.html).toContain("Continue sign-in");
    expect(compose(env, {}, "password_reset").link).toContain("type=password_reset");
    expect(compose(env, {}, "verify_email").link).toContain("type=verify_email");
  });

  it("never contains the address", () => {
    const message = compose(env);
    expect(message.link).not.toContain("person");
    expect(message.link).not.toContain("example.com/auth#type=email_login&code=" + "person");
  });

  it("is absent when nothing configures it, and when a template turns the button off", () => {
    expect(compose(makeEnv()).link).toBeUndefined();
    const off = compose(env, { email_login: { button: false } });
    expect(off.link).toBeUndefined();
    expect(off.html).not.toContain("<a ");
    expect(off.html).toContain(CODE);
    // The other emails keep their button.
    expect(compose(env, { email_login: { button: false } }, "password_reset").link).toBeDefined();
  });

  it("can be replaced for one email, with placeholders URL-encoded", () => {
    const templates = {
      password_reset: { link_url: "https://app.example.com/reset?t={{type}}&c={{code}}" },
    };
    expect(compose(env, templates, "password_reset").link).toBe(
      `https://app.example.com/reset?t=password_reset&c=${CODE}`,
    );
    // Others still use the global link.
    expect(compose(env, templates, "email_login").link).toContain("https://app.example.com/auth#type=email_login");
    // With no global link, the override still works on its own.
    expect(compose(makeEnv(), templates, "password_reset").link).toContain("https://app.example.com/reset");
    expect(compose(makeEnv(), templates, "email_login").link).toBeUndefined();

    const encoded = createAuthEmailComposer(
      env,
      parseEmailTemplates({ email_login: { link_url: "https://app.example.com/x?c={{code}}" } }),
    ).compose({ kind: "email_login", to: "a@example.com", code: "a b&c=d#e", expiresAt: EXPIRES });
    expect(encoded.link).toBe("https://app.example.com/x?c=a%20b%26c%3Dd%23e");
  });

  it("appends the fragment to an override that has no placeholder", () => {
    const message = compose(env, { email_login: { link_url: "https://app.example.com/other" } });
    expect(message.link).toBe(`https://app.example.com/other#type=email_login&code=${CODE}`);
  });
});

describe("editable wording", () => {
  it("overrides only the fields it names, for only its own email", () => {
    const templates = {
      password_reset: {
        subject: "Passwort zurücksetzen bei {{brand}}",
        heading: "Passwort zurücksetzen",
        body: "Dein Code läuft in {{expires_minutes}} Minuten ab.\n\nBitte gib ihn in der App ein.",
        notice: "Nicht angefordert? Ignoriere diese E-Mail.",
        button_label: "Passwort ändern",
      },
    };
    const env = makeEnv({ EMAIL_BRAND_NAME: "Acme", EMAIL_LINK_URL: "https://app.example.com/auth" });
    const reset = compose(env, templates, "password_reset");
    expect(reset.subject).toBe("Passwort zurücksetzen bei Acme");
    expect(reset.text).toContain("Passwort zurücksetzen");
    expect(reset.text).toContain("Dein Code läuft in 15 Minuten ab.\n\nBitte gib ihn in der App ein.");
    expect(reset.text).toContain("Nicht angefordert?");
    expect(reset.html).toContain("Passwort ändern");

    const login = compose(env, templates, "email_login");
    expect(login.subject).toContain("sign-in code");
    expect(login.text).toContain("Use the code below to sign in");

    const partial = compose(env, { password_reset: { heading: "Only the heading" } }, "password_reset");
    expect(partial.text).toContain("Only the heading");
    expect(partial.subject).toContain("Reset your Acme password");
    expect(partial.text).toContain("choose a new password");
  });

  it("escapes markup in the wording and keeps the subject as plain text", () => {
    const message = compose(
      makeEnv(),
      { email_login: { subject: "A & B <tag>", heading: "<script>x()</script>", body: "5 < 6 & 7 > 3" } },
    );
    expect(message.subject).toBe("A & B <tag>");
    expect(message.html).not.toContain("<script>");
    expect(message.html).toContain("&lt;script&gt;x()&lt;/script&gt;");
    expect(message.html).toContain("5 &lt; 6 &amp; 7 &gt; 3");
    expect(message.text).toContain("5 < 6 & 7 > 3");
  });

  it("cannot remove the code from the mail", () => {
    for (const email_login of [{ body: "" }, { heading: "", body: "", notice: "" }, { body: "no code here" }]) {
      const message = compose(makeEnv(), { email_login });
      expect(message.text).toContain(CODE);
      expect(message.html).toContain(CODE);
    }
  });
});

describe("bad templates stop start-up with a clear message", () => {
  const fails = (templates: unknown, message: RegExp) =>
    expect(() => parseEmailTemplates(templates)).toThrow(message);

  it("rejects unknown placeholders, including {{code}} in the wording", () => {
    fails({ email_login: { body: "your code is {{code}}" } }, /email_login\.body.*\{\{code\}\}/);
    fails({ email_login: { heading: "Hi {{name}}" } }, /email_login\.heading.*\{\{name\}\}/);
  });

  it("accepts the two allowed placeholders with or without spaces", () => {
    expect(() =>
      parseEmailTemplates({ email_login: { subject: "{{ brand }} {{expires_minutes}}" } }),
    ).not.toThrow();
  });

  it("rejects a line break in a one-line field, but allows them in the body", () => {
    fails({ email_login: { subject: "a\nb" } }, /email_login\.subject.*line break/);
    fails({ email_login: { heading: "a\r\nb" } }, /email_login\.heading.*line break/);
    fails({ email_login: { button_label: "a\nb" } }, /email_login\.button_label.*line break/);
    expect(() => parseEmailTemplates({ email_login: { body: "a\n\nb" } })).not.toThrow();
  });

  it("rejects fields over 500 characters", () => {
    fails({ email_login: { body: "x".repeat(501) } }, /email_login\.body.*500/);
    expect(() => parseEmailTemplates({ email_login: { body: "x".repeat(500) } })).not.toThrow();
  });

  it("rejects unknown emails, unknown fields and wrong types", () => {
    fails({ welcome: { subject: "x" } }, /unknown email "welcome"/);
    fails({ email_login: { colour: "red" } }, /email_login.*unknown field "colour"/);
    fails({ email_login: { subject: 5 } }, /email_login\.subject.*string/);
    fails({ email_login: { button: "no" } }, /email_login\.button.*true or false/);
    fails({ email_login: "text" }, /email_login.*object/);
    fails([], /JSON object/);
    fails("text", /JSON object/);
    fails(null, /JSON object/);
  });

  it("rejects a link_url that is not usable", () => {
    fails({ email_login: { link_url: "javascript:alert(1)" } }, /email_login\.link_url/);
    fails({ email_login: { link_url: "not a url" } }, /email_login\.link_url/);
    fails({ email_login: { link_url: "https://a.example.com/x#frag" } }, /email_login\.link_url.*#/);
    fails({ email_login: { link_url: "https://a.example.com/{{who}}" } }, /email_login\.link_url.*\{\{who\}\}/);
    expect(() =>
      parseEmailTemplates({ email_login: { link_url: "https://a.example.com/x#c={{code}}" } }),
    ).not.toThrow();
  });

  it("refuses an http link_url in production", () => {
    const production = makeEnv({
      NODE_ENV: "production",
      API_ORIGIN: "https://auth.example.com",
      ALLOWED_ORIGINS: "https://app.example.com",
      CLIENT_SECRET: "production-client-secret",
      APP_SUB_PEPPER: "production-pepper-production-pepper",
      OPERATOR_TOKEN: "production-operator-token!!",
      JWKS_ENCRYPTION_KEY: "production-jwks-key-with-length",
    });
    const templates = parseEmailTemplates({ email_login: { link_url: "http://app.example.com/auth" } });
    expect(() => createAuthEmailComposer(production, templates)).toThrow(/email_login\.link_url.*https/);
  });
});

describe("loading the templates file", () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "headless-auth-templates-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const write = (name: string, content: string) => {
    const file = path.join(dir, name);
    writeFileSync(file, content);
    return file;
  };

  it("returns no overrides when no file is configured", () => {
    expect(loadEmailTemplates(undefined)).toEqual({});
  });

  it("reads and validates a file", () => {
    const file = write("ok.json", JSON.stringify({ email_login: { heading: "Hello" } }));
    expect(loadEmailTemplates(file)).toEqual({ email_login: { heading: "Hello" } });
  });

  it("fails clearly on a missing file, bad JSON and bad content, naming the file", () => {
    const missing = path.join(dir, "missing.json");
    expect(() => loadEmailTemplates(missing)).toThrow(/EMAIL_TEMPLATES_FILE.*missing\.json/);
    expect(() => loadEmailTemplates(write("bad.json", "{ not json"))).toThrow(/bad\.json.*valid JSON/);
    expect(() => loadEmailTemplates(write("wrong.json", '{"email_login":{"subject":"a\\nb"}}'))).toThrow(
      /wrong\.json.*email_login\.subject/,
    );
  });
});
