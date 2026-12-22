import {
  getInlineConfig,
  HeadlessAuthError,
  type InlineAuthResult,
  type InlineBaseOptions,
  type InlineConfig,
  type SignInMethod,
} from "./core.js";
import { autofillSignInInline } from "./autofill.js";
import { confirmEmailSignInInline, startEmailSignInInline } from "./email.js";
import { recoverInline, registerInline, signInInline } from "./passkey.js";
import {
  confirmPasswordResetInline,
  registerWithPasswordInline,
  signInWithPasswordInline,
  startPasswordResetInline,
} from "./password.js";
import { verifyTotpInline, type InlineSignInResult, type TotpChallenge } from "./totp.js";

// Shield mark used only when integrators opt into the show-badge attribution.
const BRAND_MARK =
  '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M18.892 6.005C18.194 12.479 14.312 16.87 12 18.95V4c2.182 0 4.781.769 6.892 2.005"/><path d="M23 4c0 8.578-5.071 16.1-11 20C6.071 20.1 1 12.578 1 4c2.828-2.329 7.162-4 11-4 3.847 0 8.172 1.671 11 4m-2.023.971C18.433 3.171 14.942 2 12 2S5.567 3.171 3.023 4.971C3.379 12.463 7.806 18.355 12 21.549c4.194-3.194 8.621-9.086 8.977-16.578"/></svg>';

const COMPONENT_CSS = `
:host {
  display: block;
  max-width: 22.5rem;
  --_bg: var(--headless-auth-bg, #18181b);
  --_bg-hover: var(--headless-auth-bg-hover, #27272a);
  --_fg: var(--headless-auth-fg, #fafafa);
  --_muted: var(--headless-auth-muted, color-mix(in srgb, currentColor 72%, transparent));
  --_border: var(--headless-auth-border, 1px solid rgba(255, 255, 255, 0.12));
  --_field-border: var(--headless-auth-field-border, 1px solid color-mix(in srgb, currentColor 50%, transparent));
  --_radius: var(--headless-auth-radius, 8px);
  --_padding: var(--headless-auth-padding, 11px 18px);
  --_font-size: var(--headless-auth-font-size, 14px);
  --_font-weight: var(--headless-auth-font-weight, 600);
}
:host([hidden]) { display: none; }
* { box-sizing: border-box; }
fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
fieldset:disabled { opacity: 0.55; }
.stack, form, fieldset { display: flex; flex-direction: column; gap: 12px; }
.title { font-size: 1.1em; font-weight: 600; }
.title:focus { outline: none; }
.field { display: flex; flex-direction: column; gap: 4px; }
label { font-size: 13px; font-weight: 500; }
.hint { font-size: 12px; color: var(--_muted); overflow-wrap: anywhere; }
.control { display: flex; position: relative; }
input:not([type="checkbox"]) {
  width: 100%;
  min-height: 44px;
  padding: 9px 12px;
  border-radius: var(--_radius);
  border: var(--_field-border);
  background: transparent;
  color: inherit;
  font: inherit;
  /* Smaller text makes iOS zoom the page when the field gets focus. */
  font-size: 16px;
}
.control.reveal input { padding-inline-end: 64px; }
input[readonly] { color: var(--_muted); }
input[aria-invalid="true"] { border-color: #ef4444; }
button { font: inherit; cursor: pointer; }
button:focus-visible, input:focus-visible {
  outline: 2px solid currentColor;
  outline-offset: 2px;
}
button.primary, button.secondary {
  width: 100%;
  min-height: 44px;
  border-radius: var(--_radius);
  padding: var(--_padding);
  font-size: var(--_font-size);
  font-weight: var(--_font-weight);
  line-height: 1.25;
}
button.primary { background: var(--_bg); color: var(--_fg); border: var(--_border); }
button.primary:hover:not(:disabled) { background: var(--_bg-hover); }
button.secondary { background: transparent; color: inherit; border: var(--_field-border); }
button.secondary:hover:not(:disabled) { background: color-mix(in srgb, currentColor 8%, transparent); }
button:disabled { opacity: 0.55; cursor: not-allowed; }
[data-busy] button { cursor: progress; }
[data-busy] button.primary { opacity: 0.7; }
button.link, .control button {
  background: transparent;
  border: 0;
  padding: 4px 0;
  font-size: 13px;
  color: var(--_muted);
  text-decoration: underline;
  text-underline-offset: 2px;
}
button.link:hover, .control button:hover { color: inherit; }
.control button {
  position: absolute;
  inset-block: 0;
  inset-inline-end: 0;
  padding: 0 12px;
}
.links { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 4px 12px; }
.links:empty { display: none; }
[role="status"], [role="alert"] { font-size: 13px; line-height: 1.45; }
/* Not display: none, which would hide the live region until after its text is set. */
[role="status"]:empty, [role="alert"]:empty { margin-block-end: -12px; }
[role="alert"]:not(:empty) { border-inline-start: 3px solid #ef4444; padding-inline-start: 10px; }
.codes-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 4px 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}
.codes-actions { display: flex; gap: 8px; }
.confirm-row { display: flex; align-items: center; gap: 8px; min-height: 32px; cursor: pointer; }
.brand {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  margin-top: 8px;
  font-size: 11px;
  line-height: 1.4;
  color: var(--_muted);
  text-decoration: none;
}
.brand[hidden] { display: none; }
.brand:hover { text-decoration: underline; text-underline-offset: 2px; }
.brand svg { flex: none; width: 12px; height: 12px; color: var(--headless-auth-brand, #6d49f0); }
`;

let sharedSheet: CSSStyleSheet | null = null;
function getSharedSheet(): CSSStyleSheet | null {
  if (sharedSheet) return sharedSheet;
  if (typeof CSSStyleSheet !== "undefined" && "replaceSync" in CSSStyleSheet.prototype) {
    try {
      sharedSheet = new CSSStyleSheet();
      sharedSheet.replaceSync(COMPONENT_CSS);
      return sharedSheet;
    } catch {
      return null;
    }
  }
  return null;
}

type Screen =
  | "signin"
  | "register"
  | "register-password"
  | "recover"
  | "forgot"
  | "reset"
  | "email"
  | "email-code"
  | "totp"
  | "totp-recovery";

interface Field {
  name: string;
  label: string;
  autocomplete: string;
  type?: "text" | "email" | "password";
  value?: string;
  hint?: string;
  optional?: boolean;
  readOnly?: boolean;
  minLength?: number;
  pattern?: string;
  numeric?: boolean;
}

interface Form {
  title: string;
  fields: Field[];
  submit: string;
  onSubmit: (values: Record<string, string>) => Promise<void>;
}

/** The field a server error is about, so focus can go there. */
const ERROR_FIELD: Record<string, string> = {
  invalid_credentials: "password",
  password_too_weak: "password",
  password_too_common: "password",
  username_taken: "username",
  invalid_code: "code",
  invite_required: "invite",
  invalid_invite: "invite",
};

/** Server messages are written for developers; these are for the person signing in. */
const ERROR_TEXT: Record<string, string> = {
  invalid_credentials: "That username or password isn’t right.",
  invalid_code: "That code isn’t right, or it has expired.",
  invalid_totp_token: "That took too long. Sign in again.",
  password_too_common: "That password is easy to guess. Try a few unrelated words.",
  username_taken: "That username is taken. Try another one.",
  invite_required: "Enter your invite token.",
  invalid_invite: "That invite token is invalid, expired or already used.",
  registration_closed: "New accounts can’t be created right now.",
  unknown_credential: "That passkey isn’t registered here. Try another one.",
  credential_exists: "This device already has a passkey for the account.",
  rate_limited: "Too many attempts. Wait a few minutes, then try again.",
};

const METHODS: readonly SignInMethod[] = ["passkey", "password", "email"];

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<HTMLElementTagNameMap[K]> = {},
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

export class HeadlessAuthLogin extends HTMLElement {
  static get observedAttributes() {
    return [
      "api-url",
      "client-id",
      "redirect-uri",
      "invite-token",
      "label",
      "methods",
      "mode",
      "hide-links",
      "show-badge",
      "disabled",
    ];
  }

  readonly #body = h("fieldset");
  // Always in the page: screen readers miss live regions that appear with their text.
  readonly #status = h("div");
  readonly #alert = h("div", { id: "error" });
  readonly #brand: HTMLAnchorElement;
  #config: InlineConfig | null = null;
  #screen: Screen = "signin";
  #email = "";
  #challenge: TotpChallenge | null = null;
  #busy = false;
  #loadId = 0;
  #autofill: AbortController | null = null;

  constructor() {
    super();
    const root = this.attachShadow({ mode: "open" });
    const sheet = getSharedSheet();
    if (sheet && "adoptedStyleSheets" in root) {
      root.adoptedStyleSheets = [sheet];
    } else {
      root.append(h("style", { textContent: COMPONENT_CSS }));
    }
    this.#body.setAttribute("role", "none");
    this.#status.setAttribute("role", "status");
    this.#alert.setAttribute("role", "alert");

    // Optional attribution: off unless the page adds show-badge.
    this.#brand = h("a", {
      className: "brand",
      href: "https://github.com/EpicQuest-Studios/headless-auth",
      target: "_blank",
      rel: "noopener noreferrer",
      innerHTML: `${BRAND_MARK}<span>Passkeys by headless-auth</span>`,
      hidden: true,
    });
    root.append(h("div", { className: "stack" }, this.#alert, this.#status, this.#body, this.#brand));
  }

  // ── Attributes ───────────────────────────────────────────────────────────

  #attr(name: string, value: string) {
    if (value) this.setAttribute(name, value);
    else this.removeAttribute(name);
  }

  get apiUrl(): string {
    return this.getAttribute("api-url") ?? "";
  }
  set apiUrl(v: string) {
    this.#attr("api-url", v);
  }

  get clientId(): string {
    return this.getAttribute("client-id") ?? "";
  }
  set clientId(v: string) {
    this.#attr("client-id", v);
  }

  get redirectUri(): string {
    return this.getAttribute("redirect-uri") ?? "";
  }
  set redirectUri(v: string) {
    this.#attr("redirect-uri", v);
  }

  get inviteToken(): string {
    return this.getAttribute("invite-token") ?? "";
  }
  set inviteToken(v: string) {
    this.#attr("invite-token", v);
  }

  /** Text of the passkey sign-in button. */
  get label(): string {
    return this.getAttribute("label") ?? "Sign in with a passkey";
  }
  set label(v: string) {
    this.#attr("label", v);
  }

  /** Space-separated subset of the enabled methods to show; empty shows them all. */
  get methods(): string {
    return this.getAttribute("methods") ?? "";
  }
  set methods(v: string) {
    this.#attr("methods", v);
  }

  /** Screen to open first: `signin`, `register` or `recover`. */
  get mode(): string {
    return this.getAttribute("mode") ?? "";
  }
  set mode(v: string) {
    this.#attr("mode", v);
  }

  get showBadge(): boolean {
    return this.hasAttribute("show-badge");
  }
  set showBadge(on: boolean) {
    this.toggleAttribute("show-badge", Boolean(on));
  }

  get disabled(): boolean {
    return this.hasAttribute("disabled");
  }
  set disabled(on: boolean) {
    this.toggleAttribute("disabled", Boolean(on));
  }

  override focus(options?: FocusOptions) {
    this.#body.querySelector<HTMLElement>("input:not([readonly]), button")?.focus(options);
  }

  connectedCallback() {
    void this.#load();
  }

  disconnectedCallback() {
    this.#stopAutofill();
    this.#loadId++;
  }

  attributeChangedCallback(name: string, oldValue: string | null, newValue: string | null) {
    if (oldValue === newValue) return;
    this.#body.disabled = this.disabled;
    this.#brand.hidden = !this.showBadge;
    if (!this.isConnected) return;
    if (name === "api-url" || name === "client-id") void this.#load();
    else if (name === "mode") this.#showFirst();
    else if (name === "methods" || name === "label" || name === "hide-links") this.#show(this.#screen);
    else if (name === "invite-token") {
      const invite = this.#input("invite");
      if (invite) invite.value = newValue ?? "";
    }
  }

  // ── Loading ──────────────────────────────────────────────────────────────

  async #load() {
    const id = ++this.#loadId;
    this.#stopAutofill();
    this.#config = null;
    // Frameworks set attributes one by one; wait until they are all there.
    await Promise.resolve();
    if (id !== this.#loadId) return;
    const apiUrl = this.apiUrl.trim();
    if (!apiUrl || !this.clientId.trim()) {
      this.#fail(new Error("api-url and client-id attributes are required"));
      return;
    }
    this.#body.replaceChildren();
    this.#say("Loading sign-in options…");
    try {
      const config = await getInlineConfig({ apiUrl });
      if (id !== this.#loadId) return;
      this.#config = config;
      this.#showFirst();
    } catch (error) {
      if (id !== this.#loadId) return;
      this.#body.replaceChildren(this.#button("Try again", "secondary", () => void this.#load()));
      this.#fail(error);
    }
  }

  /** The server decides; `methods` can only narrow, and browsers without passkeys skip them. */
  get #offered(): SignInMethod[] {
    const wanted = this.methods.split(/[\s,]+/).filter(Boolean);
    const offered = METHODS.filter(
      (method) =>
        this.#config?.methods.includes(method) && (!wanted.length || wanted.includes(method)),
    );
    if (typeof PublicKeyCredential !== "undefined" || offered.length === 1) return offered;
    return offered.filter((method) => method !== "passkey");
  }

  #showFirst() {
    const mode = this.mode;
    this.#show(mode === "register" || mode === "recover" ? mode : "signin");
  }

  // ── Screens ──────────────────────────────────────────────────────────────

  #show(wanted: Screen, opts: { focus?: boolean; message?: string } = {}) {
    if (!this.#config) return;
    const offered = this.#offered;
    if (!offered.length) {
      this.#body.replaceChildren();
      this.#fail(new Error("None of the requested sign-in methods is enabled on the server"));
      return;
    }
    const passkey = offered.includes("passkey");
    const password = offered.includes("password");
    const canRegister = this.#config.registration !== "closed" && (passkey || password);
    let screen = wanted;
    if (screen === "register" && !passkey) screen = "register-password";
    if (screen === "register-password" && !password) screen = passkey ? "register" : "signin";
    if ((screen === "register" || screen === "register-password") && !canRegister) screen = "signin";
    if (screen === "recover" && !passkey) screen = "signin";
    this.#screen = screen;

    const go = (text: string, to: Screen) =>
      this.#button(text, "link", () => this.#show(to, { focus: true }));
    const back = go("Back to sign in", "signin");
    // hide-links is for pages with their own sign-up and recovery navigation.
    const nav = (...links: Node[]) =>
      h("div", { className: "links" }, ...(this.hasAttribute("hide-links") ? [] : links));
    const links = (...items: Node[]) => h("div", { className: "links" }, ...items);

    const content: Node[] = [];
    switch (screen) {
      case "signin": {
        const email = offered.includes("email");
        if (password) {
          content.push(this.#form(this.#passwordForm()));
          if (this.#emailEnabled) content.push(links(go("Forgot password?", "forgot")));
          if (email) {
            content.push(
              this.#button("Email me a code", "secondary", () => {
                const typed = this.#input("identifier")?.value.trim() ?? "";
                if (typed.includes("@")) this.#email = typed;
                this.#show("email", { focus: true });
              }),
            );
          }
        } else if (email) {
          content.push(this.#form(this.#emailForm()));
        }
        if (passkey) {
          content.push(
            this.#button(this.label, offered.length === 1 ? "primary" : "secondary", () =>
              void this.#run("Waiting for your passkey…", async () => {
                this.#finish(await signInInline(this.#options()));
              }),
            ),
          );
        }
        content.push(
          nav(
            ...(canRegister ? [go("Create an account", "register")] : []),
            ...(passkey ? [go("Lost your passkey?", "recover")] : []),
          ),
        );
        break;
      }
      case "register":
        content.push(this.#form(this.#passkeyRegisterForm()));
        if (password) content.push(links(go("Use a password instead", "register-password")));
        content.push(nav(go("Have an account? Sign in", "signin")));
        break;
      case "register-password":
        content.push(this.#form(this.#passwordRegisterForm()));
        if (passkey) content.push(links(go("Use a passkey instead", "register")));
        content.push(nav(go("Have an account? Sign in", "signin")));
        break;
      case "recover":
        content.push(this.#form(this.#recoverForm()), nav(back));
        break;
      case "forgot":
        content.push(this.#form(this.#forgotForm()), links(back));
        break;
      case "reset":
        content.push(this.#form(this.#resetForm()), links(back, go("Send a new code", "forgot")));
        break;
      case "email":
        content.push(this.#form(this.#emailForm()), links(back));
        break;
      case "email-code":
        content.push(
          this.#form(this.#emailCodeForm()),
          links(back, go("Send a new code", "email")),
        );
        break;
      case "totp":
        content.push(
          this.#form(this.#totpForm()),
          links(back, go("Use a recovery code", "totp-recovery")),
        );
        break;
      case "totp-recovery":
        content.push(
          this.#form(this.#totpRecoveryForm()),
          links(back, go("Use an authenticator code", "totp")),
        );
        break;
    }
    this.#body.replaceChildren(...content);
    this.#say(opts.message ?? "");
    if (opts.focus) this.focus();
    this.#stopAutofill();
    this.#startAutofill();
  }

  get #emailEnabled(): boolean {
    return this.#config?.methods.includes("email") ?? false;
  }

  #passwordForm(): Form {
    return {
      title: "Sign in",
      fields: [
        {
          name: "identifier",
          label: this.#emailEnabled ? "Username or email" : "Username",
          autocomplete: this.#autofillToken,
        },
        { name: "password", label: "Password", type: "password", autocomplete: "current-password" },
      ],
      submit: "Sign in",
      onSubmit: async ({ identifier = "", password = "" }) =>
        this.#continue(await signInWithPasswordInline({ ...this.#options(), identifier, password })),
    };
  }

  #emailForm(): Form {
    return {
      title: "Sign in with an emailed code",
      fields: [
        { name: "email", label: "Email", type: "email", autocomplete: this.#autofillToken, value: this.#email },
      ],
      submit: "Email me a code",
      onSubmit: async ({ email = "" }) => {
        await startEmailSignInInline({ ...this.#options(), email });
        this.#email = email;
        this.#show("email-code", { focus: true, message: this.#codeSent() });
      },
    };
  }

  #emailCodeForm(): Form {
    return {
      title: "Enter the code from the email",
      fields: [{ name: "code", label: "Code from the email", autocomplete: "one-time-code" }],
      submit: "Sign in",
      onSubmit: async ({ code = "" }) =>
        this.#continue(await confirmEmailSignInInline({ ...this.#options(), token: code })),
    };
  }

  #forgotForm(): Form {
    return {
      title: "Reset your password",
      fields: [
        { name: "email", label: "Email", type: "email", autocomplete: "username", value: this.#email },
      ],
      submit: "Send reset code",
      onSubmit: async ({ email = "" }) => {
        await startPasswordResetInline({ ...this.#options(), email });
        this.#email = email;
        this.#show("reset", { focus: true, message: this.#codeSent() });
      },
    };
  }

  #resetForm(): Form {
    return {
      title: "Choose a new password",
      fields: [
        // Shown so password managers save the new password under the right account.
        {
          name: "email",
          label: "Email",
          type: "email",
          autocomplete: "username",
          value: this.#email,
          readOnly: true,
        },
        { name: "code", label: "Code from the email", autocomplete: "one-time-code" },
        this.#newPassword("New password"),
      ],
      submit: "Set new password",
      onSubmit: async ({ code = "", password = "" }) => {
        await confirmPasswordResetInline({
          ...this.#options(),
          email: this.#email,
          token: code,
          password,
        });
        this.#show("signin", {
          focus: true,
          message: "Password changed. Sign in with your new password.",
        });
      },
    };
  }

  #passkeyRegisterForm(): Form {
    return {
      title: "Create an account",
      fields: [this.#accountName(), ...this.#invite()],
      submit: "Create passkey",
      onSubmit: async ({ account = "", invite = "" }) =>
        this.#finish(
          await registerInline({
            ...this.#options(),
            accountName: account || undefined,
            inviteToken: invite || undefined,
          }),
        ),
    };
  }

  #passwordRegisterForm(): Form {
    return {
      title: "Create an account",
      fields: [
        {
          name: "username",
          label: "Username",
          autocomplete: "username",
          pattern: "[A-Za-z0-9_.\\-]{3,32}",
          hint: "3–32 letters, digits, dots, hyphens or underscores.",
        },
        ...(this.#emailEnabled
          ? [
              {
                name: "email",
                label: "Email (optional)",
                type: "email",
                autocomplete: "email",
                optional: true,
                hint: "Lets you reset your password once it is verified.",
              } satisfies Field,
            ]
          : []),
        this.#newPassword("Password"),
        ...this.#invite(),
      ],
      submit: "Create account",
      onSubmit: async ({ username = "", email = "", password = "", invite = "" }) =>
        this.#finish(
          await registerWithPasswordInline({
            ...this.#options(),
            username,
            email: email || undefined,
            password,
            inviteToken: invite || undefined,
          }),
        ),
    };
  }

  #recoverForm(): Form {
    return {
      title: "Recover your account",
      fields: [this.#recoveryCode(), this.#accountName()],
      submit: "Create a new passkey",
      onSubmit: async ({ code = "", account = "" }) =>
        this.#finish(
          await recoverInline({
            ...this.#options(),
            recoveryCode: code,
            accountName: account || undefined,
          }),
        ),
    };
  }

  #totpForm(): Form {
    return {
      title: "Enter your authenticator code",
      fields: [
        { name: "code", label: "Authenticator code", autocomplete: "one-time-code", numeric: true },
      ],
      submit: "Verify",
      onSubmit: ({ code = "" }) => this.#verifyTotp({ code }),
    };
  }

  #totpRecoveryForm(): Form {
    return {
      title: "Enter a recovery code",
      fields: [this.#recoveryCode()],
      submit: "Verify",
      onSubmit: ({ code = "" }) => this.#verifyTotp({ recoveryCode: code }),
    };
  }

  #newPassword(label: string): Field {
    const minLength = this.#config?.passwordMinLength ?? 1;
    return {
      name: "password",
      label,
      type: "password",
      autocomplete: "new-password",
      minLength,
      hint: `At least ${minLength} characters.`,
    };
  }

  #recoveryCode(): Field {
    return {
      name: "code",
      label: "Recovery code",
      autocomplete: "off",
      hint: "One of the codes you saved, starting with pkr-.",
    };
  }

  #accountName(): Field {
    return {
      name: "account",
      label: "Account name (optional)",
      autocomplete: "nickname",
      optional: true,
      hint: "Shown next to the passkey on your device. We don’t store it.",
    };
  }

  #invite(): Field[] {
    if (this.#config?.registration !== "invite") return [];
    return [
      { name: "invite", label: "Invite token", autocomplete: "off", value: this.inviteToken.trim() },
    ];
  }

  #codeSent(): string {
    return `If ${this.#email} has an account, a code is on its way. It can take a minute.`;
  }

  // ── Building blocks ──────────────────────────────────────────────────────

  #input(name: string): HTMLInputElement | null {
    return this.#body.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  }

  #button(text: string, className: string, onClick: () => void): HTMLButtonElement {
    const button = h("button", { type: "button", className, textContent: text });
    if (className !== "link") button.setAttribute("part", "button");
    button.addEventListener("click", () => {
      if (!this.#busy) onClick();
    });
    return button;
  }

  #form(spec: Form): HTMLFormElement {
    const title = h("div", { className: "title", id: "title", textContent: spec.title });
    const submit = h("button", { type: "submit", className: "primary", textContent: spec.submit });
    submit.setAttribute("part", "button");
    const form = h("form", {}, title, ...spec.fields.map((field) => this.#field(field)), submit);
    form.setAttribute("aria-labelledby", "title");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const values: Record<string, string> = {};
      for (const { name, type } of spec.fields) {
        const value = this.#input(name)?.value ?? "";
        values[name] = type === "password" ? value : value.trim();
      }
      void this.#run("", () => spec.onSubmit(values));
    });
    return form;
  }

  #field(spec: Field): HTMLElement {
    const id = `field-${spec.name}`;
    const input = h("input", {
      id,
      name: spec.name,
      type: spec.type ?? "text",
      value: spec.value ?? "",
      required: !spec.optional,
      readOnly: spec.readOnly ?? false,
      spellcheck: false,
    });
    input.setAttribute("part", "input");
    input.setAttribute("autocomplete", spec.autocomplete);
    if (spec.name !== "account") input.setAttribute("autocapitalize", "none");
    input.setAttribute("autocorrect", "off");
    // Unset, some browsers announce an empty required field as invalid straight away.
    input.setAttribute("aria-invalid", "false");
    input.addEventListener("input", () => this.#markInvalid(input, false));
    if (spec.minLength) input.minLength = spec.minLength;
    if (spec.numeric) input.inputMode = "numeric";
    if (spec.name === "account") input.maxLength = 64;
    if (spec.pattern) {
      input.pattern = spec.pattern;
      input.title = spec.hint ?? "";
    }

    const control = h("div", { className: "control" }, input);
    if (spec.type === "password") {
      control.classList.add("reveal");
      const toggle = h("button", { type: "button", textContent: "Show" });
      const reveal = (on: boolean) => {
        input.type = on ? "text" : "password";
        toggle.textContent = on ? "Hide" : "Show";
        toggle.setAttribute("aria-label", on ? "Hide password" : "Show password");
      };
      reveal(false);
      toggle.addEventListener("click", () => reveal(input.type === "password"));
      input.addEventListener("headless-auth-conceal", () => reveal(false));
      control.append(toggle);
    }

    const field = h(
      "div",
      { className: "field" },
      h("label", { htmlFor: id, textContent: spec.label }),
      control,
    );
    if (spec.hint) {
      field.append(h("div", { className: "hint", id: `${id}-hint`, textContent: spec.hint }));
      input.setAttribute("aria-describedby", `${id}-hint`);
    }
    return field;
  }

  #markInvalid(input: HTMLInputElement, invalid: boolean) {
    input.setAttribute("aria-invalid", String(invalid));
    const describedBy = [
      ...(this.shadowRoot!.getElementById(`${input.id}-hint`) ? [`${input.id}-hint`] : []),
      ...(invalid ? ["error"] : []),
    ].join(" ");
    if (describedBy) input.setAttribute("aria-describedby", describedBy);
    else input.removeAttribute("aria-describedby");
  }

  // ── Passkey autofill ─────────────────────────────────────────────────────

  get #autofillToken(): string {
    return this.#offered.includes("passkey") ? "username webauthn" : "username";
  }

  /** Runs only next to a field that can show the passkeys, and never costs proof-of-work. */
  #startAutofill() {
    if (this.#autofill || this.#config?.loginPow) return;
    if (!this.#body.querySelector('input[autocomplete~="webauthn"]')) return;
    const controller = new AbortController();
    this.#autofill = controller;
    void autofillSignInInline({ ...this.#options(), signal: controller.signal })
      .then((result) => {
        if (result && !controller.signal.aborted) this.#finish(result);
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        this.#autofill = null;
        this.#fail(error);
        this.#startAutofill();
      });
  }

  #stopAutofill() {
    this.#autofill?.abort();
    this.#autofill = null;
  }

  // ── Running and finishing ────────────────────────────────────────────────

  #options(): InlineBaseOptions {
    return {
      apiUrl: this.apiUrl.trim(),
      clientId: this.clientId.trim(),
      redirectUri: this.redirectUri.trim() || undefined,
      onPowProgress: () => this.#say("Verifying your browser…"),
    };
  }

  async #run(message: string, work: () => Promise<void>) {
    if (this.#busy || this.disabled) return;
    this.#busy = true;
    // Two sign-ins at once could both finish.
    this.#stopAutofill();
    this.#body.toggleAttribute("data-busy", true);
    // Browsers offer to save a password only from a password field.
    for (const input of this.#body.querySelectorAll("input")) {
      input.dispatchEvent(new Event("headless-auth-conceal"));
    }
    this.#say(message);
    try {
      await work();
    } catch (error) {
      if (this.isConnected) {
        this.#fail(error);
        this.#startAutofill();
      }
    } finally {
      this.#busy = false;
      this.#body.toggleAttribute("data-busy", false);
    }
  }

  #continue(result: InlineSignInResult) {
    if (!result.totpRequired) {
      this.#finish(result);
      return;
    }
    this.#challenge = result;
    this.#show("totp", { focus: true });
  }

  async #verifyTotp(factor: { code: string } | { recoveryCode: string }) {
    const challenge = this.#challenge;
    if (!challenge) return;
    this.#finish(await verifyTotpInline({ ...this.#options(), challenge, ...factor }));
  }

  #say(message: string) {
    this.#alert.textContent = "";
    if (this.#status.textContent !== message) this.#status.textContent = message;
  }

  #fail(error: unknown) {
    const code = error instanceof HeadlessAuthError ? error.code : undefined;
    const message =
      error instanceof DOMException && error.name === "NotAllowedError"
        ? "The passkey prompt was closed or timed out. Try again."
        : error instanceof Error
          ? (ERROR_TEXT[code ?? ""] ?? error.message)
          : "Something went wrong. Try again.";
    if (code === "invalid_totp_token") {
      this.#challenge = null;
      this.#show("signin", { focus: true });
    }
    this.#status.textContent = "";
    this.#alert.textContent = message;
    const input = code ? this.#input(ERROR_FIELD[code] ?? "") : null;
    if (input) {
      this.#markInvalid(input, true);
      input.focus();
      input.select();
    }
    this.dispatchEvent(
      new CustomEvent("headless-auth-error", {
        detail: { message, ...(code ? { code } : {}) },
        bubbles: true,
        composed: true,
      }),
    );
  }

  #finish(result: InlineAuthResult) {
    if (result.recoveryCodes?.length) this.#showRecoveryCodes(result, result.recoveryCodes);
    else this.#complete(result);
  }

  #complete(result: InlineAuthResult) {
    // The page moved on while the prompt was open: don't pull the user back.
    if (!this.isConnected) return;
    this.#stopAutofill();
    this.#say("Signing you in…");
    const proceed = this.dispatchEvent(
      new CustomEvent("headless-auth-success", {
        detail: result,
        bubbles: true,
        composed: true,
        cancelable: true,
      }),
    );
    if (proceed) location.href = result.redirect;
  }

  #showRecoveryCodes(result: InlineAuthResult, codes: string[]) {
    const text = codes.join("\n");
    const title = h("div", {
      className: "title",
      tabIndex: -1,
      textContent: "Save your recovery codes",
    });
    const copy = this.#button("Copy codes", "secondary", () => {
      navigator.clipboard.writeText(text).then(
        () => this.#say("Codes copied."),
        () => this.#say("Copying is blocked here. Select the codes above."),
      );
    });
    const download = this.#button("Download", "secondary", () => {
      const url = URL.createObjectURL(new Blob([`${text}\n`], { type: "text/plain;charset=utf-8" }));
      h("a", { href: url, download: "recovery-codes.txt" }).click();
      URL.revokeObjectURL(url);
    });
    const saved = h("input", { type: "checkbox" });
    const proceed = this.#button("Continue", "primary", () => this.#complete(result));
    proceed.disabled = true;
    saved.addEventListener("change", () => {
      proceed.disabled = !saved.checked;
    });
    const hints = [
      result.passwordRemoved &&
        "Your old password no longer works. You can set a new one in your account settings.",
      result.email &&
        `This account uses the email ${result.email}. If it isn’t yours, change it in your account settings now.`,
      result.totpEnabled &&
        "This account uses an authenticator app. If you didn’t set it up, turn it off in your account settings with one of these codes.",
      "Each one gets you back in once if you lose your passkey. They are shown only now.",
    ].filter((text): text is string => Boolean(text));
    this.#body.replaceChildren(
      title,
      ...hints.map((textContent) => h("div", { className: "hint", textContent })),
      h(
        "div",
        { className: "codes-grid" },
        ...codes.map((code) => h("code", { textContent: code })),
      ),
      h("div", { className: "codes-actions" }, copy, download),
      h("label", { className: "confirm-row" }, saved, "I have saved these codes"),
      proceed,
    );
    this.#say("");
    title.focus();
  }
}

if (typeof customElements !== "undefined" && !customElements.get("headless-auth-login")) {
  customElements.define("headless-auth-login", HeadlessAuthLogin);
}
