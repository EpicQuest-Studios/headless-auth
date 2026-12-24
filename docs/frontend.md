# Integrating your frontend

How to add sign-in to your web app: install the SDK, then use the login element or your own forms.

There is one SDK: the login element `<headless-auth-login>` plus functions for your own forms. Get it in one of two ways.

## With a build step: install the package

For React, Vue, Svelte, Next.js, Vite and similar. The SDK becomes part of your own app, with types and autocomplete, and has no dependencies. Tell npm once per project where to find it, in a file named `.npmrc` next to `package.json`:

```ini
@headless-auth:registry=https://epicquest-studios.github.io/headless-auth/npm
```

Then install the same version as your server:

```bash
npm install --save-exact @headless-auth/sdk-web@0.7.3
```

```ts
import "@headless-auth/sdk-web"; // registers <headless-auth-login>
import { signInInline } from "@headless-auth/sdk-web"; // or use the functions
```

**Commit `.npmrc`.** Without that line npm looks on npmjs.com, where this package does not exist: the install fails, or gets something a stranger has published under that name.

The package is signed; see [how to check it](security.md#checking-where-a-download-came-from).

Upgrade the package together with the server. If the versions differ, the login element says so in the browser console.

## Without a build step: use the server's script

For plain HTML pages. Your authentication service hands out the same SDK as one small file:

```html
<script type="module" src="http://localhost:3000/v1/elements.js"></script>
<headless-auth-login
  api-url="http://localhost:3000"
  client-id="default"
  redirect-uri="http://localhost:4000/callback">
</headless-auth-login>
```

It always has the version of the server, and nothing comes from a third party. To load it from your own domain, let your web server pass on that one address and use `src="/headless-auth/elements.js"`:

```nginx
# nginx
location = /headless-auth/elements.js {
  proxy_pass https://auth.example.com/v1/elements.js;
  proxy_ssl_server_name on;
}
```

```caddyfile
# Caddy
handle /headless-auth/elements.js {
  rewrite * /v1/elements.js
  reverse_proxy https://auth.example.com {
    header_up Host {upstream_hostport}
  }
}
```

```js
// next.config.mjs
export default {
  rewrites: async () => [
    { source: "/headless-auth/elements.js", destination: "https://auth.example.com/v1/elements.js" },
  ],
};
```

## Content-Security-Policy

| You use | Your page needs |
| --- | --- |
| The package, or the script through your own domain | `script-src 'self'; connect-src https://auth.example.com` |
| The script straight from the service | `script-src https://auth.example.com; connect-src https://auth.example.com` |

The element needs no `'unsafe-inline'` or `'unsafe-eval'`.

## The login element

Everything runs inline on your relying-party origin; WebAuthn uses `rpId = redirect_uri` hostname. There is no hosted `/authorize` page and no broker session cookie.

The element shows **every sign-in method the server has enabled**: passkeys always, plus passwords with `PASSWORD_AUTH_ENABLED` and emailed codes with `EMAIL_AUTH_ENABLED`. It covers sign-in, sign-up, password reset, passkey recovery and the TOTP step, and hides sign-up when `REGISTRATION_MODE=closed`. Optional attributes:

| Attribute | Effect |
| --- | --- |
| `methods="passkey email"` | Show only these of the enabled methods |
| `mode` | First screen: `signin` (default), `register` or `recover` |
| `label` | Text of the passkey sign-in button |
| `invite-token` | Prefills the invite field shown when `REGISTRATION_MODE=invite` |
| `hide-links` | Hides the sign-up and recovery links, for pages with their own |
| `disabled` | Disables the form |

The texts are in English. For another language or your own wording, set the `texts` property; what you leave out stays English. [All texts and their keys](login-element-texts.md):

```js
document.querySelector("headless-auth-login").texts = {
  "signin.title": "Anmelden",
  "field.password": "Passwort",
};
```

When the page has a username or email field, that field's autofill also offers the user's passkeys in browsers that support it. This stays off when `POW_PROTECT` covers `login`, so page loads never cost the visitor's CPU.

Style it with `::part(button)`, `::part(input)` and the `--headless-auth-*` custom properties, such as `--headless-auth-bg`, `--headless-auth-fg` and `--headless-auth-radius`.

On success the element fires `headless-auth-success`, then goes to `redirect-uri` unless you call `preventDefault()`. Failures fire `headless-auth-error` with `{ message, code }`: `message` is the text on the page, `code` the [server's error code](login-element-texts.md#errors). When the page can only say that something went wrong, the server's explanation is in the browser's console. After a password sign-up with an email address, `event.detail.emailVerificationRequired` is `true`: ask for the emailed code and let **your backend** confirm it, as the [demo](../apps/demo/src/index.ts) does. Until then the user signs in with their username.

By default the element is unbranded. To display the optional attribution badge, add `show-badge`:

```html
<headless-auth-login show-badge ...></headless-auth-login>
```

## Your own forms

The same module has a function for each step:

```ts
import {
  // Passkeys
  signInInline,
  registerInline,
  recoverInline,
  addCredentialInline,
  autofillSignInInline,
  // Passwords
  signInWithPasswordInline,
  registerWithPasswordInline,
  startPasswordResetInline,
  confirmPasswordResetInline,
  // Emailed codes and the TOTP step
  startEmailSignInInline,
  confirmEmailSignInInline,
  verifyTotpInline,
  // Your callback page, and what the server has enabled
  consumePending,
  getInlineConfig,
  // Account settings
  getAccountCredentials,
  revokeAccountCredential,
  rotateRecoveryCodes,
  enrollTotp,
  confirmTotp,
  disableTotp,
  deleteAccount,
} from "@headless-auth/sdk-web"; // or "http://localhost:3000/v1/elements.js"
```

Password and email sign-in return either the usual result or, for accounts with TOTP, a challenge to finish:

```ts
const base = { apiUrl, clientId, redirectUri };
let result = await signInWithPasswordInline({ ...base, identifier, password });
if (result.totpRequired) {
  const code = await askForCode(); // your own prompt
  result = await verifyTotpInline({ ...base, challenge: result, code }); // or { recoveryCode }
}
location.href = result.redirect;
```

To offer passkeys in the autofill of your own field, give it `autocomplete="username webauthn"` and start `autofillSignInInline` when the page shows it:

```ts
const autofill = new AbortController();
const result = await autofillSignInInline({ ...base, signal: autofill.signal });
if (result) location.href = result.redirect; // null: aborted, or not supported here
```

Call `autofill.abort()` before any other passkey prompt; browsers allow one at a time.

The account settings helpers wrap the `/v1/inline/account/*` self-service surface (see [Credential lifecycle](users-and-access.md#credential-lifecycle)) and take `{ apiUrl, accountToken }`.

A successful ceremony produces `{ code, codeVerifier, state, nonce, redirect }`. Registration/recovery also returns ten single-use `pkr-…` recovery codes exactly once. Pass `accountName` to choose the name the user's password manager shows for the new passkey; the service never stores it. Invite-gated registration accepts the token as `inviteToken`:

```ts
await registerInline({
  apiUrl: "http://localhost:3000",
  clientId: "default",
  redirectUri: "http://localhost:4000/callback",
  inviteToken: "pki_...",
});
```

## Adding another passkey (multi-device)

An already-enrolled user can add passkeys on other devices without recovery codes — they prove an existing passkey, then create the new one, all inline:

```ts
await addCredentialInline({
  apiUrl: "http://localhost:3000",
  clientId: "default",
  redirectUri: "http://localhost:4000/callback",
  deviceName: "Work laptop", // optional label stored on the credential
  accountName: "Alice", // optional name for the password manager; never stored
});
```

The result is the usual `{ code, … }` so the ceremony doubles as a fresh sign-in on the same pairwise `sub`.
