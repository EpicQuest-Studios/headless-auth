# @headless-auth/email

Transactional email for one-time codes and account notices: a branded email, plus three ways to hand it off.
It has no runtime dependencies and imports no other workspace package, so an older Node
or TypeScript project can copy or vendor it. It is `private` for now; publishing it later means
dropping `private`, adding a build step and choosing a name outside the `@headless-auth` scope.
Requires Node 20 or newer (`fetch`, `node:crypto`).

## What is in it

| Export | What it does |
| --- | --- |
| `renderEmail(options)` | Renders `{ text, html }` for a message with an optional code, brand, optional logo, footer and an optional button linking to your app |
| `createWebhookProvider({ url, secret, from?, hooks?, fetch? })` | Posts `{ kind, message }` as JSON, signed with HMAC-SHA256 |
| `createSmtpProvider({ transport, from, host?, hooks? })` | Sends through any Nodemailer-shaped transport (`{ sendMail }`) |
| `createConsoleProvider({ from? })` | Prints metadata only (id, kind, recipient domain, subject, expiry), never a code, link or address |
| `signWebhookPayload(secret, timestampSeconds, rawBody)` | The signature used by the webhook provider |
| `EmailSendError` | What providers throw: `code`, `retryable`, `retryAfterMs?` |

A provider is `{ name, send(message) }`. `send` resolves when the provider accepted the message and
throws an `EmailSendError` otherwise. `retryable` tells a queue whether trying again can help.

## Rendering

```ts
import { renderEmail } from "@headless-auth/email";

const { text, html } = renderEmail({
  brand: {
    name: "Acme",
    color: "#2563eb",
    logoUrl: "https://cdn.example.com/logo.png",
    logoWidth: 120,
    font: "Inter, Helvetica, Arial, sans-serif",
    footer: "Acme Ltd, 1 Example Street",
    button: { color: "#2563eb", textColor: "#ffffff", radius: 6 },
  },
  heading: "Reset your password",
  body: "Use the code below to choose a new password.",
  notice: "If you did not ask for this, you can ignore this email.",
  code: "prt_abc123",
  link: { url: "https://app.example.com/reset#type=password_reset&code=prt_abc123", label: "Reset password" },
});
```

- Everything you pass is escaped. Colours must be `#rrggbb`; the font may hold only letters, digits,
  spaces, commas, hyphens and quotes; the radius is 0 to 32; the logo width is 16 to 400; logo and link
  URLs must be http or https; name, heading and label must be one line. Anything else throws.
- When you pass a `code`, it is always in the mail. Wording cannot remove it. Leave it out for a notice.
- Omit `link` for a code-only mail.
- `renderButton(info) => string` replaces the button with your own HTML. Its output is trusted and not
  escaped, so build it from the values it is given. It cannot remove the code, which the layout places
  outside it.
- Mail clients ignore downloaded web fonts (Gmail and Outlook among them). The font stack only takes
  effect where the first font is already installed; the rest fall back down the stack. The logo image is
  the dependable way to carry a brand.

## Sending

```ts
import { createSmtpProvider, createWebhookProvider, EmailSendError } from "@headless-auth/email";
import { createTransport } from "nodemailer";

const smtp = createSmtpProvider({
  from: "Acme <auth@example.com>",
  transport: createTransport({
    host: "smtp.mx.cloudflare.net", port: 465, secure: true,
    auth: { user: "api_token", pass: process.env.CLOUDFLARE_API_TOKEN },
  }),
});

try {
  await smtp.send({ id, kind: "password_reset", to, subject, text, html, code, expiresAt });
} catch (error) {
  if (error instanceof EmailSendError && error.retryable) { /* try again later */ }
}
```

The message `id` becomes the SMTP `Message-ID` (`<id@domain-of-from>`), so a retry carries the same one.

### Failure handling

Errors carry a short code and a retry class only. They never contain the server's reply, the address,
the code or the credential, because replies can echo the recipient.

| Provider | Retryable | Permanent |
| --- | --- | --- |
| webhook | network error, timeout, 5xx, 429 (honours `Retry-After`, capped at 5 minutes) | other 4xx, any redirect |
| SMTP | 4xx replies, connection errors (`ECONNECTION`, `ETIMEDOUT`, `ESOCKET`, `EDNS`, ...), anything unrecognised | 5xx replies, `EAUTH`, `EENVELOPE`, `EMESSAGE` |

Codes look like `http_503`, `network`, `timeout`, `smtp_535` or `smtp_econnection`.

### Webhook signature

Every request carries `x-headless-auth-signature: t=<unix seconds>,v1=<hex>` where `v1` is the HMAC-SHA256
of `"<t>.<raw body>"` keyed with the shared secret. A receiver must compute it over the **raw** body, compare
in constant time, reject a `t` more than five minutes old, and treat the message `id` as an idempotency key,
because delivery is at-least-once.

```ts
import { createHmac, timingSafeEqual } from "node:crypto";

export function verify(secret: string, header: string, rawBody: string): boolean {
  const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header);
  if (!m || Math.abs(Date.now() / 1000 - Number(m[1])) > 300) return false;
  const expected = createHmac("sha256", secret).update(`${m[1]}.${rawBody}`).digest();
  return timingSafeEqual(expected, Buffer.from(m[2]!, "hex"));
}
```

The body is `{ "kind": "...", "message": { id, kind, to, subject, text, html, code?, link?, expiresAt, from? } }`.
The internal user id is never included.

## Hooks

`hooks.onRequest({ method, host, route, durationSeconds, status?, errorType? })` is called once per send,
for metrics. It receives no address, code, link or body, and an exception thrown inside it is ignored.
