# Account & credential management

How end users and the relying party (RP) manage sign-in methods on an existing
headless-auth account: enrolling additional passkeys, setting or resetting passwords,
verifying an email address, passwordless email sign-in, recovering an account,
revoking passkeys, and erasing an account.

The authoritative contract is [openapi/openapi.yaml](../openapi/openapi.yaml).
This document covers the account lifecycle only — registration, sign-in,
invites, and RBAC are covered in [users and access](users-and-access.md).

## Authentication surfaces

Credential management is deliberately split across four trust levels. Nothing
on this surface accepts more than one kind of authority:

| Actor | Credential | Endpoints |
| --- | --- | --- |
| End user (browser, inline) | WebAuthn ceremony or emailed one-time code — no account credential required | `POST /v1/inline/*` (CORS-allowlisted, PKCE + `bindToken` bound) |
| End user (step-up) | `Authorization: Bearer <account_token>` — see [the account token](#the-account-token) | `/v1/inline/credentials/add/options`, `/v1/inline/password/set`, `/v1/inline/email/verify/*`, `/v1/inline/account/*` |
| RP backend (on behalf of a user) | `client_id` + `client_secret` (JSON body or HTTP Basic) plus the user's pairwise `sub` | `/v1/inline/password/set`, `/v1/inline/email/verify/*`, `POST /v1/token` |
| Operator | `Authorization: Bearer <OPERATOR_TOKEN>` | `GET /v1/users/:sub/credentials`, `DELETE /v1/users/:sub/credentials/:credentialId`, `POST /v1/users`, `POST /v1/users/import`, `POST /v1/users/:sub/suspend` and `/reactivate`, `DELETE /v1/users/:sub`, and the rest of the management surface |

- The RP `CLIENT_ID`/`CLIENT_SECRET` pair does **not** authorize operator
  endpoints, and `OPERATOR_TOKEN` is never accepted on `/v1/inline/*`.
- An `id_token` tells your backend who signed in. It is never accepted as a
  bearer token.
- `sub` is always the pairwise subject from the id_token (stable for this
  deployment/client pair, unlinkable elsewhere). Operators can resolve it with
  `GET /v1/users` or `GET /v1/users/resolve?identifier=…`.

### The account token

For an account settings page, sign the user in again and ask for an account
token when your backend exchanges the code:

```bash
curl -X POST http://localhost:3000/v1/token -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=authorization_code -d scope=account \
  -d code="$CODE" -d code_verifier="$VERIFIER" -d redirect_uri=https://rp.example/callback
# → 200 { "id_token": "…", "token_type": "Bearer", "expires_in": 120,
#         "account_token": "…", "account_token_expires_in": 897 }
```

It works for any number of changes until **15 minutes after the sign-in**; then
calls return `401 unauthorized` and the user signs in again. If the account has
TOTP on, the sensitive calls also need a sign-in that used it, or they return
`403 reauth_required`. Suspending or erasing the user, resetting the password by
email and [recovering the account](#4-account-recovery-with-recovery-codes) stop
the token at once, for good.

**Some changes replace the token.** Setting a password, removing a passkey, turning
TOTP off and replacing a verified email end every account token and unused code of the
user, so nobody who got hold of one can carry on. The reply has a new `account_token`
for the person who made the change: **use it for the next call**, or that call returns
`401`. It stands for the same sign-in and ends at the same moment as the old one. The
same changes made with operator or client credentials end the tokens too, and return
none.

**Some changes need more than a password sign-in.** Someone who has only stolen the
password could otherwise lock the owner out for good, for example by turning on their own
TOTP. If the account has a passkey, or a verified email with `EMAIL_AUTH_ENABLED`, these
calls refuse a token from a password-only sign-in:

- turning on TOTP (`totp/enroll` and `totp/confirm`),
- verifying another email,
- adding or removing a passkey,
- making new recovery codes,
- deleting the account.

They return `403 reauth_required`, and `methods` says which sign-ins would do. Let the
user sign in once more with one of them, for example with
`<headless-auth-login methods="passkey email">`, and repeat the change:

```json
{ "error": { "code": "reauth_required", "methods": ["passkey", "email"], "message": "…" } }
```

For a passkey this is checked when the addition begins and again when it finishes, because
the account may have got something stronger in between.

A sign-in with password and TOTP is fine too. An account that has only a password is not
affected, and setting a password needs nothing stronger. Someone who lost both their
mailbox and their passkey can't make these changes alone: your backend can verify a new
email with its client credentials and `sub`, and an operator can remove the lost passkey or
[delete the account](#5-listing-revoking-and-erasing-credentials).

**Its holder can change the password and, after a strong enough sign-in, add a passkey or
delete the account.** So:

- ask for `scope=account` only when the user opens their settings, not on every
  sign-in;
- check that the `sub` matches your session before you use it;
- give it to the browser only on that page and keep it in memory, never in
  `localStorage` or a cookie. Or keep it on your backend and proxy the calls.

## Ceremony conventions

- Init endpoints (`*/options`, `*/start`) accept `client_id`, `redirect_uri`,
  `code_challenge` plus optional `state`, `nonce`, `action_context`,
  `device_name`, `invite_token`, `pow`. Field names are snake_case only.
- `account_name` (1–64 characters) is what the user's password manager shows next
  to a new passkey. The service puts it into the creation options and never
  stores or logs it. Without it, the passkey shows the username, else the
  verified email, else `RP_NAME` and a short code. When adding a passkey without
  an account token, send it with the first `/verify` call, which returns the
  creation options.
- Verify endpoints accept `{ requestId, bindToken, response }`. The
  `bindToken` ties the verify call to the browser that opened the ceremony;
  server-side ceremony state expires after 5 minutes (`410 expired`).
- A completed ceremony returns a one-time `code` and a `redirect` URL. The RP
  backend exchanges the code at `POST /v1/token` (with `code_verifier`,
  `client_id`, `client_secret`, `redirect_uri`) for an ES256 `id_token`
  (`{ id_token, token_type: "Bearer", expires_in: 120 }`).
- Errors share the `{ "error": { "code", "message" } }` envelope; `429`
  responses carry `Retry-After`. When `POW_ENABLED` covers a flow, `403
  pow_required`/`pow_invalid` envelopes embed a fresh single-use challenge to
  solve and resubmit in the `pow` field.
- Request bodies are limited to 64 KiB (`413 payload_too_large`), and a global
  per-IP limiter caps `/v1/*` at 30 req/min for browser-callable paths and
  300 req/min for server-to-server paths, before any per-route limits below.
  `/v1/token` has its own cap, `TOKEN_RATE_LIMIT_PER_MINUTE` (3000 by default).

## 1. Adding another passkey

`POST /v1/inline/credentials/add/options` and
`POST /v1/inline/credentials/add/verify` enroll an additional passkey on an
existing account — the "I also want to sign in on my phone" flow. No recovery
code is involved and recovery codes are **not** rotated. One server-side
request carries the ceremony through two phases; `device_name` passed at
options time is stored on the new credential.

### Default flow: prove an existing passkey first

```
POST /v1/inline/credentials/add/options      → request options  (assert phase)
POST /v1/inline/credentials/add/verify       → creation options (stage=create, rotated bindToken)
POST /v1/inline/credentials/add/verify       → enrolled         (stage=complete, code)
```

**Step 1 — options.** Request body is the standard `InlineInit`
(`client_id`, `redirect_uri`, `code_challenge`, optional `device_name`,
`state`, `nonce`, `action_context`, `pow` — gated by the `login`
proof-of-work flow group when `POW_ENABLED`). With no `Authorization`
header the response is `201`:

```json
{ "requestId": "…", "bindToken": "…", "options": { /* WebAuthn request options */ } }
```

**Step 2 — verify, assert phase.** Send `{ requestId, bindToken, response }`
where `response` is the `navigator.credentials.get()` assertion JSON made with
an already-enrolled passkey. On success (`200`):

```json
{
  "ok": true,
  "stage": "create",
  "requestId": "…",
  "bindToken": "…",           // rotated — required for the next call
  "options": { /* WebAuthn creation options */ }
}
```

The `bindToken` is rotated in the same transaction; the phase-2 verify **must**
use the rotated token. The creation options already carry the account's
existing passkeys in `excludeCredentials` so the same authenticator cannot be
enrolled twice (a race or stale client still fails with `400 credential_exists`).

**Step 3 — verify, create phase.** Send `{ requestId, bindToken, response }`
with the `navigator.credentials.create()` attestation JSON and the rotated
`bindToken`. On success (`200`):

```json
{ "ok": true, "stage": "complete", "acr": "urn:headless-auth:acr:passkey", "code": "…", "state": "…", "redirect": "…" }
```

The minted `code` doubles as a fresh sign-in on the same pairwise `sub` —
exchange it at `/v1/token` as usual.

### Shortcut flow: account token

When the user authenticated with a non-passkey method (e.g. a password-first
account when `PASSWORD_AUTH_ENABLED=true`), pass an account token at options
time to skip the assert phase entirely:

```bash
curl -X POST http://localhost:3000/v1/inline/credentials/add/options \
  -H "content-type: application/json" \
  -H "authorization: Bearer $ACCOUNT_TOKEN" \
  -d '{"client_id":"default","redirect_uri":"https://rp.example/callback",
       "code_challenge":"…","device_name":"Work laptop"}'
# → 201 { "requestId", "bindToken", "options": { /* creation options */ }, "stage": "create" }
```

A valid account token skips straight to the create phase; an invalid or expired
one returns `401 unauthorized`.
There is no RP-credentials mode for this endpoint — the only on-behalf-of
alternative is proving a passkey inline.

### SDK

```ts
import { addCredentialInline } from "@headless-auth/sdk-web"; // or "http://localhost:3000/v1/elements.js"

await addCredentialInline({
  apiUrl: "http://localhost:3000",
  clientId: "default",
  redirectUri: "https://rp.example/callback",
  deviceName: "Work laptop", // optional
  accountName: "Alice",      // optional; shown in the password manager, never stored
  accountToken,              // optional; skips the assert phase
});
// → { code, codeVerifier, state, nonce, redirect }
```

## 2. Setting, changing, and resetting a password

The login element covers password sign-up, sign-in and reset. For your own forms,
the SDK has `registerWithPasswordInline`, `signInWithPasswordInline`,
`startPasswordResetInline` and `confirmPasswordResetInline`. Their
requests are described below.

All `/v1/inline/password/*` endpoints require `PASSWORD_AUTH_ENABLED=true` and
otherwise return `404 feature_disabled`. Password strength is enforced against
`PASSWORD_MIN_LENGTH` (`400 password_too_weak`). Passwords and hashes are never
logged or returned.

**Easy-to-guess passwords** are refused with `400 password_too_common`: those made
only of one or two common words, keyboard or counting runs, repeats, or the
account's username, email or `RP_NAME`, with digits or symbols around them
(`password1234`, `Acme2025!!`). `PASSWORD_BLOCKLIST_FILE` adds your own list, one
password per line, such as a list of leaked passwords. The check applies to new
passwords only; existing and imported ones keep working.

**Sign-up with an email.** `POST /v1/inline/password/register` never says that an
email belongs to someone else. A taken address gets the same `201` as a free one
and the person is signed in to a new account, but the address is not attached to
it. Its owner gets an `address_in_use` email instead of a code, at most once a day.
So after sign-up, don't tell people their email is confirmed or unused: say that a
code is on its way and that they should check their inbox. Someone who forgot they
already had an account ends up with a second, empty one; the email tells them to
use the first. A taken **username** is still reported (`409 username_taken`).
Without `EMAIL_AUTH_ENABLED` the email is ignored, so ask for a username.

**Known devices.** Someone who guesses wrong passwords can use up an account's
sign-in limit. So that this doesn't lock out the owner, password sign-in,
sign-up and reset confirm return a `device_token`. Keep it on the device and send
it as `device_token` with the next `/v1/inline/password/login`: that device then
has its own limit instead of the account's. The limit of 10 sign-ins per IP in 5
minutes still applies, so people behind one address (an office, a VPN, some mobile
networks) can still block each other. The SDK does this in `localStorage`. The token
lasts 180 days, signs nobody in, and stops working when the password changes.

### Set or change — `POST /v1/inline/password/set`

Upserts the account's single password credential; passkeys on the account are
untouched, so the same `sub` can then sign in with either method. Optionally
sets the canonical lowercase `username` (`^[a-z0-9_.-]{3,32}$`; `409
username_taken`).

Two authentication modes:

**End-user self-service** — `Authorization: Bearer <account_token>`. The `sub` body
field is optional and, when present, must equal the token's subject (`403
forbidden` on mismatch):

```bash
curl -X POST http://localhost:3000/v1/inline/password/set \
  -H "content-type: application/json" \
  -H "authorization: Bearer $ACCOUNT_TOKEN" \
  -d '{"password":"new-long-password","username":"alice"}'
# → 200 { "ok": true, "sub": "…", "username": "alice", "password_set": true }
```

**RP on behalf of a user** — `client_id`/`client_secret` in the JSON body or
HTTP Basic auth, plus a required `sub`. Missing `sub` → `400 bad_request`, bad
credentials → `401 invalid_client`, unknown/inactive user → `404 not_found`:

```bash
curl -X POST http://localhost:3000/v1/inline/password/set \
  -H "content-type: application/json" \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d '{"sub":"…pairwise sub…","password":"new-long-password"}'
```

Setting a password does not revoke passkeys, rotate recovery codes, or
invalidate in-flight ceremonies, except that a password sign-in still waiting
for its TOTP code is cancelled.

### Reset — `POST /v1/inline/password/reset/start` → `/confirm`

A verified-email reset flow for users who forgot their password. Both endpoints
are unauthenticated and anti-enumeration.

**Start.** Body: `{ "email": "…", "pow": "…" }` (`pow` only when the
`password` flow group is protected). Always returns `202 { "ok": true }` for
well-formed requests, whether or not the address is known. When an **active**
user owns that **verified** email, a one-time `prt_…` token is stored as a
SHA-256 hash (TTL `EMAIL_VERIFICATION_TTL_SECONDS`) and delivered through the
configured `EmailProvider`.

```bash
curl -X POST http://localhost:3000/v1/inline/password/reset/start \
  -H "content-type: application/json" \
  -d '{"email":"alice@example.com"}'
# → 202 { "ok": true }
```

**Confirm.** Body: `{ "email": "…", "token": "prt_…", "password": "…" }`.
Atomically consumes the `password_reset` challenge — it must match the
normalized email and belong to an active user still holding that verified
address — then upserts the password credential and **invalidates all
in-flight authorization codes and pending/approved ceremonies** for the user
(`revokePendingAuthStateForUser`), so a reset cannot race a queued sign-in.

```bash
curl -X POST http://localhost:3000/v1/inline/password/reset/confirm \
  -H "content-type: application/json" \
  -d '{"email":"alice@example.com","token":"prt_…","password":"new-long-password"}'
# → 200 { "ok": true, "password_reset": true }
# → 400 { "error": { "code": "invalid_code", … } } on a bad/expired token
```

Delivery note: reset email is queued and sent through `EMAIL_PROVIDER`
(`webhook` or `smtp`; `console` prints metadata only). See
[Email delivery](#email-delivery). With `EMAIL_PROVIDER=disabled` the challenge
is stored but nothing is delivered. `EMAIL_AUTH_ENABLED` is **not** required for password reset —
the gate is `PASSWORD_AUTH_ENABLED` alone.

## 3. Email verification and passwordless email sign-in

All `/v1/inline/email/*` endpoints require `EMAIL_AUTH_ENABLED=true` and
otherwise return `403 feature_disabled`. Tokens are one-time, purpose-scoped
(`verify_email` vs `email_login`), stored only as SHA-256 hashes, and expire
after `EMAIL_VERIFICATION_TTL_SECONDS`.

### Verify an email — `POST /v1/inline/email/verify/start` → `/confirm`

Verifying writes `email` + `email_verified_at` onto the user row, which makes
the address usable for password login, password reset, and email OTP login.
Unverified email is never used to link identities. If the address belongs to
another account, start answers as usual but sends no code: the owner gets an
`address_in_use` email instead.

Both steps act on one account and need proof of it — the emailed code only shows
who reads the inbox. Without that proof, someone could register with your user's
address and take it over when the user follows the link. Send either:

- `Authorization: Bearer <account_token>` — the signed-in user. With TOTP on, the
  sign-in must have used it or a passkey (`403 reauth_required`).
- RP credentials (`client_id`/`client_secret` body or Basic) plus `sub` — the RP
  on behalf of a user (`400 bad_request` without `sub`, `404 not_found` for an
  unknown/inactive subject).

Anything else is `401`. The link is often opened on another device or after the
account token expired, so the normal setup is: the page behind the link posts the code to
your backend, which confirms with RP credentials and the `sub` **from its own
session**. Never take `sub` from the request. If nobody is signed in, ask the user
to sign in first.

**Start.** Body: `{ "email": "…" }`. Also the resend path. Sends a fresh `evt_…`
code, voids the account's earlier ones and returns `202 { "ok": true }`.

**Confirm.** Body: `{ "email": "…", "token": "evt_…" }`. Atomically consumes the
challenge and marks the email verified. A code issued to another account is
`invalid_code` and is not consumed:

```bash
curl -X POST http://localhost:3000/v1/inline/email/verify/confirm \
  -u "$CLIENT_ID:$CLIENT_SECRET" -H "content-type: application/json" \
  -d '{"sub":"…pairwise sub…","email":"alice@example.com","token":"evt_…"}'
# → 200 { "ok": true, "email": "alice@example.com", "email_verified": true }
# → 400 invalid_code | 401 no account proof | 409 conflict (verified elsewhere since)
```

### Passwordless email OTP login — `POST /v1/inline/email/login/start` → `/confirm`

**Start.** Body: `{ "email", "redirect_uri", "code_challenge", "state"?,
"nonce"?, "pow"? }` — the same allowlisted `redirect_uri`/Origin and PKCE rules
as passkey ceremonies. Always `202 { "ok": true }` for well-formed requests; an
`eml_…` code is dispatched only when an active user owns that verified email.

**Confirm.** Body: `{ "token": "eml_…", "redirect_uri", "code_challenge",
"state"?, "nonce"? }` — note there is no `email` field; the token identifies
the user. Consumes the challenge atomically and mints the usual authorization
code:

```json
{ "ok": true, "acr": "urn:headless-auth:acr:email", "code": "…", "state": "…", "redirect": "…", "redirect_uri": "…" }
```

Exchange the `code` at `/v1/token` with the matching `code_verifier` and
`redirect_uri`. The resulting id_token carries `acr=urn:headless-auth:acr:email` and
`amr=["otp"]` on the account's unchanged pairwise `sub`.

### TOTP second factor

TOTP (authenticator app codes, RFC 6238: SHA-1, 6 digits, 30 s) is an optional
second step after **password** and **email code** sign-in. Passkey sign-in never
asks for it. Each user turns it on for themselves.

**Set-up** needs an account token and `TOTP_ENABLED=true`:

```bash
curl -X POST http://localhost:3000/v1/inline/account/totp/enroll \
  -H "authorization: Bearer $ACCOUNT_TOKEN"
# → 200 { "secret": "BASE32…", "otpauth_uri": "otpauth://totp/…" }  (show the URI as a QR code)

curl -X POST http://localhost:3000/v1/inline/account/totp/confirm \
  -H "authorization: Bearer $ACCOUNT_TOKEN" -H "content-type: application/json" \
  -d '{"code":"123456"}'
# → 200 { "ok": true, "recoveryCodes": ["pkr-…", "… (10 total)"] }
```

A set-up not confirmed within an hour is discarded. `recoveryCodes` appears only
when the account had no unused codes; existing ones stay valid. The SDK helpers are `enrollTotp`, `confirmTotp`, and `disableTotp`.

**Sign-in.** For an enrolled user, `/v1/inline/password/login` and
`/v1/inline/email/login/confirm` return no authorization code:

```json
{ "ok": true, "totp_required": true, "totp_token": "ttc_…", "expires_in": 300 }
```

Ask for the code and finish:

```bash
curl -X POST http://localhost:3000/v1/inline/totp/verify \
  -H "content-type: application/json" -H "origin: https://rp.example" \
  -d '{"totp_token":"ttc_…","redirect_uri":"https://rp.example/callback","code":"123456"}'
# → 200 the usual { code, redirect, … }; exchange it at /v1/token as before
# → 401 invalid_code | invalid_totp_token (start the sign-in again) | 429
```

The id_token keeps its `acr`; `amr` becomes `["pwd","otp","mfa"]` or
`["otp","mfa"]`. A code is accepted once. Authenticator codes are limited to 5
attempts per user per 5 minutes and 25 per 24 hours; recovery codes have their
own limit of 5 per 5 minutes, so they still work when the daily cap is used up.

**Lost authenticator.** In order of preference:

1. Send `recovery_code` instead of `code` to `/v1/inline/totp/verify`; that code
   is used up. Then disable TOTP and set it up again.
2. An operator resets it: `DELETE /v1/users/:sub/totp`, or
   `headlessauthctl users reset-totp <user>`.

A user with TOTP and **no passkey** cannot use a recovery code at
`/v1/inline/recover/*`: one code would otherwise replace both password and TOTP.
Turning `TOTP_ENABLED` off only stops new set-up; enrolled users are still asked.

## Email delivery

Three emails (`verify_email`, `password_reset`, `email_login`) carry a one-time code in the message
itself and, when you configure a link, a button to a page in **your** app. headless-auth serves no HTML
of its own. The others are [security notices](#security-notices).

### How a mail is sent

The mail is written to the `email_outbox` table **in the same transaction** as its code, and a timer inside the
API sends it, normally within milliseconds of the request. Consequences:

- A provider outage never fails a request. `reset/start`, `login/start`, `verify/start` and `register` answer the
  same whether the provider is up or down, and the mail goes out after it recovers, while the code is still valid
  (`EMAIL_VERIFICATION_TTL_SECONDS`).
- A request that rolls back leaves no queued mail, and a queued mail always has its code.
- Retries wait 5 s, 15 s, 45 s, 2 min, then every 5 min (each varied by +/-20 %), until the code expires. A permanent
  failure (a rejected recipient or login, an HTTP 4xx other than 429) is dropped at once.
- The queued row holds the address, subject and code only **sealed** with `EMAIL_QUEUE_ENCRYPTION_KEY`
  (AES-256-GCM). Erasing a user deletes their queued mail.
- Delivery is **at-least-once**. If a pod dies after the provider accepted a mail but before it recorded that,
  the mail is sent again. The message `id` is stable across retries, so receivers should dedupe on it (SMTP
  relays see the same `Message-ID`).
- "Accepted" means the provider took the mail. Bounces, complaints and spam placement stay with your provider.

### Cloudflare (or any SMTP service)

```bash
EMAIL_PROVIDER=smtp
EMAIL_FROM="Acme <auth@example.com>"
EMAIL_SMTP_HOST=smtp.mx.cloudflare.net
EMAIL_SMTP_PORT=465          # implicit TLS
EMAIL_SMTP_USER=api_token
EMAIL_SMTP_PASSWORD=<your Cloudflare API token>
```

The sending domain must be onboarded with Cloudflare Email Service first, and the token needs its sending
permission; some plans limit sending to verified recipients. Any other SMTP service (SES, Postmark, Mailgun,
your own relay) works the same way with its own host, port and login. Port 465 uses TLS from the first byte;
other ports must offer STARTTLS in production, and plain SMTP is refused there (it is allowed elsewhere so a
local catcher works). Timeouts are 10 seconds. The connection and login are checked once at start-up and a
failure only logs a warning (`email_smtp_check_failed` with an error code), because `/readyz` never depends on
mail.

Run the operator test send after configuring, to prove the whole path (the start-up check cannot):

```bash
headlessauthctl email test --to you@example.com
curl -X POST http://localhost:3000/v1/email/test \
  -H "Authorization: Bearer $OPERATOR_TOKEN" -H 'content-type: application/json' \
  -d '{"to":"you@example.com"}'
# → 200 { "ok": true }   or   { "ok": false, "reason": "smtp_535" }
```

It sends one mail marked `[Test]` straight through the provider (not the queue), is limited to three per ten
minutes, and is audited as `email.test_sent` without the address. The reason is a code only, never the provider's
reply text.

For local development run a mail catcher such as Mailpit (`docker run -p 1025:1025 -p 8025:8025
axllent/mailpit`) and set `EMAIL_SMTP_HOST=127.0.0.1 EMAIL_SMTP_PORT=1025`. The `console` provider cannot show
real mail: it prints the id, kind, recipient domain, subject and expiry, never the code, link or address.

### Webhook receivers

With `EMAIL_PROVIDER=webhook` the API posts `{ "kind", "message": { id, kind, to, subject, text, html, code,
link?, expiresAt, from? } }` to `EMAIL_WEBHOOK_URL` (https in production, redirects are refused, 8 s timeout).
Network errors, timeouts, 5xx and 429 are retried (a larger `Retry-After`, up to 5 minutes, wins); other 4xx are not.
Security notices have no `code` or `link`. Every request is signed with `EMAIL_WEBHOOK_SECRET`:

```text
x-headless-auth-signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<raw body>">
```

A receiver must compute the HMAC over the **raw** body, compare in constant time, reject a `t` more than five
minutes old, and dedupe on `message.id`. A verification function is in
[packages/email/README.md](../packages/email/README.md). To rotate the secret, have the receiver accept the old and
new value, switch `EMAIL_WEBHOOK_SECRET`, then drop the old one. Fully custom HTML is possible here: the receiver
gets the raw fields and can render its own mail.

### Security notices

When something about an account changes, its owner gets an email, so a stranger cannot take it over quietly:

| Kind | Sent when |
| --- | --- |
| `email_changed` | the address was replaced; goes to the **old** address and does not name the new one |
| `password_changed` | the password was set, changed or reset |
| `passkey_added` | another passkey was added |
| `passkey_removed` | a passkey was removed, by the user or an operator |
| `account_recovered` | a recovery code was used (one mail, also covering what recovery removed) |
| `recovery_codes_rotated` | the user replaced their recovery codes |
| `totp_enabled` | TOTP was turned on (one mail, also when it created the first recovery codes) |
| `totp_disabled` | TOTP was turned off, by the user or an operator |
| `address_in_use` | someone tried to use the address for another account; at most once a day |
| `api_key_created` | a self-service API key was created for the account (never names the token, label or audience) |

Notices go only to a **verified** address, so accounts without one get none, and they need a mail provider but not
`EMAIL_AUTH_ENABLED`. They have no code and no link, which also makes a fake one easier to spot. They are queued in
the same transaction as the change and dropped if they cannot be sent within 24 hours. There is no switch to turn
them off.

### Branding and wording

| Setting | Meaning |
| --- | --- |
| `EMAIL_BRAND_NAME` | brand in subject and header; defaults to `RP_NAME`; one line |
| `EMAIL_BRAND_COLOR` | accent colour, `#rrggbb` (default `#2563eb`) |
| `EMAIL_BRAND_LOGO_URL`, `EMAIL_BRAND_LOGO_WIDTH` | public image (https in production), 16 to 400 px wide (default 120); alt text is the brand name |
| `EMAIL_BRAND_FONT` | font stack, letters, digits, spaces, commas, hyphens and quotes only |
| `EMAIL_FOOTER_TEXT` | up to 300 characters, e.g. a company address |
| `EMAIL_BUTTON_COLOR`, `EMAIL_BUTTON_TEXT_COLOR`, `EMAIL_BUTTON_RADIUS` | button style; text colour defaults to black or white by brightness; radius 0 to 32 (default 6) |
| `EMAIL_LINK_URL` | https in production, no `#`; the only source of the link host |
| `EMAIL_TEMPLATES_FILE` | JSON file with wording per email, read once at start-up |

Mail clients ignore downloaded web fonts (Gmail and Outlook among them), so the font stack only takes effect where
its first font is installed; the logo is the dependable way to carry a brand. Everything is escaped, and the code is
always in the mail: wording cannot remove it. Invalid settings stop start-up with a message naming the setting.

`EMAIL_TEMPLATES_FILE` (example: [email-templates.example.json](email-templates.example.json)) may set, per kind,
any of `subject`, `heading`, `body`, `notice`, `button_label`, `link_url` and `button`. Anything left out keeps the
built-in English text. Rules:

- Plain text only; blank lines in `body` start a new paragraph. At most 500 characters per field; subject, heading,
  notice and button label are one line.
- Security notices take `subject`, `heading`, `body` and `notice` only, with `{{brand}}` as the only placeholder.
- In the other emails, placeholders are `{{brand}}` and `{{expires_minutes}}` only. An unknown placeholder, an unknown kind or field, or
  `{{code}}` in wording stops start-up.
- `"button": false` shows only the code. `registration` and later verification share `verify_email`.
- Mails are rendered when queued, so a queued mail keeps the wording it was created with. Change the file, then
  restart. Every replica should see the same file (a mounted ConfigMap in Kubernetes), though a difference only
  changes wording.
- Each deployment sends one language.

### The link to your app

The button goes to `EMAIL_LINK_URL#type=<kind>&code=<code>` (for example
`https://app.example.com/auth#type=password_reset&code=prt_...`). A per-email `link_url` replaces it for that email;
it may contain `{{code}}` and `{{type}}`, which are URL-encoded when inserted, and a `#` is allowed only together with
`{{code}}`. The host comes **only** from settings, never from the request (`Origin`, `Host`, `redirect_uri`), and
the link carries no address.

The code is a bearer secret, so the page behind the link must:

- use no third-party scripts and send a strict `Content-Security-Policy`;
- read the fragment, then remove it from the address bar (`history.replaceState`) and never send it to analytics;
- not submit the code itself anywhere except to the matching `/confirm` call — for `verify_email`, through your
  backend, which confirms for the signed-in user ([Verify an email](#3-email-verification-and-passwordless-email-sign-in));
- ask the user for their email address on reset and verify pages (the confirm calls need it);
- for email sign-in, tell the user to finish in the original page, because the sign-in is bound to the browser
  that started it.

Putting `{{code}}` in a query string instead of after `#` works if your page needs it, but the code then reaches
server logs and referrers.

### DNS, monitoring and replicas

- Publish SPF and DKIM for the sending domain and a DMARC policy; the provider's onboarding shows the records.
  Without them, mail from a new domain tends to land in spam.
- Metrics: `headless_auth_email_submissions_total{kind,provider,result}` (`accepted`, `retry`, `failed`,
  `undecryptable`; per pod, so sum them) and the gauges `headless_auth_email_outbox_pending` and
  `headless_auth_email_outbox_oldest_age_seconds` (they describe the whole database, so every pod reports the same
  value; take the **max**, not the sum). Log lines (`email_submission`) carry result, id, kind, provider, attempt and
  error code only. An example alert:

  ```yaml
  - alert: HeadlessAuthEmailFailing
    expr: |
      sum(rate(headless_auth_email_submissions_total{result=~"retry|failed"}[10m]))
        / clamp_min(sum(rate(headless_auth_email_submissions_total[10m])), 0.001) > 0.2
    for: 15m
  - alert: HeadlessAuthEmailBacklog
    expr: max(headless_auth_email_outbox_oldest_age_seconds) > 300
    for: 5m
  ```

- Several replicas (PostgreSQL): every pod runs the same timer and claims rows with `FOR UPDATE SKIP LOCKED`, so a
  row is sent by one pod at a time; a stalled pod's lease ends after 60 seconds and its late write cannot undo the
  new owner's. **Every replica must use the same `EMAIL_QUEUE_ENCRYPTION_KEY`.** A pod with a different key never
  deletes a row it cannot read; it counts it as `undecryptable` and leaves it for a pod with the right key. Pods need
  working clocks (NTP); a few seconds of skew is harmless. SQLite stays a single-instance setup.
- Rolling back to a version without the queue leaves queued rows unsent until they expire, and only a version
  with the queue deletes them. After a rollback run `DELETE FROM email_outbox` by hand.

## 4. Account recovery with recovery codes

Registration and every completed recovery mint exactly ten single-use
`pkr-XXXXXXXX-XXXXXXXX` recovery codes, returned once in `recoveryCodes`. They
are stored only as HMAC digests and are the offline path back into an account
when every authenticator is lost.

**Options — `POST /v1/inline/recover/options`.** Standard `InlineInit` plus a
required `recovery_code`:

```bash
curl -X POST http://localhost:3000/v1/inline/recover/options \
  -H "content-type: application/json" \
  -d '{"client_id":"default","redirect_uri":"https://rp.example/callback",
       "code_challenge":"…","recovery_code":"pkr-…","device_name":"New laptop"}'
# → 201 { "requestId", "bindToken", "options": { /* creation options */ } }
# → 400 invalid_code when the code is invalid or already used
```

The code is validated up front (HMAC lookup + active-user check) but consumed
only inside the verify transaction, so an abandoned ceremony does not burn the
code. The returned creation options exclude the account's existing credentials.

**Verify — `POST /v1/inline/recover/verify`.** `{ requestId, bindToken,
response }` with the new attestation. One transaction then:

1. consumes the presented recovery code,
2. enrolls the replacement passkey (with the optional `device_name`),
3. **revokes every pre-existing passkey and removes the password** — a lost or
   stolen one can no longer sign in. Everything still in progress ends with
   them: account tokens, unused codes, half-finished sign-ins and passkey
   additions, emailed codes and unconfirmed TOTP,
4. consumes all remaining recovery codes and mints a fresh set of ten,
5. mints the one-time authorization `code`.

```json
{ "ok": true, "acr": "urn:headless-auth:acr:passkey", "code": "…", "state": "…",
  "redirect": "…", "recoveryCodes": ["pkr-…", "… (10 total)"], "passwordRemoved": true,
  "email": "alice@example.com", "totpEnabled": true }
```

When `passwordRemoved` is `true`, offer the user to set a new password with
`/v1/inline/password/set`. The login element tells them the old one is gone.

**The email and TOTP stay on the account**, because most recoveries are lost
devices. But someone who took the account over may have set them, and could sign in
or reset the password with that email again. `email` (the verified address, or
`null`) and `totpEnabled` say what is left: show both and ask whether they are
theirs. The login element does. To put it right, the user

- verifies their own address, which replaces the other one, and
- turns TOTP off with one of the new recovery codes:
  `DELETE /v1/inline/account/totp` with `{ "recovery_code": "pkr-…" }`.

To add a device while a passkey is still at hand, use the
`/v1/inline/credentials/add/*` ceremony instead: it never revokes credentials
and never rotates recovery codes.

## 5. Listing, revoking, and erasing credentials

### The operator credential-management surface

These endpoints accept **only** `Authorization: Bearer <OPERATOR_TOKEN>`. The
RP client pair is rejected with `401 unauthorized` — keep `OPERATOR_TOKEN` on
the server side; it must never reach a browser or mobile client.

```bash
# Credential inventory — safe metadata only (ids, labels, transports, backup
# flags, epoch-ms timestamps); public keys, counters, and handles never leave.
curl -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB/credentials
# → { "sub": "…", "credentials": [
#      { "credentialId", "deviceName", "transports", "aaguid",
#        "backupEligible", "backupState", "createdAt", "lastUsedAt" } ] }

# Revoke one passkey
curl -X DELETE -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB/credentials/$CREDENTIAL_ID
# → 200 { "ok": true, "remainingCredentials": 1 }
# → 404 not_found (unknown sub, or credentialId not on that sub)
# → 409 last_credential

# Suspend the account: every sign-in method and token stops working, nothing is
# deleted. End your own sessions for the sub too.
curl -X POST -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB/suspend
# → 200 { "ok": true, "sub": "…", "status": "suspended" }
# Undo with POST …/reactivate → "status": "active"

# Erase the account — GDPR Art. 17
curl -X DELETE -H "authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/$SUB
# → 200 { "ok": true } — user row, passkeys, the password credential,
#   recovery codes, email verification rows, and RBAC assignments are
#   removed (ON DELETE CASCADE); auth_requests keep no user link.
```

The `:sub` path parameter is the pairwise subject. A `credentialId` is only
revocable when it belongs to that `sub` — a cross-account id returns `404`, so
the value can safely travel through an RP route parameter.

### Creating and importing users

Operators can add users in any `REGISTRATION_MODE`:

```bash
curl -X POST -H "authorization: Bearer $OPERATOR_TOKEN" -H "content-type: application/json" \
  http://localhost:3000/v1/users \
  -d '{"username":"alice","email":"alice@example.com","email_verified":true,"password":"…"}'
# → 201 { "sub": "…", "username": "alice", "email": "alice@example.com", … }
```

To move an existing user base, export one JSON object per line and import the file:

```json
{"ref":"42","username":"alice","password_hash":"$2b$12$…"}
{"ref":"43","email":"bob@example.com","email_verified":true}
```

```bash
headlessauthctl users import users.jsonl
# created: 2
# conflicts: 0
# invalid: 0
# created	42	<sub>
# created	43	<sub>
```

`ref` is your own user ID. It is not stored, so save the printed `ref` → `sub`
pairs: `sub` is what your app gets in every `id_token`. The CLI sends batches to
`POST /v1/users/import` (up to 500 users and 1 MiB each) and exits with `1` when
a row is invalid. Running a file again is safe; users that exist are reported as
`conflict`. If a run was cut off, find a missing `sub` with `GET /v1/users/resolve`.

- `password_hash` takes bcrypt (`$2a$`, `$2b$`, `$2y$`, cost 4–14) or an argon2id
  PHC string. bcrypt and weak argon2id hashes are replaced with our own argon2id
  settings at the user's next password sign-in. Passwords over 72 bytes stay on
  bcrypt, which ignores everything past that.
- argon2id settings are limited, because anyone can trigger a check by typing a
  password: memory up to 256 MiB, memory × passes up to 768 MiB, parallelism up to
  8, and a hash of at least 16 bytes. Anything else is `unsupported_password_hash`;
  import that user without it and let them reset the password.
- An email needs `"email_verified": true`. Set it only if your old system really
  verified the address: it is a way to sign in.
- Every user needs a sign-in method that is enabled here: a password, or a
  verified email with `EMAIL_AUTH_ENABLED=true`. Otherwise the row is
  `no_sign_in_method`.
- Until a bcrypt user has signed in once, a wrong password for them takes longer
  to reject than one for an unknown user, so someone measuring response times
  can tell that the account exists.

### Self-service account endpoints

End users manage their own account through `/v1/inline/account/*`, all
authenticated by `Authorization: Bearer <account_token>` (see
[the account token](#the-account-token)). Its `sub` must resolve to an
**active** user; anything else is `401 unauthorized`. These endpoints never accept `OPERATOR_TOKEN` or RP client
credentials, and CORS follows the same `ALLOWED_ORIGINS` allowlist as the rest
of `/v1/inline/*` (preflights advertise `GET, POST, DELETE, OPTIONS`).

```bash
# Credential inventory — same safe metadata as the operator list, plus
# username/email/hasPassword/totpEnabled for the token's own subject.
curl -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials
# → 200 { "sub": "…", "username": null, "email": null, "emailVerified": false,
#         "hasPassword": false, "credentials": [
#           { "credentialId", "deviceName", "transports", "aaguid",
#             "backupEligible", "backupState", "createdAt", "lastUsedAt" } ] }

# Revoke one of the user's own passkeys
curl -X DELETE -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials/$CREDENTIAL_ID
# → 200 { "ok": true, "remainingCredentials": 1,
#         "account_token": "…", "account_token_expires_in": 612 }  (use it from now on)
# → 403 reauth_required | 404 not_found | 409 last_credential

# Rotate the recovery-code set — ten fresh pkr-… codes, shown once
curl -X POST -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/recovery-codes/rotate
# → 200 { "recoveryCodes": ["pkr-…", "… (10 total)"] }
# → 403 reauth_required

# Erase the account — GDPR Art. 17 self-service
curl -X DELETE -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account
# → 200 { "ok": true, "erased": true } — user row, passkeys, the password
#   credential, recovery codes, email verification rows, and RBAC assignments
#   are removed (ON DELETE CASCADE); auth_requests.user_id and
#   registration_invites.consumed_by_user_id are set to NULL so ceremony
#   history keeps no user link. audit_events rows are intentionally kept —
#   see "Data retention" below — so /v1/audit pollers can observe the
#   user.erased event after the account is gone.
# → 403 reauth_required
```

`403 reauth_required` means this sign-in was too weak for the change: the account has
TOTP on and the sign-in did not use it, or it was a password sign-in and the account has
something stronger. See [the account token](#the-account-token).

Revocation is scoped to the token's own `sub` — a `credentialId` belonging to
another user returns `404 not_found`. The last-credential guard is identical
to the operator rule: deleting the final passkey requires another remaining
sign-in method — a password credential, or a verified email when
`EMAIL_AUTH_ENABLED=true` — else `409 last_credential`. Recovery-code rotation
consumes every active code and mints a fresh set of ten in one transaction
(audit `recovery_codes.rotated`, actor `user:<sub>`); the new codes are
returned exactly once. Self-erasure commits the user delete and a `user.erased`
audit event (actor `user:<sub>`) in one transaction and, when
`EVENT_WEBHOOK_URL`/`EVENT_WEBHOOK_SECRET` are configured, pushes a signed
`user.erased` security event to the webhook after commit; the bearer token
cannot be reused afterwards because the user it resolved to is gone.

### SDK

```ts
import {
  getAccountCredentials,
  revokeAccountCredential,
  rotateRecoveryCodes,
  deleteAccount,
} from "@headless-auth/sdk-web"; // or "http://localhost:3000/v1/elements.js"

const account = await getAccountCredentials({ apiUrl: API, accountToken });
await revokeAccountCredential({ apiUrl: API, accountToken, credentialId });
const { recoveryCodes } = await rotateRecoveryCodes({ apiUrl: API, accountToken });
await deleteAccount({ apiUrl: API, accountToken }); // irreversible
```

All four methods take `{ apiUrl, accountToken }` and throw `HeadlessAuthError` carrying
the server's error `code` (`unauthorized`, `reauth_required`,
`last_credential`, `not_found`).

### What end users can self-serve

- **Add a passkey** — passkey-gated two-phase ceremony, or an account token
  shortcut (section 1).
- **Set/change a password** — account token (section 2).
- **Verify/link an email** — account token (section 3).
- **List and revoke own passkeys** — `GET`/`DELETE
  /v1/inline/account/credentials[/:credentialId]` (above).
- **Rotate own recovery codes** — `POST /v1/inline/account/recovery-codes/rotate`.
- **Erase own account** — `DELETE /v1/inline/account`.

The operator surface (`GET`/`DELETE /v1/users/:sub/credentials`, `DELETE
/v1/users/:sub`) remains for server-to-server administration: RP backends that
prefer keeping every destructive call behind their own session checks can
still proxy it exactly as below.

### Recommended RP-backend pattern for self-service passkey management

The RP backend already holds a verified session for the user and can hold
`OPERATOR_TOKEN` as a server-side secret — in this single-tenant deployment the
RP operator *is* the deployment operator. The simplest path is forwarding the
user's account token to `/v1/inline/account/*` above; alternatively, build
thin, session-bound routes that call the operator surface on the user's
behalf:

1. **Source `sub` from the session, never from the client.** The `sub` was
   fixed at the `/v1/token` exchange; accept at most the `credentialId` path
   parameter from the client.
2. **Step up before destructive calls.** Require a fresh sign-in for revoke
   and erase operations — e.g. run `signInInline` again and exchange the code,
   then verify `sub` matches the session and `auth_time`/`iat` is seconds old.
   (The account token enforces its 15 minutes itself; for operator calls the freshness check is the RP's
   responsibility.)
3. **Map `409 last_credential` to UX.** When the passkey being revoked is the
   account's last sign-in method, the API refuses. Offer the user two paths:
   add another credential first (a new passkey, a password via
   `/v1/inline/password/set`, or — with `EMAIL_AUTH_ENABLED=true` — a verified
   email for OTP sign-in), or delete the account entirely via `DELETE
   /v1/users/:sub` — removal of all sign-in methods is an erasure decision.
4. **Confirm erasure explicitly.** `DELETE /v1/users/:sub` is irreversible;
   require the fresh sign-in plus an explicit user confirmation, and
   clear the RP's own session/data afterwards.

```ts
// RP backend sketch — session.auth holds claims verified at /v1/token exchange.
app.get("/account/passkeys", requireSession, async (req, res) => {
  const r = await fetch(
    `${API}/v1/users/${req.session.sub}/credentials`,
    { headers: { authorization: `Bearer ${process.env.OPERATOR_TOKEN}` } },
  );
  res.status(r.status).json(await r.json());
});

app.delete("/account/passkeys/:credentialId", requireSession, async (req, res) => {
  // Step-up: the client completed a fresh signInInline and sent the new
  // authorization code; exchange it at POST /v1/token and require the same subject.
  const { id_token } = await exchangeCode(req.body.code, req.body.codeVerifier);
  const { payload } = await jwtVerify(id_token, JWKS, {
    issuer: API, audience: CLIENT_ID, algorithms: ["ES256"],
  });
  if (payload.sub !== req.session.sub) return res.status(403).json({ error: "subject mismatch" });

  const r = await fetch(
    `${API}/v1/users/${req.session.sub}/credentials/${req.params.credentialId}`,
    { method: "DELETE", headers: { authorization: `Bearer ${process.env.OPERATOR_TOKEN}` } },
  );
  if (r.status === 409) {
    // last_credential — surface "add a passkey/password first, or delete your account"
  }
  res.status(r.status).json(await r.json());
});
```

### The last-credential guard

Both `DELETE /v1/users/:sub/credentials/:credentialId` (operator) and `DELETE
/v1/inline/account/credentials/:credentialId` (self-service) refuse to remove
the account's final sign-in method: when the target is the **last passkey**,
the delete is allowed only if another sign-in method remains — a password
credential (passwords are a sign-in method but are not listed under
`credentials`), or, when `EMAIL_AUTH_ENABLED=true`, a **verified** email
address that can still receive passwordless sign-in OTP codes. An unverified
email, or any email when `EMAIL_AUTH_ENABLED=false`, does not count.
Otherwise the response is `409 last_credential` and the correct next step is
either enrolling a replacement credential first or full erasure via `DELETE
/v1/users/:sub` / `DELETE /v1/inline/account`. Concurrent revocations are
serialized — PostgreSQL locks the user row, SQLite serializes the transaction —
so two simultaneous deletes cannot both pass the guard.
`remainingCredentials` in the success response counts remaining passkeys.

## Reference

### Rate limits (per-route, in addition to the global `/v1/*` limiter)

"Per IP" counts an IPv6 `/64` as one address, because a single customer usually
gets at least that much. The audit log keeps the full address.

| Endpoint | Limit | Window |
| --- | --- | --- |
| `/v1/inline/recover/options` | 10 per IP | 600 s |
| `/v1/inline/password/reset/start` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/password/reset/confirm` | 10 per IP | 600 s |
| `/v1/inline/email/verify/start` | 10 per IP (not with RP credentials) + 5 per email | 600 s |
| `/v1/inline/email/verify/confirm` | 10 per IP (not with RP credentials) + 5 per account | 600 s |
| `/v1/inline/email/login/start` | 10 per IP + 5 per email | 600 s |
| `/v1/inline/email/login/confirm` | 10 per IP | 600 s |
| `/v1/inline/password/register` | 10 per IP + 5 per email (only when an email is given and email auth is on) | 600 s |
| `/v1/inline/password/login` | 10 per IP + 5 per IP and identifier + 20 per identifier (a known device: 10 per device instead) | 300 s |
| `/v1/inline/register/options` | 15 per IP | 600 s |

### Lifetimes

| Item | Lifetime |
| --- | --- |
| Inline ceremony (`requestId`/`bindToken`) | 5 minutes |
| Authorization `code` | 5 minutes |
| `id_token` | 120 seconds |
| `account_token` | until 15 minutes after the sign-in |
| Email challenges (`evt_…`, `prt_…`, `eml_…`) | `EMAIL_VERIFICATION_TTL_SECONDS` (default 900 s) |
| Recovery codes | until consumed or rotated by the next enrollment/recovery |
| PoW challenge | `POW_CHALLENGE_TTL_SECONDS` (default 300 s), single-use |

### Data retention (janitor sweeps)

`pruneExpired` runs at boot and on a 60-second timer — a single-winner sweep
under a PostgreSQL advisory lock on multi-pod deployments — and applies these
retentions:

| Rows | Purged when |
| --- | --- |
| `authorization_codes` | consumed >24 h ago, or expired >24 h ago while unconsumed |
| `pow_challenges` | consumed >24 h ago, or expired >24 h ago while unconsumed |
| orphan `users` (no passkey, no password credential, no verified email) | `created_at` >24 h ago |
| `email_verifications` | consumed >7 d ago, or expired >7 d ago while unconsumed |
| `registration_invites` | consumed >7 d ago, or expired >7 d ago while unconsumed |
| `assertions` | `issued_at` >30 d ago |
| `auth_requests` | `created_at` >30 d ago (pending rows past `expires_at` are first marked `expired`; expired rows are purged 24 h after expiry) |
| `audit_events` | `created_at` >90 d ago |
| `ratelimit_counters` (PostgreSQL only) | `expires_at` reached |

**Erasure vs. audit retention.** Accounts are minimal-PII by default — a
passkey-only account is zero-profile-PII: no email, username, or other
identifying profile data is required. `DELETE /v1/users/:sub` and `DELETE
/v1/inline/account` delete the user row and cascade to credentials, recovery
codes, email verifications, `user_roles`, and `user_groups`;
`auth_requests.user_id` and `registration_invites.consumed_by_user_id` become
`NULL`. `audit_events` has no user foreign key and its rows — pairwise
`actor`/`target` subjects, `action`, client IP address (`ip`), User-Agent
(`ua`), `created_at` — are deliberately **not** deleted on erasure: they are
retained for 90 days for security auditing and compliance, so the compliance
trail and `/v1/audit` pollers can observe `user.erased` after the account is
gone. Audit rows age out after 90 days via the sweep above.

### Audit actions

Operator visibility via `GET /v1/audit` (`action` filter):

| Action | Emitted when |
| --- | --- |
| `credential.enrolled` | passkey registered |
| `credential.add_authorized` | add-credential assert phase passed |
| `credential.added` | add-credential create phase enrolled the passkey |
| `account.recovered` | recovery verify completed |
| `credentials.purged_on_recovery` | pre-existing passkeys revoked during recovery |
| `password.removed_on_recovery` | password removed during recovery |
| `credential.revoked` | operator or owning user deleted a credential |
| `recovery_codes.rotated` | user rotated their recovery-code set via `/v1/inline/account/recovery-codes/rotate` |
| `user.erased` | operator or owning user erased the account |
| `password.registered` / `password.login` / `password.set` | password account lifecycle |
| `password.login_failed` | wrong password, or a sign-in to an unknown or suspended account |
| `totp.verify_failed` / `recovery_code.verify_failed` | wrong authenticator or recovery code, at sign-in, at recovery or when turning TOTP off |
| `password.reset_started` / `password.reset` | password reset start/confirm |
| `email.verification_started` / `email.verified` | email verification dispatched/confirmed |
| `email.login_started` / `email.login` | email OTP dispatched/confirmed |
| `token.exchanged` | authorization code exchanged |
| `webhook.resent` | operator sent failed webhook events again; `target` is `event:<id>` or `events:<count>` |

The `…_failed` actions have actor `anonymous` (or the signed-in user when turning
TOTP off). `target` is the account that was tried, or `null` when none matched: what
was typed is never stored. Attempts refused by a rate limit are not recorded.

## Related documents

- [docs/architecture-and-sessions.md](architecture-and-sessions.md) — the
  headless-auth ↔ application ownership boundary: credential changes bound future
  authentication, but invalidating sessions your backend already issued is
  your responsibility (step-up, re-check, and audit-polling patterns).
- [examples/backends/README.md](../examples/backends/README.md) — reference
  backend integrations for the `/v1/token` exchange.
- [openapi/openapi.yaml](../openapi/openapi.yaml) — the authoritative API
  contract for every endpoint referenced above.
- [backend.md](backend.md) and [configuration.md](configuration.md) — endpoints
  and settings.
