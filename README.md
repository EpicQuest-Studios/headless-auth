# headless-auth

**Apache-2.0, single-tenant, API-first authentication service.** headless-auth provides inline WebAuthn passkeys, optional username/email + password authentication, passwordless verified-email OTP login, combined multi-method accounts, RBAC roles and groups, keyset-paginated operator inventory and audit, Prometheus metrics, and the `headlessauthctl` Go TUI/CLI. It runs on Node.js 26+ with zero-config embedded SQLite by default, or as stateless multi-pod replicas on shared PostgreSQL 18 — with no Redis, worker fleet, hosted redirect pages, broker cookies, or multi-tenant control plane.

- **Multi-method and hybrid authentication.** Supports **WebAuthn passkeys**, **username / verified-email + password (`argon2id`)**, **passwordless verified-email OTP login**, **email verification**, and **10 single-use recovery codes**, with optional **TOTP** as a second factor after password or email-code sign-in. Accounts can start with passkeys or passwords, cross-enroll either factor later, and sign in with **a passkey, a password, or a verified email code** under the same pairwise `sub`.
- **Origin-native, API-first flows.** Ceremonies and auth endpoints run directly on your relying-party origin (`RP_ID_MODE=origin` by default, or `configured` for parent-domain `*.example.com` SaaS subdomains) with no hosted `/authorize` redirects or broker cookies.
- **Registration & invite gating.** `REGISTRATION_MODE=open|invite|closed` gates new-user registration for both passkey and password flows; invite mode uses atomically consumed single-use `pki_…` tokens.
- **RBAC roles, groups, and `headlessauthctl`.** Canonical roles and groups with group-to-role inheritance, effective `roles` + `groups` claims in `id_token`, keyset-paginated `/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/audit`, `/v1/stats`, and the `headlessauthctl` operator TUI/CLI.
- **Scales with you.** One SQLite file for a single node, or stateless replicas on shared PostgreSQL 18 (`postgres://`, `DB_POOL_MAX`, advisory-lock JWKS/janitor coordination, shared rate-limit counters). Same API, same schema semantics, both backends.
- **Apache-2.0.** No usage limits, no hosted control plane, no proprietary tiers.

headless-auth is a **headless backend authentication service** for one relying-party client (`CLIENT_ID`/`CLIENT_SECRET`) and one operator credential (`OPERATOR_TOKEN`) per deployment: passkeys and zero-profile-PII accounts work out of the box — a passkey-only account requires no email, username, or other identifying profile data — while `PASSWORD_AUTH_ENABLED` and `EMAIL_AUTH_ENABLED` opt into full username, email, password, and passwordless email OTP workflows alongside passkeys. The deliberate exception is the security audit trail: `audit_events` rows retain the client IP address, User-Agent, pairwise `sub`, actor, and action for 90 days (and are not deleted on account erasure) for security auditing and compliance — see [Audit retention and account erasure](#audit-retention-and-account-erasure).

## Protocol positioning

headless-auth implements **its own inline authorization-code/PKCE protocol**, not a general-purpose OpenID Connect Provider. Browser ceremonies run on your origin through `/v1/inline/*` and the `<headless-auth-login>` element; your backend exchanges the resulting one-time code at `POST /v1/token` for a **120-second ES256 `id_token`**. There is deliberately no hosted `/authorize` page, no redirect-based ceremony, no broker/OP session cookie, and one relying-party client per deployment — so **drop-in redirect-based OIDC relying-party clients are not supported**: there is no `authorization_endpoint` to send the browser to.

The emitted artifacts are OIDC-*compatible*: `iss`/`aud`/pairwise `sub`/`exp`/`jti`/`auth_time`/`nonce`/`acr`/`amr` claims verifiable against `/.well-known/jwks.json` with any standard JWT library. `/.well-known/openid-configuration` exists purely for **metadata and JWKS discovery** — it advertises the issuer, token endpoint, JWKS URI, and `inline_*` extension endpoints while intentionally omitting `authorization_endpoint`. Treat it as a machine-readable endpoint map, not an OIDC OP conformance claim.

After token verification your backend owns the session entirely: headless-auth stores no application sessions, so revoking a passkey or erasing a user cannot reach into your session store. See [docs/architecture-and-sessions.md](docs/architecture-and-sessions.md) for the five-step ownership boundary and recommended session-invalidation patterns (short-lived sessions, operator re-checks, `auth_time`/`jti`/`acr` claims checks, `/v1/audit` polling), [docs/account-management.md](docs/account-management.md) for account lifecycle operations, and [examples/backends/README.md](examples/backends/README.md) for a reference backend integration.

## Contents

- [Release notes and upgrade steps](CHANGELOG.md)
- [Protocol positioning](#protocol-positioning)
- [Five-minute Docker Compose quickstart](#five-minute-docker-compose-quickstart-sqlite-single-node)
- [Multi-pod PostgreSQL example](#multi-pod-postgresql-example)
- [Kubernetes example](#kubernetes-example)
- [Local development](#local-development)
- [Run the published image](#run-the-published-image)
- [Integrating your frontend](#integrating-your-frontend)
- [Backend token exchange](#backend-token-exchange)
- [Optional username, email, password, and email OTP accounts](#optional-username-email-password-and-email-otp-accounts)
- [Registration modes and invites](#registration-modes-and-invites)
- [RBAC roles, groups, and `headlessauthctl`](#rbac-roles-groups-and-headlessauthctl)
- [Credential lifecycle](#credential-lifecycle)
- [Account & credential management](docs/account-management.md)
- [Secret rotation & migration](docs/secret-rotation.md)
- [Configuration](#configuration)
- [HTTP surface](#http-surface)
- [Proof-of-work abuse protection](#proof-of-work-abuse-protection)
- [Audit retention and account erasure](#audit-retention-and-account-erasure)
- [Email delivery and verification](#email-delivery-and-verification)
- [Security notes](#security-notes)
- [Reporting a vulnerability](SECURITY.md)

- License: [Apache-2.0](LICENSE)
- Runtime: Node.js 26+
- Database: embedded SQLite file by default (`:memory:` supported for tests); shared PostgreSQL 18 for multi-pod deployments
- Browser integration: inline-only `<headless-auth-login>` Web Component
- Backend integration: one-time authorization code + PKCE S256 -> ES256 `id_token`

## Run the published image

Each release is published for x86-64 and ARM64 to `ghcr.io/epicquest-studios/headless-auth`, under its version number and as `latest`. Pin a version in production, so an upgrade happens only when you choose it.

**1. Write `config.yaml`** with your settings. [config.example.yaml](infra/kubernetes/config.example.yaml) lists every key.

```yaml
auth:
  rpId: example.com            # the domain passkeys belong to
  rpIdMode: configured
  rpName: Acme
  apiOrigin: https://auth.example.com
  allowedOrigins:
    - https://app.example.com
```

**2. Write `secrets.env`.** Secrets are only read from environment variables; startup refuses them in `config.yaml`. Keep this file out of git, and generate each value with `openssl rand -hex 32`.

```bash
CLIENT_SECRET=
OPERATOR_TOKEN=
APP_SUB_PEPPER=
JWKS_ENCRYPTION_KEY=
```

Some features need more: `DATABASE_URL` (PostgreSQL), `TOTP_ENCRYPTION_KEY` (TOTP), `EMAIL_QUEUE_ENCRYPTION_KEY` (email), `EMAIL_SMTP_PASSWORD`, `EMAIL_WEBHOOK_SECRET` and `EVENT_WEBHOOK_SECRET`. Read [secret rotation](docs/secret-rotation.md) before you change `APP_SUB_PEPPER` or `JWKS_ENCRYPTION_KEY`.

**3. Run it**, behind a proxy that serves HTTPS:

```bash
docker run -d --name headless-auth -p 3000:3000 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v headless-auth-data:/data \
  -v "$PWD/config.yaml:/etc/headless-auth/config.yaml:ro" \
  -e CONFIG_FILE=/etc/headless-auth/config.yaml \
  --env-file secrets.env \
  ghcr.io/epicquest-studios/headless-auth:0.7.0
```

- **Data:** without `DATABASE_URL`, everything is in SQLite in `/data`. Keep and back up that volume. Use PostgreSQL to run more than one instance.
- **Port:** 3000, or `server.port` from your file.
- **Health:** the image checks itself. On Kubernetes, use `/healthz` and `/readyz`.
- **Upgrading:** read the [release notes](CHANGELOG.md), then start the new version with the same settings and data. The database schema is updated at startup.
- **Locked down:** it runs as user `10001` and contains only the server and the libraries it needs, with no shell or package manager, so `docker exec ... sh` does not work. Use `docker logs`.

### Releasing a new version

Bump the version, give its section in [CHANGELOG.md](CHANGELOG.md) a date, push `main`, then run **Actions → Release → Run workflow** on GitHub with that version. It publishes, in this order:

1. the container image, only if [smoke-test.sh](infra/docker/smoke-test.sh) and a vulnerability scan pass,
2. the SDK package, on the `gh-pages` branch,
3. the tag `v<version>` and a GitHub release with the release notes and the CLI.

A published version is never overwritten. If a job fails, fix the cause and choose **Re-run failed jobs**, not a new run.

After the first release, make two settings once: set the container package to public in its package settings, and choose the `gh-pages` branch under **Settings → Pages**.

## Five-minute Docker Compose quickstart (SQLite, single node)

```bash
docker compose -f infra/docker/docker-compose.yml up --build
```

The API is now at <http://localhost:3000>. Useful checks:

```bash
curl http://localhost:3000/healthz
curl http://localhost:3000/.well-known/openid-configuration
curl http://localhost:3000/.well-known/jwks.json
```

SQLite lives in the `headless_auth_data` volume at `/data/headless-auth.db`. The default compose file uses development credentials so it starts locally; **never use those values in production** — production startup rejects them.


## Multi-pod PostgreSQL example

The default Compose file is intentionally single-node and zero-config. To exercise two stateless API replicas sharing PostgreSQL behind a local ingress:

```bash
docker compose -f infra/docker/docker-compose.multipod.yml up --build
```

The ingress is at <http://localhost:9080>. Both replicas use the same `DATABASE_URL`, converge on one active JWKS signing key, share fixed-window rate-limit counters, and use PostgreSQL advisory locks so schema convergence and janitor cleanup are safe during simultaneous pod starts. This example uses development credentials and is not a production secret model.

## Kubernetes example

[infra/kubernetes](infra/kubernetes) contains a Kustomize-based development example mirroring the multi-pod Compose topology: one PostgreSQL 18 StatefulSet, two stateless API replicas, readiness/liveness probes, and a ClusterIP service. PostgreSQL is used because embedded SQLite is a single-node backend rather than a shared multi-replica database. See [infra/kubernetes/README.md](infra/kubernetes/README.md) for local-cluster commands, image loading, port-forwarding, and the production caveats around ingress, TLS, secrets, and highly available PostgreSQL.

## Local development

```bash
pnpm install
pnpm dev
```

The API starts with built-in development defaults. To customize it, copy [.env.example](.env.example) to `apps/api/.env` first; `apps/api/.env` is optional, gitignored, and loaded automatically when present.

Turbo starts the API on `:3000` and the demo relying party on `:4000`. Open the demo at <http://localhost:4000> and register a passkey. The demo defaults to:

```text
CLIENT_ID=default
CLIENT_SECRET=dev-client-secret-change-me
```

Verification commands:

```bash
pnpm build
pnpm typecheck
pnpm lint
pnpm test
```

API tests run entirely against in-memory SQLite by default. Set `TEST_POSTGRES_URL` to a disposable PostgreSQL database to additionally enable the PostgreSQL integration test.

## Integrating your frontend

There is one SDK: the login element `<headless-auth-login>` plus functions for your own forms. Get it in one of two ways.

### With a build step: install the package

For React, Vue, Svelte, Next.js, Vite and similar. The SDK becomes part of your own app, with types and autocomplete, and has no dependencies. Tell npm once per project where to find it, in a file named `.npmrc` next to `package.json`:

```ini
@headless-auth:registry=https://epicquest-studios.github.io/headless-auth/npm
```

Then install the same version as your server:

```bash
npm install --save-exact @headless-auth/sdk-web@0.7.0
```

```ts
import "@headless-auth/sdk-web"; // registers <headless-auth-login>
import { signInInline } from "@headless-auth/sdk-web"; // or use the functions
```

**Commit `.npmrc`.** Without that line npm looks on npmjs.com, where this package does not exist: the install fails, or gets something a stranger has published under that name.

Upgrade the package together with the server. If the versions differ, the login element says so in the browser console.

### Without a build step: use the server's script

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

### Content-Security-Policy

| You use | Your page needs |
| --- | --- |
| The package, or the script through your own domain | `script-src 'self'; connect-src https://auth.example.com` |
| The script straight from the service | `script-src https://auth.example.com; connect-src https://auth.example.com` |

The element needs no `'unsafe-inline'` or `'unsafe-eval'`.

### The login element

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

The texts are in English. For another language or your own wording, set the `texts` property; what you leave out stays English. [All texts and their keys](docs/login-element-texts.md):

```js
document.querySelector("headless-auth-login").texts = {
  "signin.title": "Anmelden",
  "field.password": "Passwort",
};
```

When the page has a username or email field, that field's autofill also offers the user's passkeys in browsers that support it. This stays off when `POW_PROTECT` covers `login`, so page loads never cost the visitor's CPU.

Style it with `::part(button)`, `::part(input)` and the `--headless-auth-*` custom properties, such as `--headless-auth-bg`, `--headless-auth-fg` and `--headless-auth-radius`.

On success the element fires `headless-auth-success`, then goes to `redirect-uri` unless you call `preventDefault()`. Failures fire `headless-auth-error` with `{ message, code }`. After a password sign-up with an email address, `event.detail.emailVerificationRequired` is `true`: ask for the emailed code and let **your backend** confirm it, as the [demo](apps/demo/src/index.ts) does. Until then the user signs in with their username.

By default the element is unbranded. To display the optional attribution badge, add `show-badge`:

```html
<headless-auth-login show-badge ...></headless-auth-login>
```

### Your own forms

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

The account settings helpers wrap the `/v1/inline/account/*` self-service surface (see [Credential lifecycle](#credential-lifecycle)) and take `{ apiUrl, accountToken }`.

A successful ceremony produces `{ code, codeVerifier, state, nonce, redirect }`. Registration/recovery also returns ten single-use `pkr-…` recovery codes exactly once. Pass `accountName` to choose the name the user's password manager shows for the new passkey; the service never stores it. Invite-gated registration accepts the token as `inviteToken`:

```ts
await registerInline({
  apiUrl: "http://localhost:3000",
  clientId: "default",
  redirectUri: "http://localhost:4000/callback",
  inviteToken: "pki_...",
});
```

### Adding another passkey (multi-device)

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

## Backend token exchange

Exchange the one-time code server-side:

```ts
const tokenResponse = await fetch("http://localhost:3000/v1/token", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    grant_type: "authorization_code",
    code,
    client_id: process.env.HEADLESS_AUTH_CLIENT_ID,
    client_secret: process.env.HEADLESS_AUTH_CLIENT_SECRET,
    redirect_uri: "http://localhost:4000/callback",
    code_verifier: codeVerifier,
  }),
});
const { id_token } = await tokenResponse.json();
```

Verify the token with `/.well-known/jwks.json`, issuer `API_ORIGIN`, audience `CLIENT_ID`, algorithm `ES256`. The subject is a pairwise HMAC-derived `sub`; it is stable for this service/client pair and unlinkable across other deployments. If the local user row has an email address, the token can include `email` and `email_verified`; users with a username emit `preferred_username`. Users with RBAC assignments emit non-empty `roles` (the sorted, deduplicated union of direct roles and roles inherited through groups) and `groups` (direct memberships); empty arrays are omitted. Password-issued tokens carry `acr=urn:headless-auth:acr:password` and `amr=["pwd"]`, email-OTP tokens carry `acr=urn:headless-auth:acr:email` and `amr=["otp"]`, while passkey-issued tokens retain the passkey ACR/AMR.

Optional transaction claim: pass `action_context` at ceremony init and its base64url SHA-256 comes back as `ctx_hash` (bind a payment/action payload to the assertion).

`POST /v1/token` accepts JSON or form encoding, with the secret in the body or HTTP Basic auth. `GET /v1/users/:sub` returns the operator-authenticated user descriptor (`status`, `hasPassword`, `passkeyCount`, `createdAt`), and `DELETE /v1/users/:sub` performs operator-authenticated (`Authorization: Bearer $OPERATOR_TOKEN`) GDPR erasure. `DELETE /v1/inline/account` is the same erasure for the signed-in user with an [account token](docs/account-management.md#the-account-token).

The `id_token` is a 120-second authentication assertion, not a session token — what your backend builds on top of it is entirely yours. [docs/architecture-and-sessions.md](docs/architecture-and-sessions.md) covers the ownership boundary and how to handle session invalidation when credentials are revoked or users are erased.

## Optional username, email, password, and email OTP accounts

Password and email support are disabled by default. Enable them deliberately:

```bash
PASSWORD_AUTH_ENABLED=true
EMAIL_AUTH_ENABLED=true
EMAIL_PROVIDER=webhook
EMAIL_WEBHOOK_URL=https://mailer.example.com/hook
PASSWORD_MIN_LENGTH=12
EMAIL_VERIFICATION_TTL_SECONDS=900
```

`POST /v1/inline/password/register` requires a username or email plus password and honors `REGISTRATION_MODE` (including atomic invite consumption). It returns the same inline authorization-code shape as passkey ceremonies; exchange that code at `/v1/token`. Usernames are normalized lowercase and unique. Email is stored on the user only after verification, so unverified email can never sign in or silently link identities.

`POST /v1/inline/password/login` resolves a username or a **verified** email. Unknown users, unverified email, inactive accounts, and wrong passwords all return generic `401 invalid_credentials`; dummy argon2id work is performed on missing credentials to reduce enumeration timing. The response carries a `device_token` that gives this device its own attempt limit, so strangers' wrong guesses cannot lock the owner out (the SDK handles it). `POST /v1/inline/password/reset/start` always returns 202 and sends a one-time `prt_…` email token only when an active verified-email account exists; `/reset/confirm` atomically consumes it.

Passwordless email login uses the same verified-email trust boundary. `POST /v1/inline/email/login/start` accepts `{ email, redirect_uri, code_challenge, state?, nonce? }`, validates the allowlisted redirect/Origin pair, rate-limits by IP and normalized email hash, and always returns `202 { "ok": true }` for well-formed requests. A one-time `eml_…` code is dispatched only when an active user already has that **verified** email. `POST /v1/inline/email/login/confirm` consumes that code atomically and returns the usual authorization-code payload; exchange it at `/v1/token` with the same `code_verifier`. The resulting ES256 token uses `acr=urn:headless-auth:acr:email`, `amr=["otp"]`, and the account's unchanged pairwise `sub`.

Combined accounts are supported in both directions:

- passkey-first users call `POST /v1/inline/password/set` with an account token or RP client credentials plus `sub`, optionally setting a username;
- password-first users call `/v1/inline/credentials/add/options` with `Authorization: Bearer <account_token>` (or pass `accountToken` to `addCredentialInline`), then verify the new WebAuthn attestation at `/verify` without first asserting a passkey.

All sign-in methods resolve to the same pairwise `sub`; token `acr`/`amr` still distinguish which method was used. The RP credential-delete endpoint permits deleting the final passkey only when another sign-in method remains — a password credential, or a verified email when `EMAIL_AUTH_ENABLED=true`; otherwise it still returns `409 last_credential`.

## Registration modes and invites

`REGISTRATION_MODE` defaults to `open`, preserving the zero-configuration behavior. `closed` rejects new-user registration with `403 registration_closed` but does not gate sign-in, recovery, or adding another passkey to an existing account. `invite` requires a single-use `pki_…` token at `/v1/inline/register/options`; missing tokens return `403 invite_required`, while invalid, expired, revoked, or already-used tokens return `403 invalid_invite`.

Invite administration is part of the operator surface and uses the dedicated `OPERATOR_TOKEN` bearer credential — the RP `CLIENT_ID`/`CLIENT_SECRET` pair only authorizes `POST /v1/token` and the `/v1/inline/*` on-behalf-of endpoints:

```bash
# Mint an invite (raw token returned once; only its SHA-256 hash is stored)
curl -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "content-type: application/json" \
  -d '{"label":"launch cohort","expires_in_seconds":86400}' \
  http://localhost:3000/v1/invites
# → { "inviteId": "…", "inviteToken": "pki_…", "expiresAt": … }

# List safe metadata (never raw tokens or hashes); optional limit/cursor/sort/order/status
curl -H "Authorization: Bearer $OPERATOR_TOKEN" \
  "http://localhost:3000/v1/invites?limit=50&status=active&sort=expires_at&order=asc"

# Revoke an unused invite
curl -H "Authorization: Bearer $OPERATOR_TOKEN" -X DELETE \
  http://localhost:3000/v1/invites/INVITE_ID
```

The invite is not consumed at options time. It is consumed atomically in the same database transaction that completes `/v1/inline/register/verify`, so concurrent registration attempts on both SQLite and multi-pod PostgreSQL can produce only one successful user enrollment per token. Expired and old consumed invites are removed by the janitor.

## RBAC roles, groups, and `headlessauthctl`

Roles represent capabilities (`admin`, `billing:read`); groups represent teams or organizational units (`engineering`, `finance`). Users can have direct roles and direct group memberships, and groups can hold roles. A user's effective roles are the sorted, deduplicated union of direct roles and roles inherited through every group membership. Role and group names are canonical lowercase slugs matching `^[a-z0-9][a-z0-9_.:-]{0,63}$`.

All RBAC and operator endpoints (`/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/audit`, `/v1/stats`, `/metrics`) require `Authorization: Bearer $OPERATOR_TOKEN`; the RP client credentials do not authorize them. `GET /v1/users/resolve?identifier=…` resolves a pairwise sub, username, or **verified** email to `{ sub, username, email, emailVerified }`; unverified email is never accepted for identity linking. Mutations are audited with actor `operator`, assignments are idempotent, and deleting users, roles, or groups cascades the corresponding assignment rows.

Management inventory endpoints use deterministic keyset pagination rather than offsets. Pass `limit` (1-500, default 100) and the returned `nextCursor` unchanged with the same filters to walk pages without gaps or duplicates. Sorting is allowlisted per resource (`created_at`/`username`/`email` for users, `name`/`created_at` for roles and groups, `created_at`/`expires_at` for invites), with an immutable id tie-breaker on both SQLite and PostgreSQL. `GET /v1/users` returns safe pairwise descriptors with `hasPassword` and `passkeyCount` but never internal ids or password hashes; `GET /v1/audit` filters operational events by exact `action`/`actor`/`target` and inclusive epoch-ms `from`/`to`; `GET /v1/stats` returns JSON table counts. Invalid sort values, query parameters, and cursors return 400.

### Interactive operator TUI + scriptable CLI

`headlessauthctl` in `apps/cli` is a Go 1.26 binary built with Bubble Tea v2 and Lip Gloss v2. It talks only to the HTTP API — it works the same against single-node SQLite and multi-pod PostgreSQL without direct database access. Running `headlessauthctl` with no arguments in a terminal opens the full-screen TUI; `headlessauthctl tui` is the explicit alias. In a pipe or other non-TTY, no-argument invocation prints help for automation.

TUI views:

1. **Tenant Overview** — `/healthz`, `/readyz`, `/v1/stats`, OIDC discovery, public JWKS, and Prometheus reachability.
2. **Users** — keyset-pagination, `/` query filter, `s`/`o` sort/order, and an Enter inspector for passkeys, effective/direct roles, groups, password setup, credential revocation, and confirmed GDPR erasure.
3. **Roles** — list, create, and confirmed delete.
4. **Groups** — list, create, confirmed delete, and attach/detach group roles.
5. **Invites** — status filter, mint invites, copy the once-shown `pki_…` token, and confirmed revoke.
6. **Audit Log** — exact action/actor/target filters, pagination, ordering, and event detail.

Shared keys: `1`-`6`/`tab` switch views, `j`/`k` or arrows move, `n`/`b` walk keyset pages, `r` refresh, `p` switch profile, `?` help, and `q`/`ctrl+c` quit. Destructive actions always use a confirmation modal.

### Profiles and configuration

#### Installing the CLI

Every [GitHub release](https://github.com/EpicQuest-Studios/headless-auth/releases) has it for macOS, Linux and Windows, on x86-64 (`amd64`) and ARM64. For a Mac with Apple silicon:

```bash
curl -fsSLO https://github.com/EpicQuest-Studios/headless-auth/releases/download/v0.7.0/headlessauthctl_0.7.0_darwin_arm64.tar.gz
tar -xzf headlessauthctl_0.7.0_darwin_arm64.tar.gz headlessauthctl
./headlessauthctl --version
```

Compare the file with `SHA256SUMS` from the same release if you want to be sure it arrived intact.

The Mac version is not signed by Apple. If you download it with a browser, macOS says it cannot check it for malicious software and refuses to start it. Download it with `curl` as above, or allow that one file: `xattr -d com.apple.quarantine headlessauthctl`.

To build it yourself, run `pnpm -F @headless-auth/cli build`; the result is `apps/cli/dist/headlessauthctl`.

Profiles live at `$XDG_CONFIG_HOME/headlessauthctl/config.json` (fallback `~/.config/headlessauthctl/config.json`) and are written atomically with `0600` permissions. A profile contains `url`, `clientId`, normally `clientSecretEnv` rather than plaintext secret material, optional explicit local-development `clientSecret`, the same `operatorTokenEnv`/`operatorToken` pair for the operator bearer token, `theme`, and `defaultLimit`:

```bash
headlessauthctl config init --name local --url http://localhost:3000 --client-id default --client-secret-env HEADLESS_AUTH_CLIENT_SECRET --operator-token-env HEADLESS_AUTH_OPERATOR_TOKEN
export HEADLESS_AUTH_CLIENT_SECRET="$CLIENT_SECRET"
export HEADLESS_AUTH_OPERATOR_TOKEN="$OPERATOR_TOKEN"

headlessauthctl config list
headlessauthctl config show
headlessauthctl config use local
headlessauthctl config set profile.local.defaultLimit 100
```

Effective configuration precedence is **CLI flags** (`--profile`, `--url`, `--client-id`, `--client-secret`, `--operator-token`) > **environment** (`HEADLESS_AUTH_*`, plus generic `CLIENT_ID`/`CLIENT_SECRET`/`OPERATOR_TOKEN` fallbacks) > **active profile** > **defaults** (`http://localhost:3000`, dark theme, limit 50). The operator token is sent as `Authorization: Bearer` on every management endpoint while the RP client credentials stay on the `/v1/inline/*` surface (`users set-password`); secrets are never printed in CLI output, TUI screens, or error messages, and config display shows only `env:NAME` or `stored:••••`.

### CLI commands for automation

Every non-interactive command accepts `--profile`, `--json`, and the global connection flags:

```bash
# System, discovery, keys, and metrics
headlessauthctl status
headlessauthctl discovery
headlessauthctl jwks
headlessauthctl metrics        # raw Prometheus text; use --json to wrap it in JSON
headlessauthctl stats          # authenticated /v1/stats JSON summary

# Users, credentials, passwords, email verification, and GDPR erasure
headlessauthctl users list --limit 50 --sort created_at --order desc --status active --q alice
headlessauthctl users resolve alice
headlessauthctl users get SUB                          # descriptor: status, hasPassword, passkeyCount, createdAt
headlessauthctl users credentials alice
headlessauthctl users revoke-credential alice CREDENTIAL_ID
headlessauthctl users set-password alice --username alice   # password via HEADLESS_AUTH_USER_PASSWORD
headlessauthctl users verify-email --sub SUB --email alice@example.com  # RP-credentialed /v1/inline/email/verify/start
headlessauthctl email test --to ops@example.com   # one sample email through the configured provider (exit 1 with a reason code on failure)
headlessauthctl users create --username alice --email alice@example.com --email-verified   # password via HEADLESS_AUTH_USER_PASSWORD
headlessauthctl users import users.jsonl               # prints ref → sub; bcrypt and argon2id hashes
headlessauthctl users suspend alice
headlessauthctl users reactivate alice
headlessauthctl users reset-totp alice
headlessauthctl users erase alice

# End-user self-service — account token via HEADLESS_AUTH_ACCOUNT_TOKEN
headlessauthctl account credentials
headlessauthctl account revoke CREDENTIAL_ID
headlessauthctl account rotate-recovery-codes
headlessauthctl account delete

# Roles and groups
headlessauthctl roles list --q billing --limit 25
headlessauthctl roles create admin --description "Administrators"
headlessauthctl roles assign admin alice
headlessauthctl roles revoke admin alice
headlessauthctl roles user alice
headlessauthctl roles delete admin

headlessauthctl groups list --sort name --order asc
headlessauthctl groups create engineering
headlessauthctl groups roles engineering
headlessauthctl groups add-role engineering admin
headlessauthctl groups remove-role engineering admin
headlessauthctl groups add-user engineering alice
headlessauthctl groups remove-user engineering alice
headlessauthctl groups user alice
headlessauthctl groups delete engineering

# Invites and audit
headlessauthctl invites create --label "launch cohort" --expires-in 86400
headlessauthctl invites list --status active --order asc
headlessauthctl invites revoke INVITE_ID
headlessauthctl audit list --action role.created --actor operator --target role:admin --from 1700000000000 --to 1700001000000 --order desc
```

User arguments may be a pairwise sub, username, or verified email (`users get` and `users verify-email --sub` take the literal pairwise sub). The Go client covers the complete operator/RP-management surface: health, readiness, OIDC discovery, public JWKS, Prometheus metrics, stats, paginated users, user resolution and per-sub descriptors, credential list/revoke, RP-authenticated password set and email verification start, GDPR erasure, all role/group/user assignment endpoints, invites, audit search, and the `/v1/inline/account/*` self-service endpoints via `account` (bearer account token).

## Credential lifecycle

**Recovery is destructive.** `/v1/inline/recover/verify` revokes every pre-existing passkey and removes the password when minting the replacement passkey and rotating the 10 recovery codes — a lost/stolen passkey cannot sign in after recovery. To add a device and keep the others, use `addCredentialInline`, which never revokes and never touches recovery codes.

Server-to-server credential management is operator-authenticated (`Authorization: Bearer $OPERATOR_TOKEN`), like `DELETE /v1/users/:sub`:

```bash
# List a user's passkeys (safe metadata only — never key material)
curl -H "Authorization: Bearer $OPERATOR_TOKEN" \
  http://localhost:3000/v1/users/SUB/credentials
# → { "sub": "…", "credentials": [{ "credentialId", "deviceName", "transports",
#      "aaguid", "backupEligible", "backupState", "createdAt", "lastUsedAt" }] }

# Revoke one credential
curl -H "Authorization: Bearer $OPERATOR_TOKEN" -X DELETE \
  http://localhost:3000/v1/users/SUB/credentials/CREDENTIAL_ID
# → { "ok": true, "remainingCredentials": 1 }
```

The final passkey cannot be revoked through this endpoint unless another sign-in method remains — a password credential, or a verified email that can still receive OTP codes when `EMAIL_AUTH_ENABLED=true`; when the passkey is the only sign-in method the endpoint returns `409 last_credential`. Removing all sign-in methods is an erasure decision and belongs to `DELETE /v1/users/:sub`. Timestamps are epoch milliseconds.

End users self-serve the same operations with an account token, which your backend gets by adding `scope: "account"` to the `/v1/token` exchange. It lasts until 15 minutes after the sign-in; the `id_token` is never accepted here:

```bash
# Own-account inventory — same safe metadata plus username/email/hasPassword
curl -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials

# Revoke an own passkey / rotate the recovery-code set / erase the account
curl -X DELETE -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/credentials/CREDENTIAL_ID
curl -X POST -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account/recovery-codes/rotate
curl -X DELETE -H "authorization: Bearer $ACCOUNT_TOKEN" \
  http://localhost:3000/v1/inline/account
```

The token can delete the account, so request it only for your settings page and keep it in memory. Revocation honors the same `409 last_credential` guard. The SDK helpers `getAccountCredentials`, `revokeAccountCredential`, `rotateRecoveryCodes`, and `deleteAccount` wrap these calls with `{ apiUrl, accountToken }`; [docs/account-management.md](docs/account-management.md) covers the full self-service surface.

## Configuration

Settings come from environment variables, from a YAML file, or both. To use a file, mount it and set `CONFIG_FILE` to its path; [config.example.yaml](infra/kubernetes/config.example.yaml) lists every key. An environment variable overrides the same setting in the file, and secrets are accepted only as environment variables. The container image sets `NODE_ENV=production`, so `env` in a file has no effect there.

See [.env.example](.env.example). Important values:

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | Node environment; `production` rejects development secrets |
| `PORT` | `3000` | API listen port |
| `CLIENT_IP_HEADER` | unset | single header your proxy overwrites (e.g. `x-real-ip`, `cf-connecting-ip`) trusted for rate-limit/audit client IPs; all other forwarded headers are ignored and unset means direct connections only |
| `DATABASE_URL` | `./data/headless-auth.db` | SQLite path, `file:` URI, `:memory:`, or `postgres://` / `postgresql://` URL |
| `DB_POOL_MAX` | `10` | PostgreSQL pool size per pod (1-100; unused for SQLite) |
| `DB_SCHEMA` | `public` | required PostgreSQL `current_schema()` at bootstrap; startup refuses when the database user's search_path resolves elsewhere. The role also needs `CREATE ON DATABASE` for the reconciler's scratch schema |
| `TOKEN_RATE_LIMIT_PER_MINUTE` | `3000` | `/v1/token` calls allowed per minute from one address, 1-1000000; raise it if one backend handles more than 50 sign-ins a second |
| `RP_ID` | `localhost` | configured-mode WebAuthn relying-party ID / parent domain; startup fails when an allowed origin is neither this host nor a subdomain of it |
| `RP_ID_MODE` | `origin` | `origin` derives rpId from `redirect_uri`; `configured` validates against `RP_ID` |
| `RP_NAME` | `headless-auth` | relying-party display name in WebAuthn registration options |
| `API_ORIGIN` | `http://localhost:3000` | JWT issuer and public API origin |
| `ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:4000,http://localhost:5173` | exact comma-separated relying-party origins |
| `REGISTRATION_MODE` | `open` | `open`, `invite`, or `closed` new-user registration policy |
| `PASSWORD_AUTH_ENABLED` | `false` | opt-in username/email password register/login/set/reset endpoints |
| `EMAIL_AUTH_ENABLED` | `false` | opt-in email verification and passwordless email OTP login endpoints |
| `PASSWORD_MIN_LENGTH` | `12` | password length policy, 8-128 characters |
| `PASSWORD_BLOCKLIST_FILE` | unset | extra passwords to refuse, one per line, on top of the built-in check for common ones |
| `EMAIL_VERIFICATION_TTL_SECONDS` | `900` | email verification/reset/login token lifetime, 60-86400 seconds |
| `TOTP_ENABLED` | `false` | allow users to set up TOTP; enrolled users are asked for a code even when this is off |
| `TOTP_ENCRYPTION_KEY` | `dev-totp-key-change-me-32-bytes-min!!` | encrypts TOTP secrets at rest; change before production (24+ chars) |
| `POW_ENABLED` | `false` | opt-in Hashcash-style proof-of-work abuse protection for unauthenticated flows |
| `POW_DIFFICULTY` | `18` | required leading zero bits in the solution hash, 8-28 (18 ≈ 260k hashes ≈ 0.3-2s client CPU) |
| `POW_CHALLENGE_TTL_SECONDS` | `300` | single-use challenge lifetime, 60-3600 seconds |
| `POW_PROTECT` | `login,register,recovery,password,email` | comma-separated flow groups requiring proof-of-work |
| `CLIENT_ID` | `default` | single relying-party client id (only `/v1/token` and `/v1/inline/*` on-behalf-of endpoints) |
| `CLIENT_SECRET` | `dev-client-secret-change-me` | single relying-party client secret; change before production |
| `OPERATOR_TOKEN` | `dev-operator-token-change-me!!` | operator bearer token for the admin/management surface; change before production (24+ chars) |
| `APP_SUB_PEPPER` | `dev-only-change-me-32-bytes-minimum!!` | pairwise-subject pepper; change before production |
| `JWKS_ENCRYPTION_KEY` | `dev-jwks-key-change-me-32-bytes-min!!` | JWKS private-key encryption secret; change before production |
| `EMAIL_PROVIDER` | `disabled` | `disabled`, `console`, `webhook`, or `smtp`; production requires `webhook` or `smtp` when `EMAIL_AUTH_ENABLED=true` (console prints no codes) |
| `EMAIL_FROM` | unset | sender identity (one line); required for `smtp` |
| `EMAIL_WEBHOOK_URL` | unset | required when `EMAIL_PROVIDER=webhook`; must use https in production (http allowed elsewhere, e.g. localhost) |
| `EMAIL_WEBHOOK_SECRET` | unset | required with the webhook provider; signs each request (`x-headless-auth-signature`); 16+ chars, 24+ in production |
| `EMAIL_SMTP_HOST` / `EMAIL_SMTP_PORT` | unset / `465` | required host for `smtp`; 465 uses implicit TLS, other ports need STARTTLS in production |
| `EMAIL_SMTP_USER` / `EMAIL_SMTP_PASSWORD` | unset | SMTP login, both or neither (Cloudflare: `api_token` and your API token) |
| `EMAIL_QUEUE_ENCRYPTION_KEY` | dev default | seals queued mail at rest; change before production (24+ chars) and use the **same value on every replica** |
| `EMAIL_BRAND_NAME`, `EMAIL_BRAND_COLOR`, `EMAIL_BRAND_LOGO_URL`, `EMAIL_BRAND_LOGO_WIDTH`, `EMAIL_BRAND_FONT`, `EMAIL_FOOTER_TEXT` | `RP_NAME`, `#2563eb`, unset, `120`, system stack, unset | email branding |
| `EMAIL_BUTTON_COLOR`, `EMAIL_BUTTON_TEXT_COLOR`, `EMAIL_BUTTON_RADIUS` | brand colour, black/white by brightness, `6` | button style |
| `EMAIL_LINK_URL` | unset | page in your app the email button opens, as `<url>#type=<kind>&code=<code>`; https in production |
| `EMAIL_TEMPLATES_FILE` | unset | JSON file with per-email wording, button label and link ([example](docs/email-templates.example.json)); read once at start-up |
| `EVENT_WEBHOOK_URL` | unset | optional signed security-event push target; account, passkey, password, TOTP, role and group changes are POSTed as JSON, queued in the database and [retried for 72 hours](docs/architecture-and-sessions.md#signed-security-event-webhooks); requires `EVENT_WEBHOOK_SECRET` and, in production, an https URL |
| `EVENT_WEBHOOK_SECRET` | unset | HMAC-SHA256 secret for the `X-Headless-Auth-Signature` header (`t=<unix>,v1=<hex>` over `"<t>.<raw body>"`); 16+ chars, 24+ in production |
| `HEADLESS_AUTH_OTEL` | `disabled` | `enabled` exports metrics over OTLP/HTTP via standard `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME` / `OTEL_RESOURCE_ATTRIBUTES` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |

Schema bootstrap converges declaratively on both backends: SQLite reconciles its `main` namespace to `SQLITE_SCHEMA_DDL` (`packages/db/schema.sql`) via `@epicquest-studios/schema-reconciler-sqlite`, and PostgreSQL reconciles the `DB_SCHEMA` namespace to `POSTGRES_SCHEMA_DDL` via `@epicquest-studios/schema-reconciler-postgresql`. In both cases the desired script replays in a temporary scratch namespace, the catalog diff applies additively under the reconciler's namespace lock (a `BEGIN IMMEDIATE` transaction on SQLite, an advisory lock on PostgreSQL), and destructive or unsupported changes fail startup rather than dropping data.

The JWKS ES256 keypair is generated automatically on first boot. The private JWK is envelope-encrypted at rest with a key derived from `JWKS_ENCRYPTION_KEY`; public keys are served from `/.well-known/jwks.json`. Changing `JWKS_ENCRYPTION_KEY` makes the stored key undecryptable — rotating it means deleting the `jwks_keys` row and restarting so a fresh keypair is generated under the new secret (the `kid` changes and unexpired `id_token`s become unverifiable). See [docs/secret-rotation.md](docs/secret-rotation.md) for the full procedure plus `OPERATOR_TOKEN`/`CLIENT_SECRET` rotation and the `APP_SUB_PEPPER` migration runbook.

## HTTP surface

Primary endpoints:

- `GET /v1/inline/config` — enabled sign-in methods and registration mode, for login forms
- `POST /v1/inline/auth/options` / `POST /v1/inline/auth/verify`
- `POST /v1/inline/register/options` / `POST /v1/inline/register/verify`
- `POST /v1/inline/recover/options` / `POST /v1/inline/recover/verify`
- `POST /v1/inline/credentials/add/options` / `POST /v1/inline/credentials/add/verify`
- `POST /v1/inline/password/register`, `/login`, `/set`, `/reset/start`, `/reset/confirm` when enabled
- `POST /v1/inline/email/verify/start` / `POST /v1/inline/email/verify/confirm` when enabled (account token, or RP credentials plus `sub`)
- `POST /v1/inline/email/login/start` / `POST /v1/inline/email/login/confirm` when enabled
- `POST /v1/inline/totp/verify`; `POST /v1/inline/account/totp/enroll`, `/confirm`, `DELETE /v1/inline/account/totp`; `DELETE /v1/users/:sub/totp` — see [TOTP second factor](docs/account-management.md#totp-second-factor)
- `POST /v1/pow/challenge` when `POW_ENABLED=true`
- `POST /v1/token`
- `POST /v1/invites`, `GET /v1/invites`, `DELETE /v1/invites/:inviteId`
- `POST /v1/roles`, `GET /v1/roles`, `DELETE /v1/roles/:name`
- `POST /v1/groups`, `GET /v1/groups`, `DELETE /v1/groups/:name`, `GET/PUT/DELETE /v1/groups/:name/roles…`
- `GET /v1/users`, `GET /v1/users/:sub`, `GET /v1/audit`, `GET /v1/stats`
- `GET/PUT/DELETE /v1/users/:sub/roles…`, `GET/PUT/DELETE /v1/users/:sub/groups…`, `GET /v1/users/resolve`
- `GET /v1/users/:sub/credentials`, `DELETE /v1/users/:sub/credentials/:credentialId`
- `POST /v1/users`, `POST /v1/users/import` — see [creating and importing users](docs/account-management.md#creating-and-importing-users)
- `POST /v1/users/:sub/suspend`, `POST /v1/users/:sub/reactivate`
- `DELETE /v1/users/:sub`
- `GET /v1/inline/account/credentials`, `DELETE /v1/inline/account/credentials/:credentialId`, `POST /v1/inline/account/recovery-codes/rotate`, `DELETE /v1/inline/account` — end-user self-service with an account token
- `GET /.well-known/openid-configuration`
- `GET /.well-known/jwks.json`
- `GET /v1/elements.js`, `/openapi.yaml`, `/llms.txt`, `/llms-full.txt`
- `GET /healthz`, `/readyz`, `/metrics`

The authoritative machine-readable contract is [openapi/openapi.yaml](openapi/openapi.yaml).

## Proof-of-work abuse protection

`POW_ENABLED=true` optionally gates unauthenticated initiation endpoints behind Hashcash-style proof-of-work: clients must find a decimal `nonce` for which `SHA-256("<challenge>.<nonce>")` has at least `POW_DIFFICULTY` leading zero bits, then submit `<challengeId>.<nonce>` in the `pow` field of the request. Verification costs the server a single SHA-256 while solving costs the client roughly `2^difficulty` hashes, which protects password-hash verification, outbound email quota, and database rows from free abuse.

`POW_PROTECT` selects the protected flow groups:

| Group | Endpoints |
| --- | --- |
| `login` | `/v1/inline/auth/options`, `/v1/inline/credentials/add/options` |
| `register` | `/v1/inline/register/options`, `/v1/inline/password/register` |
| `recovery` | `/v1/inline/recover/options` |
| `password` | `/v1/inline/password/login`, `/v1/inline/password/reset/start` |
| `email` | `/v1/inline/email/login/start` |

Verify/confirm endpoints are not gated because they require prior state that itself costs proof-of-work to obtain. When a solution is missing or invalid, protected endpoints return `403` with `pow_required`/`pow_invalid` and embed a fresh single-use challenge in the error envelope, so clients solve and retry without an extra roundtrip; `POST /v1/pow/challenge` exists for prefetching and non-SDK clients. Challenges are single-use, expire after `POW_CHALLENGE_TTL_SECONDS`, and are purged by the janitor. The browser SDK solves challenges transparently with a time-sliced solver (the UI never freezes) and `<headless-auth-login>` shows a "Verifying your browser…" status while solving; `onPowProgress` is available for custom progress UI.

Difficulty tuning: each additional bit doubles client cost. 16 bits is a light deterrent (~65k hashes), 18 is the balanced default, 20+ is heavy and noticeably slow on old phones.

## Audit retention and account erasure

`DELETE /v1/users/:sub` (operator) and `DELETE /v1/inline/account` (self-service) erase the user row in one transaction. The schema cascades the delete to `webauthn_credentials`, `password_credentials`, `recovery_codes`, `email_verifications`, `user_roles`, and `user_groups`; `auth_requests.user_id` and `registration_invites.consumed_by_user_id` are set to `NULL` (ceremony history keeps no user link), and a `user.erased` audit event is committed in the same transaction with actor `operator` or `user:<sub>`. When `EVENT_WEBHOOK_URL` + `EVENT_WEBHOOK_SECRET` are configured, a signed `user.erased` security event is also POSTed to the webhook after commit — see [docs/architecture-and-sessions.md](docs/architecture-and-sessions.md#signed-security-event-webhooks).

`audit_events` rows carry the pairwise `sub` (`actor`/`target`), `action`, client IP address (`ip`), User-Agent (`ua`), and `created_at`, and are deliberately **not** deleted on erasure: they are retained for 90 days for security auditing and compliance, so the compliance trail and `/v1/audit` pollers can observe `user.erased` after the account is gone. Audit rows age out after 90 days via the janitor.

The janitor (`pruneExpired`) runs at boot and every 60 seconds — a single-winner sweep under a PostgreSQL advisory lock on multi-pod deployments — with these retentions:

| Rows | Purged when |
| --- | --- |
| `authorization_codes` | consumed more than 24 h ago, or expired more than 24 h ago while unconsumed |
| `pow_challenges` | consumed more than 24 h ago, or expired more than 24 h ago while unconsumed |
| orphan `users` (no passkey, password credential or verified email) | `created_at` older than 24 h |
| `email_verifications` | consumed more than 7 days ago, or expired more than 7 days ago while unconsumed |
| `registration_invites` | consumed more than 7 days ago, or expired more than 7 days ago while unconsumed |
| `assertions` | `issued_at` older than 30 days |
| `auth_requests` | `created_at` older than 30 days (pending rows past `expires_at` are first marked `expired`; expired rows are purged 24 h after expiry) |
| `email_outbox`, `webhook_outbox` | delivered, or expired more than 1 h ago |
| `audit_events` | `created_at` older than 90 days |
| `ratelimit_counters` (PostgreSQL only) | `expires_at` reached |

## Email delivery and verification

With `EMAIL_AUTH_ENABLED=true`, verification, reset, and passwordless-login challenges are one-time, hashed at rest, purpose-scoped (`verify_email`, `password_reset`, `email_login`), and emailed with the code in the message. Mail is written to a database queue (`email_outbox`) in the same transaction as the code and sent by a timer inside the API (no separate worker service), so a provider outage never fails a request and a restart loses nothing; delivery is at-least-once and safe with several replicas on PostgreSQL. Providers: `smtp` (any SMTP service, including Cloudflare Email Service), a signed `webhook` to your own sender, and `console` (metadata only, for wiring checks). The emails are branded and editable (name, colour, logo, font, footer, button, per-email wording) and can link to a page in your own app. `headlessauthctl email test --to <address>` sends one sample through the configured provider. See [Email delivery](docs/account-management.md#email-delivery) and [packages/email](packages/email/README.md). Owners with a verified address also get [security notices](docs/account-management.md#security-notices) when their email, password, passkeys or TOTP change; an email change is reported to the old address. Unverified email is never used for identity linking, password login, or email OTP login. Sign-up and verification never reveal that an address belongs to someone else: the answer is the same, and the owner is told by mail.

## Security notes

Found a vulnerability? [Report it privately](SECURITY.md).

- Change `CLIENT_SECRET`, `OPERATOR_TOKEN`, `APP_SUB_PEPPER`, and `JWKS_ENCRYPTION_KEY` before production. Startup validation rejects development defaults in production.
- The RP `CLIENT_ID`/`CLIENT_SECRET` pair and `OPERATOR_TOKEN` are deliberately separate credentials: the RP pair authorizes `POST /v1/token` and the `/v1/inline/*` on-behalf-of endpoints, while the operator surface (`/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/audit`, `/v1/stats`, `/metrics`) only accepts `Authorization: Bearer $OPERATOR_TOKEN`.
- `ALLOWED_ORIGINS` is exact-origin matching. Browser `Origin` must match the `redirect_uri` origin.
- PKCE S256 is mandatory; authorization codes are single-use and expire quickly.
- Inline ceremony completion requires the opaque `bindToken` returned by the options call.
- Rotate `APP_SUB_PEPPER` only with a migration plan: it changes pairwise subjects. Changing `JWKS_ENCRYPTION_KEY` makes the stored private JWKS key undecryptable; rotating it requires regenerating the signing keypair. [docs/secret-rotation.md](docs/secret-rotation.md) has the step-by-step procedures.
- The service is single-tenant by design. Use one deployment per relying-party application: SQLite for a single pod, PostgreSQL when scaling horizontally across multiple pods.
