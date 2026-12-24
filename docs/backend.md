# Integrating your backend

How your server turns a finished sign-in into a verified user, and the list of endpoints.
For complete examples in Node.js, Go, Java and Python, see
[examples/backends](../examples/backends/README.md).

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

`POST /v1/token` accepts JSON or form encoding, with the secret in the body or HTTP Basic auth. `GET /v1/users/:sub` returns the operator-authenticated user descriptor (`status`, `hasPassword`, `passkeyCount`, `createdAt`), and `DELETE /v1/users/:sub` performs operator-authenticated (`Authorization: Bearer $OPERATOR_TOKEN`) GDPR erasure. `DELETE /v1/inline/account` is the same erasure for the signed-in user with an [account token](account-management.md#the-account-token).

The `id_token` is a 120-second authentication assertion, not a session token — what your backend builds on top of it is entirely yours. [docs/architecture-and-sessions.md](architecture-and-sessions.md) covers the ownership boundary and how to handle session invalidation when credentials are revoked or users are erased.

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
- `POST /v1/inline/totp/verify`; `POST /v1/inline/account/totp/enroll`, `/confirm`, `DELETE /v1/inline/account/totp`; `DELETE /v1/users/:sub/totp` — see [TOTP second factor](account-management.md#totp-second-factor)
- `POST /v1/pow/challenge` when `POW_ENABLED=true`
- `POST /v1/token`
- `POST /v1/invites`, `GET /v1/invites`, `DELETE /v1/invites/:inviteId`
- `POST /v1/roles`, `GET /v1/roles`, `DELETE /v1/roles/:name`
- `POST /v1/groups`, `GET /v1/groups`, `DELETE /v1/groups/:name`, `GET/PUT/DELETE /v1/groups/:name/roles…`
- `GET /v1/users`, `GET /v1/users/:sub`, `GET /v1/audit`, `GET /v1/stats`
- `GET /v1/webhooks/failed`, `POST /v1/webhooks/failed/resend`, `POST /v1/webhooks/failed/:id/resend` — see [security-event webhooks](architecture-and-sessions.md#signed-security-event-webhooks)
- `GET/PUT/DELETE /v1/users/:sub/roles…`, `GET/PUT/DELETE /v1/users/:sub/groups…`, `GET /v1/users/resolve`
- `GET /v1/users/:sub/credentials`, `DELETE /v1/users/:sub/credentials/:credentialId`
- `POST /v1/users`, `POST /v1/users/import` — see [creating and importing users](account-management.md#creating-and-importing-users)
- `POST /v1/users/:sub/suspend`, `POST /v1/users/:sub/reactivate`
- `DELETE /v1/users/:sub`
- `GET /v1/inline/account/credentials`, `DELETE /v1/inline/account/credentials/:credentialId`, `POST /v1/inline/account/recovery-codes/rotate`, `DELETE /v1/inline/account` — end-user self-service with an account token
- `GET /.well-known/openid-configuration`
- `GET /.well-known/jwks.json`
- `GET /v1/elements.js`, `/openapi.yaml`, `/llms.txt`, `/llms-full.txt`
- `GET /healthz`, `/readyz`, `/metrics`

The authoritative machine-readable contract is [openapi/openapi.yaml](../openapi/openapi.yaml).
