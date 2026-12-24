# Users and access

Sign-in methods, registration, roles and groups, passkeys and erasure. For the details of
changing an existing account, see [account management](account-management.md).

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

## Roles and groups

Roles represent capabilities (`admin`, `billing:read`); groups represent teams or organizational units (`engineering`, `finance`). Users can have direct roles and direct group memberships, and groups can hold roles. A user's effective roles are the sorted, deduplicated union of direct roles and roles inherited through every group membership. Role and group names are canonical lowercase slugs matching `^[a-z0-9][a-z0-9_.:-]{0,63}$`.

All RBAC and operator endpoints (`/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/webhooks`, `/v1/audit`, `/v1/stats`, `/metrics`) require `Authorization: Bearer $OPERATOR_TOKEN`; the RP client credentials do not authorize them. `GET /v1/users/resolve?identifier=…` resolves a pairwise sub, username, or **verified** email to `{ sub, username, email, emailVerified }`; unverified email is never accepted for identity linking. Mutations are audited with actor `operator`, assignments are idempotent, and deleting users, roles, or groups cascades the corresponding assignment rows.

Management inventory endpoints use deterministic keyset pagination rather than offsets. Pass `limit` (1-500, default 100) and the returned `nextCursor` unchanged with the same filters to walk pages without gaps or duplicates. Sorting is allowlisted per resource (`created_at`/`username`/`email` for users, `name`/`created_at` for roles and groups, `created_at`/`expires_at` for invites), with an immutable id tie-breaker on both SQLite and PostgreSQL. `GET /v1/users` returns safe pairwise descriptors with `hasPassword` and `passkeyCount` but never internal ids or password hashes; `GET /v1/audit` filters operational events by exact `action`/`actor`/`target` and inclusive epoch-ms `from`/`to`; `GET /v1/stats` returns JSON table counts. Invalid sort values, query parameters, and cursors return 400.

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

The token can delete the account, so request it only for your settings page and keep it in memory. Revocation honors the same `409 last_credential` guard. The SDK helpers `getAccountCredentials`, `revokeAccountCredential`, `rotateRecoveryCodes`, and `deleteAccount` wrap these calls with `{ apiUrl, accountToken }`; [docs/account-management.md](account-management.md) covers the full self-service surface.

## Audit retention and account erasure

`DELETE /v1/users/:sub` (operator) and `DELETE /v1/inline/account` (self-service) erase the user row in one transaction. The schema cascades the delete to `webauthn_credentials`, `password_credentials`, `recovery_codes`, `email_verifications`, `user_roles`, and `user_groups`; `auth_requests.user_id` and `registration_invites.consumed_by_user_id` are set to `NULL` (ceremony history keeps no user link), and a `user.erased` audit event is committed in the same transaction with actor `operator` or `user:<sub>`. When `EVENT_WEBHOOK_URL` + `EVENT_WEBHOOK_SECRET` are configured, a signed `user.erased` security event is also POSTed to the webhook after commit — see [docs/architecture-and-sessions.md](architecture-and-sessions.md#signed-security-event-webhooks).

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
| `email_outbox` | delivered, or expired more than 1 h ago |
| `webhook_outbox` | delivered, or failed more than 30 days ago; like the audit log, it holds the pairwise `sub` |
| `audit_events` | `created_at` older than 90 days |
| `ratelimit_counters` (PostgreSQL only) | `expires_at` reached |
