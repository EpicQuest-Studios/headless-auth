# Stateless API keys and service accounts

When `API_KEYS_ENABLED=true`, headless-auth can mint stateless **ES256 JWT** API keys
(`typ: "api_key+jwt"`) for API-only and machine-to-machine services. Downstream APIs verify
every request locally against `/.well-known/jwks.json` with zero per-request calls to
headless-auth.

Every API key belongs to a `users` row — either an existing human user (reusing the exact
same pairwise `sub`) or a credential-less **service account** (`kind: "service"`). This
reuses RBAC roles and groups, suspension, erasure, audit events, and signed webhooks.

## Configuration

For an API-only deployment, disable interactive sign-up and configure distinct audiences
per API surface:

```yaml
auth:
  registrationMode: closed
  passwordAuthEnabled: false
  emailAuthEnabled: false
apiKeys:
  enabled: true
  defaultTtlSeconds: 2592000       # 30 days
  maxTtlSeconds: 7776000           # 90 days (hard ceiling: 365 days)
  maxPerUser: 25
  selfServiceEnabled: false        # true enables /v1/inline/account/api-keys for humans
  selfServiceAudience: my-api:inference  # required when selfServiceEnabled: true
  selfServiceDefaultTtlSeconds: 604800   # optional; defaults to min(7 d, selfServiceMaxTtlSeconds)
  selfServiceMaxTtlSeconds: 2592000
  selfServiceScopes: []            # optional allowlist; empty forbids scopes on self-service keys
  audiences:
    - my-api:inference
    - my-api:tenant
    - my-api:admin
```

Or via environment variables:

```bash
REGISTRATION_MODE=closed
PASSWORD_AUTH_ENABLED=false
EMAIL_AUTH_ENABLED=false
API_KEYS_ENABLED=true
API_KEY_DEFAULT_TTL_SECONDS=2592000
API_KEY_MAX_TTL_SECONDS=7776000
API_KEY_MAX_PER_USER=25
API_KEY_AUDIENCES=my-api:inference,my-api:tenant,my-api:admin
```

`API_KEY_AUDIENCES` defaults to `<CLIENT_ID>:api`. Startup refuses any audience equal to
`CLIENT_ID` or `<API_ORIGIN>/v1/inline/account`, keeping API keys isolated from `id_token`
and `account_token` even if a downstream verifier forgets to check the JWT `typ` header.

## Create a service account and mint a key

All `/v1/api-keys*` and `/v1/users/:sub/api-keys` routes require
`Authorization: Bearer $OPERATOR_TOKEN`.

```bash
# 1. Create a service account (cannot hold passwords, emails, or passkeys)
curl -sS -X POST https://auth.example.com/v1/users \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"kind":"service","username":"billing-worker"}'

# 2. Assign RBAC roles / groups as usual
curl -sS -X PUT "https://auth.example.com/v1/users/$SUB/roles/analyst" \
  -H "Authorization: Bearer $OPERATOR_TOKEN"

# 3. Mint a stateless API key (token is returned once and never stored)
curl -sS -X POST https://auth.example.com/v1/api-keys \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "sub": "'"$SUB"'",
    "audience": "my-api:inference",
    "label": "prod-billing-worker",
    "roles": ["analyst"],
    "groups": ["tenant-acme"],
    "scopes": ["inference:models", "inference:chat", "usage:self"],
    "ext": { "tenant": "acme", "allowed_models": ["default"], "rpm_limit": 60 },
    "expires_in_seconds": 2592000
  }'
```

Key properties:

- `id === jti` (RFC 9562 UUIDv7), usable directly as a UUID key ID in logs and metrics.
- **Least-privilege by default:** omitting `roles` or `groups` emits **neither** claim (`[]`).
  Pass explicit subsets (`400 role_not_assigned` / `400 group_not_assigned` if not held) or
  opt into a full point-in-time snapshot with `inherit_roles: true` / `inherit_groups: true`
  (mutually exclusive with explicit arrays).
- `scopes` are emitted as a single space-delimited RFC 9068 `scope` claim.
- `ext` carries bounded non-secret application claims (max 16 top-level keys, depth 2,
  2048 UTF-8 bytes) — including downstream policy hints such as rate limits or quotas, which
  your API enforces locally so verification stays stateless. Never put secrets or PII in `ext`.
- `label` is stored as operator metadata only and is **omitted** from the signed JWT.
- `nbf` is set equal to `iat`, alongside mandatory `exp` (max 365 days).
- `nonce`, `auth_time`, `rid`, `epoch`, `email`, and `email_verified` are never emitted.
- Active keys per user are capped by `API_KEY_MAX_PER_USER` (`409 api_key_limit_reached`).

## Self-service keys for human users

Set `API_KEY_SELF_SERVICE_ENABLED=true` (requires `API_KEYS_ENABLED=true` **and** an explicit
`API_KEY_SELF_SERVICE_AUDIENCE` inside `API_KEY_AUDIENCES`) to let signed-in human users manage
their own keys via `Authorization: Bearer <account_token>` (or the `listAccountApiKeys`,
`createAccountApiKey`, and `revokeAccountApiKey` helpers in `@headless-auth/sdk-web`):

- `GET /v1/inline/account/api-keys` — caller's keys only (`origin` is `"operator"` or
  `"self_service"`).
- `POST /v1/inline/account/api-keys` — accepts `{ label?, roles?, groups?, inherit_roles?,
  inherit_groups?, scopes?, expires_in_seconds? }` only (no `sub`, `audience`, or `ext`).
  - `scopes` are allowed only when listed in `API_KEY_SELF_SERVICE_SCOPES` (empty by default;
    unlisted scopes return `400 invalid_scope`).
  - Default TTL is `API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS`, or
    `min(7 days, API_KEY_SELF_SERVICE_MAX_TTL_SECONDS)` when unset.
  - Enforces second-factor and strong-sign-in checks, and queues an `api_key_created` security
    notice email for users with a verified address (never contains the token, label, or audience).
- `DELETE /v1/inline/account/api-keys/:id` — revokes caller's own key (`404` otherwise).

Every key minted here carries `origin: "self_service"`. **Credential-recovery and
attacker-purging flows automatically revoke all active `self_service` keys for the user**
(`reason: "credential_recovery"`): password set/reset, passkey recovery, self or operator
passkey revocation, self or operator TOTP disable/reset, and verified-email replacement.
Operator-minted keys (`origin: "operator"`) survive user credential changes so integrations
are not broken unexpectedly; if an operator-minted key may also be compromised, bulk-revoke
everything with `DELETE /v1/users/:sub/api-keys`.

## Rotate and monitor expiry

- `POST /v1/api-keys/:id/rotate` re-validates that the owning user is active and still holds
  the key's `roles` and `groups`, re-validates `audience` against current `API_KEY_AUDIENCES`
  plus `scopes`/`ext` against current schema rules, preserves `origin`, mints a replacement
  copying validated claims, and revokes the old key atomically when `revoke_old: true` (even
  if the user is at `API_KEY_MAX_PER_USER`). Omit `revoke_old` for zero-downtime overlap rotation.
- `GET /v1/api-keys?origin=self_service` filters by key origin (`operator` or `self_service`).
- `GET /v1/api-keys?expiring_within_seconds=604800` lists active keys expiring within 7 days.
- `GET /v1/stats` reports `api_keys_expiring_7d`, exposed on `/metrics` as
  `headless_auth_api_keys_expiring_7d_total`.

## Verify offline

Always enforce `alg: ES256`, header `typ === "api_key+jwt"`, exact `iss`, exact `aud`
for the receiving plane, `exp`, `nbf`, `iat`, `sub`, and `jti`.

### Node.js (`jose`)

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));

const { payload } = await jwtVerify(token, jwks, {
  algorithms: ["ES256"],
  typ: "api_key+jwt",
  issuer: "https://auth.example.com",
  audience: "my-api:inference",
  requiredClaims: ["exp", "nbf", "iat", "sub", "jti"],
});
```

### Python (`PyJWT`)

```python
import jwt
from jwt import PyJWKClient

jwks = PyJWKClient("https://auth.example.com/.well-known/jwks.json")

header = jwt.get_unverified_header(token)
if header.get("typ") != "api_key+jwt":
    raise ValueError("unexpected token typ")
key = jwks.get_signing_key_from_jwt(token).key
claims = jwt.decode(
    token,
    key,
    algorithms=["ES256"],
    issuer="https://auth.example.com",
    audience="my-api:inference",
    options={"require": ["exp", "nbf", "iat", "sub", "jti"]},
)
```

### Go (`lestrrat-go/jwx` or `golang-jwt`)

Parse the JWT header, verify `typ == "api_key+jwt"` and `alg == "ES256"`, verify the
signature against the cached key matching `kid` from `/.well-known/jwks.json`, validate
`iss`, exact `aud`, `exp`, `nbf`, `iat`, `sub`, and parse `jti` as UUID.

## Revocation and RBAC snapshot semantics

Because verification is local and stateless, `roles` and `groups` inside an issued JWT are
a **snapshot taken at mint time**. headless-auth keeps revocation authoritative on its side
and notifies your API so it can deny revoked keys before `exp`:

- **Surgical auto-revocation on RBAC removal:** removing a role/group from a user, removing
  a role from a group, or deleting a role/group automatically revokes **only** the active
  API keys whose snapshotted `roles` or `groups` lost access (emitting `api_key.revoked`
  with `data.reason = "rbac_changed"`). Unaffected keys stay active.
- **Bulk kill-switch:** `DELETE /v1/users/:sub/api-keys` revokes every active key for a user
  in one transaction (`api_key.revoked_all` audit event + `api_key.revoked` webhooks).
- **Suspension is permanent for keys:** `POST /v1/users/:sub/suspend` permanently revokes
  every active API key for the user. `POST /v1/users/:sub/reactivate` allows new sign-ins
  and new API keys, but **never restores** previously revoked keys.
- **Erasure leaves scrubbed tombstones:** `DELETE /v1/users/:sub` and
  `DELETE /v1/inline/account` scrub `label`, `roles`, `groups`, `scopes`, and `ext` and clear
  `user_id` on unexpired keys; the janitor deletes those tombstones once `expires_at` passes.
- **Push (recommended):** configure `EVENT_WEBHOOK_URL` and `EVENT_WEBHOOK_SECRET`. Handle
  `api_key.revoked` (`data.keyId`, `data.audience`, `data.expiresAt`), `user.suspended`,
  and `user.erased` by adding `jti` / `sub` to a local deny-set (for example Redis) with
  TTL equal to `expiresAt - now`. Every `api_key.*` webhook includes a non-empty `sub`.
- **Pull:** poll keyset-paginated `GET /v1/api-keys/revoked?since=<epoch_ms>&audience=<aud>`
  with `OPERATOR_TOKEN`.

## Bearer-JWT security posture

Stateless `api_key+jwt` tokens are **bearer credentials** — they are not sender-constrained
(no DPoP or mTLS `cnf` proof-of-possession binding). Protect them with TLS in transit,
secret managers at rest, short TTLs (30–90 days default), least-privilege `roles`/`groups`,
and webhook- or poll-based revocation sync. If you need proof-of-possession or per-request
rate limiting/usage metering inside headless-auth itself, place a gateway/proxy (or mTLS)
in front of your API and carry policy limits in `ext`.

## JWKS rotation safety

`POST /v1/api-keys` reads the active signing key inside the database transaction under the
JWKS bootstrap advisory lock (bypassing the 15-second signing cache).

- `GET /v1/jwks/keys` reports `activeApiKeyCount` for each key.
- `DELETE /v1/jwks/keys/:kid` returns `409 key_in_use` while unexpired non-revoked API
  keys reference that `kid`.
- Pass `?force=true` only if you intend to invalidate every remaining token signed with
  that `kid` immediately.

## Service account isolation

Accounts with `kind: "service"` cannot hold passwords, email addresses, or passkeys.
They are rejected by password login (generic `401 invalid_credentials`), RP-credentialed
`password/set` and `email/verify/*` (`409 service_account`), and account-token flows.
The janitor never reaps service accounts or human users holding API keys as orphans.
