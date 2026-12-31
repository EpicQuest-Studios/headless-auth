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
  defaultTtlSeconds: 2592000    # 30 days
  maxTtlSeconds: 31536000       # 365 days (max 5 years)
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
API_KEY_MAX_TTL_SECONDS=31536000
API_KEY_AUDIENCES=my-api:inference,my-api:tenant,my-api:admin
```

`API_KEY_AUDIENCES` defaults to `<CLIENT_ID>:api`. Startup refuses any audience equal to
`CLIENT_ID` or `<API_ORIGIN>/v1/inline/account`, keeping API keys isolated from `id_token`
and `account_token` even if a downstream verifier forgets to check the JWT `typ` header.

## Create a service account and mint a key

All `/v1/api-keys*` routes require `Authorization: Bearer $OPERATOR_TOKEN`.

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
    "scopes": ["inference:models", "inference:chat", "usage:self"],
    "ext": { "tenant": "acme", "allowed_models": ["default"] },
    "expires_in_seconds": 2592000
  }'
```

Key properties:

- `id === jti` (RFC 9562 UUIDv7), usable directly as a UUID key ID in logs and metrics.
- `roles` defaults to all effective roles (direct + group-inherited); supplying `roles`
  attenuates the key to a validated subset (`400 role_not_assigned` otherwise).
- `scopes` are emitted as a single space-delimited RFC 9068 `scope` claim.
- `ext` carries bounded non-secret application claims (max 16 top-level keys, depth 2,
  2048 UTF-8 bytes). Never put secrets or PII in `ext`.
- `label` is stored as operator metadata only and is **omitted** from the signed JWT.
- `nonce`, `auth_time`, `rid`, `epoch`, `email`, and `email_verified` are never emitted.

## Verify offline

Always enforce `alg: ES256`, header `typ === "api_key+jwt"`, exact `iss`, exact `aud`
for the receiving plane, `exp`, `iat`, `sub`, and `jti`.

### Node.js (`jose`)

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const jwks = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));

const { payload } = await jwtVerify(token, jwks, {
  algorithms: ["ES256"],
  typ: "api_key+jwt",
  issuer: "https://auth.example.com",
  audience: "my-api:inference",
  requiredClaims: ["exp", "iat", "sub", "jti"],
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
    options={"require": ["exp", "iat", "sub", "jti"]},
)
```

### Go (`lestrrat-go/jwx` or `golang-jwt`)

Parse the JWT header, verify `typ == "api_key+jwt"` and `alg == "ES256"`, verify the
signature against the cached key matching `kid` from `/.well-known/jwks.json`, validate
`iss`, exact `aud`, `exp`, `iat`, `sub`, and parse `jti` as UUID.

## Revocation

Because verification is local and stateless, revocation takes effect once the API service
observes it (or when `exp` passes):

- **Push (recommended):** configure `EVENT_WEBHOOK_URL` and `EVENT_WEBHOOK_SECRET`. Handle
  `api_key.revoked` (`data.keyId`, `data.audience`, `data.expiresAt`), `user.suspended`,
  and `user.erased` by adding `jti` / `sub` to a local deny-set (for example Redis) with
  TTL equal to `expiresAt - now`. Every `api_key.*` webhook includes a non-empty `sub`.
- **Pull:** poll keyset-paginated `GET /v1/api-keys/revoked?since=<epoch_ms>&audience=<aud>`
  with `OPERATOR_TOKEN`. This feed includes explicitly revoked keys, keys revoked by
  `POST /v1/users/:sub/suspend`, and scrubbed unexpired `jti` tombstones left behind by
  `DELETE /v1/users/:sub` and `DELETE /v1/inline/account`.

Deleting a user scrubs `label`, `roles`, `scopes`, and `ext` and clears `user_id` on
unexpired keys; the janitor deletes those tombstones immediately once `expires_at` passes.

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
