import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { logger } from "hono/logger";
import { requestId } from "hono/request-id";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import type { Env } from "@headless-auth/config";
import { InvalidCursorError, InvalidQueryError, type Db } from "@headless-auth/db";
import {
  createMemoryRateLimiter,
  createPostgresRateLimiter,
  type RateLimiter,
} from "@headless-auth/ratelimit";
import { healthRoutes } from "./routes/health.js";
import { accountRoutes } from "./routes/account.js";
import { inlineRoutes } from "./routes/inline.js";
import { emailTestRoutes } from "./routes/email-test.js";
import { inviteRoutes } from "./routes/invites.js";
import { jwksRoutes } from "./routes/jwks.js";
import { tokenRoutes } from "./routes/token.js";
import { emailRoutes } from "./routes/email.js";
import { passwordRoutes } from "./routes/password.js";
import { totpRoutes } from "./routes/totp.js";
import { powRoutes } from "./routes/pow.js";
import { rbacRoutes } from "./routes/rbac.js";
import { adminRoutes } from "./routes/admin.js";
import { apiKeyRoutes } from "./routes/api-keys.js";
import { USER_IMPORT_PATH, userRoutes } from "./routes/users.js";
import { webhookRoutes } from "./routes/webhooks.js";
import { metricsMiddleware, renderPrometheusMetrics } from "./lib/metrics.js";
import { createEmailProvider, type EmailProvider } from "./lib/email.js";
import { createAuthEmailComposer, type AuthEmailComposer } from "./lib/email-copy.js";
import { createEmailOutbox, type EmailOutbox } from "./lib/email-outbox.js";
import { createEventOutbox, type EventOutbox } from "./lib/event-outbox.js";
import { loadEmailTemplates, type EmailTemplates } from "./lib/email-templates.js";
import { audit, reqMeta } from "./lib/audit.js";
import { rateLimitIp } from "./lib/client-ip.js";
import { authenticateOperator } from "./lib/operator-auth.js";
import { createPasswordPolicy, type PasswordPolicy } from "./lib/password-policy.js";

export interface AppDeps {
  env: Env;
  db: Db;
  email?: EmailProvider | undefined;
  /** Queue that carries auth email to the provider. Built from `email` when not injected. */
  emailOutbox?: EmailOutbox | undefined;
  /** Queue that carries security events to EVENT_WEBHOOK_URL. Built from the settings when not injected. */
  eventOutbox?: EventOutbox | undefined;
  /** Edited wording. Read from EMAIL_TEMPLATES_FILE when not injected. */
  emailTemplates?: EmailTemplates | undefined;
  /** Builds the auth emails. Built from the settings and `emailTemplates` when not injected. */
  emailComposer?: AuthEmailComposer | undefined;
  /** Built from the settings when not injected. */
  passwordPolicy?: PasswordPolicy | undefined;
  rateLimiter?: RateLimiter | null | undefined;
  /** Returns true when the process has received SIGTERM/SIGINT and is draining. */
  isDraining?: () => boolean;
}

const LLMS_TXT = `# headless-auth — open-source single-tenant API-first authentication service
> Out-of-the-box passkey authentication with optional username/email/password and passwordless verified-email OTP login, combined accounts, RBAC roles/groups, operator inventory/audit/stats, and an OIDC-shaped token/JWKS surface. SQLite is the zero-config single-node default; PostgreSQL enables horizontally scaled multi-pod deployments with shared state, coordinated JWKS bootstrap/janitor work, and shared rate limiting. Browser ceremonies run inline on the relying-party origin; the backend exchanges a one-time authorization code for a short-lived ES256 id_token verified against public JWKS.

## Upgrading an app
Breaking changes per version, with what to look for and what to change:
https://github.com/EpicQuest-Studios/headless-auth/blob/main/CHANGELOG.md

## Deployment modes
- SQLite (default): one stateful pod, embedded database file, in-process rate limiting.
- PostgreSQL: multiple stateless pods/replicas, shared UNLOGGED rate-limit counters,
  advisory-lock-protected schema/JWKS bootstrap, and single-winner janitor sweeps.
- Configure with DATABASE_URL plus DB_POOL_MAX for PostgreSQL pool sizing.

## Discovery
- OpenID Configuration: /.well-known/openid-configuration
- JWKS Public Keys: /.well-known/jwks.json
- OpenAPI 3.1 Spec: /openapi.yaml
- Browser Element: /v1/elements.js
- Health: /healthz and /readyz
- Prometheus Metrics: /metrics

## Frontend integration (inline-first)
Apps with a build step install the SDK. .npmrc, committed:
\`\`\`
@headless-auth:registry=https://epicquest-studios.github.io/headless-auth/npm
\`\`\`
Then npm install --save-exact @headless-auth/sdk-web@<version of this server> and
import "@headless-auth/sdk-web". Without the .npmrc line npm asks npmjs.com, where the
name is not ours. Pages without a build step load the same SDK from this server:
\`\`\`html
<script type="module" src="http://localhost:3000/v1/elements.js"></script>
<headless-auth-login
  api-url="http://localhost:3000"
  client-id="default"
  redirect-uri="http://localhost:4000/callback">
</headless-auth-login>
\`\`\`

Inline mode is intrinsic. There is no hosted /authorize redirect page and no
broker cookie ceremony. With RP_ID_MODE=origin (the default), the WebAuthn prompt
runs on the relying-party origin (\`rpId = redirect_uri hostname\`). With
RP_ID_MODE=configured, RP_ID is validated as the exact host or a parent domain
of that host while ALLOWED_ORIGINS remains an exact-origin allowlist. Intercept
the cancelable \`headless-auth-success\`
event to receive \`{ code, codeVerifier, state, nonce, recoveryCodes }\` in-page,
or allow the default navigation to \`redirect_uri?code=…&state=…\`.

The element's texts are English. For another language set its texts property, for
example element.texts = { "signin.title": "Anmelden" }; missing keys stay English. The
keys are listed in docs/login-element-texts.md.

The element shows every sign-in method the server has enabled (GET
/v1/inline/config): passkey, password (with sign-up and reset), emailed code and
the TOTP step. Narrow it with methods="passkey email". After a password sign-up
with an email, detail.emailVerificationRequired is true: send the emailed code to
your backend, which confirms it at /v1/inline/email/verify/confirm with its
client credentials and the sub from its own session.

Headless SDK exports: \`signInInline\`, \`registerInline\`, \`recoverInline\`,
\`addCredentialInline\`, \`autofillSignInInline\` (passkeys in the autofill of a
field with autocomplete="username webauthn"), \`signInWithPasswordInline\`,
\`registerWithPasswordInline\`, \`startPasswordResetInline\`,
\`confirmPasswordResetInline\`, \`startEmailSignInInline\`,
\`confirmEmailSignInInline\`, \`verifyTotpInline\`, \`getInlineConfig\`,
\`consumePending\`, plus the self-service account
helpers \`getAccountCredentials\`, \`revokeAccountCredential\`,
\`rotateRecoveryCodes\`, and \`deleteAccount\` (each takes \`{ apiUrl,
accountToken }\`). \`addCredentialInline\` runs the passkey-gated two-phase ceremony
at /v1/inline/credentials/add/* so a signed-in user can enroll additional
passkeys (phone + laptop) on the same sub.

Recovery always revokes all prior passkeys and the password, and ends account tokens and
anything in progress. The verified email and
TOTP stay: show \`email\` and \`totpEnabled\` from the response so the owner can spot one that is not theirs. Users self-manage their own account with
Authorization: Bearer <account_token> at /v1/inline/account/*: GET
credentials inventory, DELETE credentials/:credentialId, POST
recovery-codes/rotate (ten fresh pkr-… codes shown once), and DELETE
/v1/inline/account for GDPR self-erasure. Get an account_token by adding
scope: "account" to the /v1/token exchange; it lasts until 15 minutes after the
sign-in and can delete the account, so request it only for a settings page and
keep it in memory. Setting a password, removing a passkey, turning TOTP off and
replacing the email end all account tokens of the user; the reply then has a new
account_token to use for the next call. An id_token is never accepted as a bearer. Operator-token-authenticated
server-to-server management
(Authorization: Bearer <OPERATOR_TOKEN>): GET /v1/users/:sub (descriptor:
status, hasPassword, passkeyCount, createdAt), GET
/v1/users/:sub/credentials (safe metadata incl. deviceName, createdAt,
lastUsedAt), DELETE /v1/users/:sub/credentials/:credentialId (409
last_credential protects the final sign-in method), POST /v1/users creates a user and
POST /v1/users/import takes up to 500 with bcrypt or argon2id hashes, returning
{ ref, sub } per row. POST /v1/users/:sub/suspend
and /reactivate (blocks every sign-in and token without deleting anything; end
your own sessions on user.suspended), DELETE /v1/users/:sub for erasure.
Erasure cascades credentials, recovery codes, email verifications, and RBAC
rows; auth_requests.user_id and registration_invites.consumed_by_user_id
become NULL, a user.erased audit event is committed in the same transaction,
and prior audit_events rows are intentionally retained (purged after 90 days
by the janitor). Users with a verified email are mailed a security notice when
their email (old address), password, passkeys or TOTP change. EVENT_WEBHOOK_URL+SECRET enable signed security-event
webhooks (X-Headless-Auth-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>"),
queued with the change and retried for 72 hours; dedupe by event id. Events
that still failed are kept for 30 days: GET /v1/webhooks/failed lists them, POST
/v1/webhooks/failed/resend or /v1/webhooks/failed/:id/resend sends them again.
HEADLESS_AUTH_OTEL=enabled exports metrics over OTLP/HTTP.
RBAC management uses /v1/roles, /v1/groups, and /v1/users/:sub/roles|groups.
Groups inherit roles through /v1/groups/:name/roles/:role; user effective roles
are the deduplicated union of direct and inherited roles. GET /v1/users/resolve
maps a pairwise sub, username, or verified email (never unverified email) to
safe metadata. Management inventory uses keyset pagination on GET /v1/users,
/v1/roles, /v1/groups, /v1/invites, /v1/webhooks/failed, and /v1/audit: pass limit plus the returned
nextCursor with unchanged filters; sort fields are allowlisted and invalid
cursors/query parameters return 400. GET /v1/users returns pairwise safe
descriptors with hasPassword/passkeyCount but never password hashes; GET
/v1/stats returns JSON table counts. The headlessauthctl CLI in apps/cli drives the
same HTTP surface (users get/list/resolve/credentials/revoke-credential/
set-password/verify-email/erase, roles/groups/invites/audit listing, invite
mint/revoke, account self-service via account token, and metrics).

REGISTRATION_MODE=open|invite|closed gates only new-user registration; sign-in,
recovery, and passkey-gated credential-add remain available in every mode. In
invite mode operators mint single-use pki_… tokens with POST /v1/invites
(Authorization: Bearer <OPERATOR_TOKEN>; optional
expires_in_seconds and label; raw token returned once), inspects metadata with
GET /v1/invites, and revokes unused tokens with DELETE /v1/invites/:inviteId.
Browser registration passes invite_token (inviteToken in the headless SDK) and an
optional account_name (accountName), the name shown for the passkey in the
password manager, which is never stored;
the <headless-auth-login invite-token="pki_…"> attribute is also supported. The
service stores SHA-256 token hashes and consumes invites atomically inside the
registration verify transaction as the credential is enrolled. closed mode returns 403
registration_closed; missing/invalid invites return invite_required/invalid_invite.

## Optional password/email foundation
PASSWORD_AUTH_ENABLED=true exposes POST /v1/inline/password/register, login, set,
reset/start, and reset/confirm. New passwords that are too short
(password_too_weak) or easy to guess (password_too_common) return 400. Registration requires username or email plus a
password, honors REGISTRATION_MODE and invite tokens, and returns the same { code,
redirect_uri } PKCE exchange shape. Login identifiers are normalized usernames or
verified email addresses only; failures use generic 401 invalid_credentials.
Sign-in, sign-up and reset/confirm return a device_token; send it with the next
login so that other people's wrong guesses cannot lock this device out.
EMAIL_AUTH_ENABLED=true exposes POST /v1/inline/email/verify/start and confirm plus
POST /v1/inline/email/login/start and confirm. Unverified email never signs in or
links identities. Both verify steps need an account token or RP credentials+sub;
the emailed code alone is not accepted. Sign-up and verify/start answer the same
when the email belongs to another account: it is not attached, no code is sent, and
its owner is told by mail. Passwordless email login dispatches a one-time eml_… code only
for active users with verified email while the start endpoint returns generic 202
responses. Password-issued id_tokens use acr urn:headless-auth:acr:password and amr
["pwd"], email-OTP id_tokens use acr urn:headless-auth:acr:email and amr ["otp"];
username-bearing users also emit preferred_username. Passkey users can set a
password at /password/set with an account token or RP credentials+sub.
Password users can add a passkey by sending an account token to
/v1/inline/credentials/add/options, then verifying the new attestation normally;
all methods resolve to the same pairwise sub. If the account has a passkey or a verified
email, an account token from a password-only sign-in cannot turn TOTP on, verify another
email, add or remove a passkey, rotate recovery codes, or delete the account: 403
reauth_required with error.methods, the sign-ins that would do. Show the login element
with those methods and repeat the change.
TOTP is an optional second factor for password and email-code sign-in only.
TOTP_ENABLED=true lets users set it up at POST
/v1/inline/account/totp/enroll then /confirm with an account token. For
enrolled users password/login and email/login/confirm return
{ totp_required, totp_token } instead of a code; POST /v1/inline/totp/verify
with totp_token, redirect_uri and code (or recovery_code) returns the code, and
amr includes "mfa". Disabling TOTP at DELETE /v1/inline/account/totp requires a
TOTP code or recovery_code in the JSON body. Operators reset with DELETE
/v1/users/:sub/totp, and manage signing-key rotation with GET /v1/jwks/keys,
POST /v1/jwks/rotate, and DELETE /v1/jwks/keys/:kid.

## Optional stateless API keys and service accounts
API_KEYS_ENABLED=true exposes operator-authenticated POST/GET /v1/api-keys,
GET /v1/api-keys/revoked, GET/DELETE /v1/api-keys/:id, POST /v1/api-keys/:id/rotate,
DELETE /v1/users/:sub/api-keys, and POST /v1/users with kind: "service"
(credential-less accounts for API-only callers; they cannot hold passwords, emails,
or passkeys). Minted tokens are bare ES256 JWTs with header typ: "api_key+jwt",
nbf/iat/exp (default 30d, max 90d, ceiling 365d), unified UUIDv7 id === jti, distinct
audiences from API_KEY_AUDIENCES (default "<CLIENT_ID>:api"), least-privilege empty
roles/groups by default (pass explicit subsets or inherit_roles/inherit_groups: true),
space-delimited RFC 9068 scope, and bounded ext claims (raw token shown once, never
stored or logged). Per-user cap: API_KEY_MAX_PER_USER (default 25). Removing a role
or group auto-revokes affected keys in the same transaction; suspending a user
permanently revokes active keys (reactivation does not restore them); erasing a user
leaves scrubbed unexpired jti tombstones in GET /v1/api-keys/revoked.
API_KEY_SELF_SERVICE_ENABLED=true also exposes /v1/inline/account/api-keys for human
users authenticated with an account token (no sub/audience/scopes/ext override).
DELETE /v1/jwks/keys/:kid refuses with 409 key_in_use while unexpired API keys
reference that kid unless ?force=true is passed. GET /v1/audit/verify checks the
audit log hash chain for tampering, deletions, reordering, and head/tail truncation.

## Backend exchange
\`\`\`ts
const res = await fetch("http://localhost:3000/v1/token", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    grant_type: "authorization_code",
    code,
    client_id: "default",
    client_secret: process.env.HEADLESS_AUTH_CLIENT_SECRET,
    redirect_uri: "http://localhost:4000/callback",
    code_verifier: pending.codeVerifier,
  }),
});
const { id_token } = await res.json();
// Verify with /.well-known/jwks.json, issuer API_ORIGIN, audience CLIENT_ID.
\`\`\`

The optional \`email\` and \`email_verified\` claims appear only when the local
user row contains an email address. Non-empty \`roles\` contains sorted effective
RBAC roles and \`groups\` contains direct group memberships. \`ctx_hash\` echoes
the base64url SHA-256 of the ceremony's action_context when the RP supplies
action_context at options time. Email
OTP login is available when EMAIL_AUTH_ENABLED=true. Verification, reset and
sign-in emails are queued in the database and sent through the configured
\`EMAIL_PROVIDER\` (smtp, webhook or console), so a provider outage never fails
a request; delivery is at-least-once. POST /v1/email/test (operator token) sends
one sample email and reports success or a reason code.
`;

function registerErrorHandlers(app: Hono<{ Variables: { requestId: string } }>) {
  app.notFound((c) =>
    c.json(
      {
        error: {
          code: "not_found",
          message: "route not found",
          requestId: c.get("requestId"),
        },
      },
      404,
    ),
  );

  app.onError((error, c) => {
    const reqId = c.get("requestId");
    if (error instanceof InvalidCursorError || error instanceof InvalidQueryError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: error.message,
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }
    if (error instanceof z.ZodError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: "invalid request shape",
            issues: error.issues.map((issue) => ({
              path: issue.path.join("."),
              message: issue.message,
            })),
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }
    if (error instanceof SyntaxError) {
      return c.json(
        {
          error: {
            code: "bad_request",
            message: "malformed JSON request body",
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        400,
      );
    }

    const message = error instanceof Error ? error.message : String(error);
    if (message.includes("UNIQUE constraint failed") || message.includes("duplicate key value")) {
      return c.json(
        {
          error: {
            code: "conflict",
            message: "resource already exists",
            ...(reqId ? { requestId: reqId } : {}),
          },
        },
        409,
      );
    }

    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        service: "headless-auth-api",
        requestId: reqId,
        method: c.req.method,
        path: c.req.path,
        error: message,
      }),
    );
    return c.json(
      {
        error: {
          code: "internal",
          message: "internal server error",
          ...(reqId ? { requestId: reqId } : {}),
        },
      },
      500,
    );
  });
}

function structuredLogger(env: Env) {
  if (env.NODE_ENV === "test") {
    return async (_c: unknown, next: () => Promise<void>) => next();
  }
  if (env.NODE_ENV !== "production") return logger();
  const levels: Record<string, number> = { debug: 10, info: 20, warn: 30, error: 40 };
  const minLevel = levels[env.LOG_LEVEL] ?? 20;
  return async (
    c: {
      req: { method: string; path: string };
      res: { status: number };
      get: (key: string) => unknown;
    },
    next: () => Promise<void>,
  ) => {
    const start = Date.now();
    await next();
    const status = c.res.status;
    const level = status >= 500 ? "error" : status >= 400 ? "warn" : "info";
    if ((levels[level] ?? 20) >= minLevel) {
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          level,
          service: "headless-auth-api",
          requestId: c.get("requestId"),
          method: c.req.method,
          path: c.req.path,
          status,
          durationMs: Date.now() - start,
        }),
      );
    }
  };
}

export function buildApp(
  deps: AppDeps,
  opts: { rateLimiter?: RateLimiter | false } = {},
) {
  const app = new Hono<{ Variables: { requestId: string } }>();

  app.use("*", requestId());
  app.use("*", metricsMiddleware());
  app.use("*", structuredLogger(deps.env));
  const limitBody = (maxKib: number) =>
    bodyLimit({
      maxSize: maxKib * 1024,
      onError: (c) =>
        c.json(
          { error: { code: "payload_too_large", message: `request body exceeds ${maxKib} KiB` } },
          413,
        ),
    });
  const defaultBodyLimit = limitBody(64);
  const importBodyLimit = limitBody(1024);
  app.use("*", (c, next) =>
    (c.req.path === USER_IMPORT_PATH ? importBodyLimit : defaultBodyLimit)(c, next),
  );
  app.use("*", async (c, next) => {
    await next();
    c.res.headers.set("x-content-type-options", "nosniff");
    if (deps.env.NODE_ENV === "production") {
      c.res.headers.set(
        "strict-transport-security",
        "max-age=31536000; includeSubDomains; preload",
      );
    }
    const contentType = c.res.headers.get("content-type") ?? "";
    if (
      contentType.includes("application/json") &&
      !c.res.headers.get("cache-control") &&
      c.req.path.startsWith("/v1/")
    ) {
      c.res.headers.set("cache-control", "no-store");
    }
  });

  const limiter: RateLimiter | null =
    opts.rateLimiter === false || deps.rateLimiter === null
      ? null
      : opts.rateLimiter ??
        deps.rateLimiter ??
        (deps.db.dialect === "postgres"
          ? createPostgresRateLimiter(deps.db)
          : createMemoryRateLimiter());
  const emailProvider = deps.email ?? createEmailProvider(deps.env);
  const runtimeDeps: AppDeps = {
    ...deps,
    email: emailProvider,
    emailOutbox:
      deps.emailOutbox ??
      createEmailOutbox({
        db: deps.db,
        provider: emailProvider,
        key: deps.env.EMAIL_QUEUE_ENCRYPTION_KEY,
      }),
    eventOutbox: deps.eventOutbox ?? createEventOutbox({ db: deps.db, env: deps.env }),
    emailComposer:
      deps.emailComposer ??
      createAuthEmailComposer(
        deps.env,
        deps.emailTemplates ?? loadEmailTemplates(deps.env.EMAIL_TEMPLATES_FILE),
      ),
    passwordPolicy: deps.passwordPolicy ?? createPasswordPolicy(deps.env),
    rateLimiter: limiter,
  };
  const extractIp = (c: {
    req: { header: (name: string) => string | undefined };
    env?: unknown;
  }) => rateLimitIp(reqMeta(c, deps.env).ip);

  app.use("/v1/*", async (c, next) => {
    if (c.req.path === "/v1/elements.js" || c.req.method === "OPTIONS") return next();
    const token = c.req.path === "/v1/token";
    const serverToServer =
      c.req.path === "/v1/users" ||
      c.req.path === "/v1/audit" ||
      c.req.path === "/v1/audit/verify" ||
      c.req.path === "/v1/stats" ||
      c.req.path === "/v1/api-keys" ||
      c.req.path.startsWith("/v1/api-keys/") ||
      c.req.path.startsWith("/v1/users/") ||
      c.req.path.startsWith("/v1/invites") ||
      c.req.path.startsWith("/v1/webhooks") ||
      c.req.path.startsWith("/v1/jwks") ||
      c.req.path.startsWith("/v1/email/") ||
      c.req.path.startsWith("/v1/roles") ||
      c.req.path.startsWith("/v1/groups");
    // Loaded with every login page, so an office behind one address needs more room.
    // Passkey autofill asks for options on each of them.
    const pageLoad =
      c.req.path === "/v1/inline/config" || c.req.path === "/v1/inline/auth/options";
    const limit = token
      ? deps.env.TOKEN_RATE_LIMIT_PER_MINUTE
      : serverToServer
        ? 300
        : pageLoad
          ? 120
          : 30;
    if (limiter) {
      const bucketPath = pageLoad ? c.req.path : c.req.path.split("/").slice(0, 4).join("/");
      const remaining = await limiter.check(`${extractIp(c)}:${bucketPath}`, limit, 60);
      if (remaining < 0) {
        c.header("retry-after", "60");
        return c.json(
          { error: { code: "rate_limited", message: "too many requests" } },
          429,
        );
      }
    }
    await next();
  });

  // Browser Web Component bundle, cached in-process with a content ETag.
  let elementsCache: { buf: Buffer; etag: string } | null = null;
  const loadElementsBundle = async () => {
    if (elementsCache) return elementsCache;
    const candidates = [
      process.env.HEADLESS_AUTH_ELEMENTS_PATH,
      fileURLToPath(new URL("../../../sdks/web/dist/browser/headless-auth.js", import.meta.url)),
      "/app/elements.js",
    ].filter((candidate): candidate is string => Boolean(candidate));
    for (const candidate of candidates) {
      const raw = await readFile(candidate, "utf8").catch(() => null);
      if (!raw) continue;
      const cleaned = raw.replace(/\n\/\/# sourceMappingURL=.*$/m, "\n");
      const buf = Buffer.from(cleaned, "utf8");
      const etag = `"${createHash("sha256").update(buf).digest("base64url").slice(0, 16)}"`;
      elementsCache = { buf, etag };
      return elementsCache;
    }
    return null;
  };

  app.get("/v1/elements.js", async (c) => {
    const bundle = await loadElementsBundle();
    if (!bundle) return c.notFound();
    if (c.req.header("if-none-match") === bundle.etag) return c.body(null, 304);
    c.header("content-type", "text/javascript; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    c.header("etag", bundle.etag);
    c.header("access-control-allow-origin", "*");
    return c.body(new Uint8Array(bundle.buf));
  });

  app.get("/llms.txt", (c) => {
    c.header("content-type", "text/plain; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    return c.body(LLMS_TXT);
  });

  let openapiCache: Buffer | null = null;
  const loadOpenapiSpec = async (): Promise<Buffer | null> => {
    if (openapiCache) return openapiCache;
    const candidates = [
      process.env.HEADLESS_AUTH_OPENAPI_PATH,
      fileURLToPath(new URL("../../../openapi/openapi.yaml", import.meta.url)),
      "/app/openapi/openapi.yaml",
    ].filter((candidate): candidate is string => Boolean(candidate));
    for (const candidate of candidates) {
      const buf = await readFile(candidate).catch(() => null);
      if (buf) {
        openapiCache = buf;
        return openapiCache;
      }
    }
    return null;
  };

  app.get("/llms-full.txt", async (c) => {
    const spec = (await loadOpenapiSpec())?.toString("utf8") ?? "";
    c.header("content-type", "text/plain; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    return c.body(`${LLMS_TXT}\n---\n# OpenAPI 3.1 Specification\n\n\`\`\`yaml\n${spec}\n\`\`\`\n`);
  });

  app.get("/openapi.yaml", async (c) => {
    const spec = await loadOpenapiSpec();
    if (!spec) return c.notFound();
    c.header("content-type", "application/yaml; charset=utf-8");
    c.header("cache-control", "public, max-age=300");
    c.header("access-control-allow-origin", "*");
    return c.body(new Uint8Array(spec));
  });

  app.get("/", (c) =>
    c.json({
      service: "headless-auth",
      mode: "single-tenant-authentication-service",
      apiVersion: "v1",
      rpId: deps.env.RP_ID,
      issuer: deps.env.API_ORIGIN,
      discovery: {
        openidConfiguration: `${deps.env.API_ORIGIN}/.well-known/openid-configuration`,
        oauthAuthorizationServer: `${deps.env.API_ORIGIN}/.well-known/oauth-authorization-server`,
        jwks: `${deps.env.API_ORIGIN}/.well-known/jwks.json`,
        openapi: `${deps.env.API_ORIGIN}/openapi.yaml`,
        llmsTxt: `${deps.env.API_ORIGIN}/llms.txt`,
        llmsFullTxt: `${deps.env.API_ORIGIN}/llms-full.txt`,
      },
    }),
  );

  app.get("/metrics", async (c) => {
    if (limiter) {
      const remaining = await limiter.check(`${extractIp(c)}:/metrics`, 60, 60);
      if (remaining < 0) {
        c.header("retry-after", "60");
        return c.json(
          { error: { code: "rate_limited", message: "too many requests" } },
          429,
        );
      }
    }
    if (!authenticateOperator(c, runtimeDeps).authorized) {
      if (limiter) {
        const failRemaining = await limiter.check(`${extractIp(c)}:/metrics:auth_fail`, 10, 300);
        if (failRemaining < 0) {
          c.header("retry-after", "300");
          return c.json(
            { error: { code: "rate_limited", message: "too many failed authentication attempts" } },
            429,
          );
        }
      }
      await audit(
        runtimeDeps.db,
        "operator.auth_failed",
        "/metrics",
        "anonymous",
        reqMeta(c, runtimeDeps.env),
      );
      return c.json(
        { error: { code: "unauthorized", message: "invalid operator token" } },
        401,
      );
    }
    c.header("content-type", "text/plain; version=0.0.4; charset=utf-8");
    c.header("cache-control", "no-store");
    return c.body(await renderPrometheusMetrics(runtimeDeps));
  });

  app.route("/", healthRoutes(runtimeDeps));
  app.route("/", rbacRoutes(runtimeDeps));
  app.route("/", userRoutes(runtimeDeps));
  app.route("/", tokenRoutes(runtimeDeps));
  app.route("/", jwksRoutes(runtimeDeps));
  app.route("/", inviteRoutes(runtimeDeps));
  app.route("/", emailTestRoutes(runtimeDeps));
  app.route("/", adminRoutes(runtimeDeps));
  app.route("/", apiKeyRoutes(runtimeDeps));
  app.route("/", webhookRoutes(runtimeDeps));
  app.route("/", accountRoutes(runtimeDeps));
  app.route("/", inlineRoutes(runtimeDeps));
  app.route("/", emailRoutes(runtimeDeps));
  app.route("/", passwordRoutes(runtimeDeps));
  app.route("/", totpRoutes(runtimeDeps));
  app.route("/", powRoutes(runtimeDeps));

  registerErrorHandlers(app);
  return app;
}
