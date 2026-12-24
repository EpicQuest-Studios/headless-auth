# Configuration

Every setting, and how email is sent.

Settings come from environment variables, from a YAML file, or both. To use a file, mount it and set `CONFIG_FILE` to its path; [config.example.yaml](../infra/kubernetes/config.example.yaml) lists every key. An environment variable overrides the same setting in the file, and secrets are accepted only as environment variables. The container image sets `NODE_ENV=production`, so `env` in a file has no effect there.

**Misspelled names are reported.** The service does not start when a variable is almost the name of a setting that is not set, such as `REGISTRATON_MODE`, and says which one it takes it for. If the variable belongs to another program, set the suggested setting too. Names that only look like settings, such as `EMAIL_SENDER`, are listed in the log as `unknown_settings_ignored`. Unknown keys in the YAML file always stop the start.

See [.env.example](../.env.example). Important values:

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | Node environment; `production` rejects development secrets |
| `PORT` | `3000` | API listen port |
| `CLIENT_IP_HEADER` | unset | single header your proxy overwrites (e.g. `x-real-ip`, `cf-connecting-ip`) trusted for rate-limit/audit client IPs; all other forwarded headers are ignored and unset means direct connections only |
| `DATABASE_URL` | `./data/headless-auth.db` | SQLite path, `file:` URI, `:memory:`, or `postgres://` / `postgresql://` URL; [which one to use](deployment.md#sqlite-or-postgresql) |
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
| `EMAIL_TEMPLATES_FILE` | unset | JSON file with per-email wording, button label and link ([example](email-templates.example.json)); read once at start-up |
| `EVENT_WEBHOOK_URL` | unset | optional signed security-event push target; account, passkey, password, TOTP, role and group changes are POSTed as JSON, queued in the database and [retried for 72 hours, then kept for a resend](architecture-and-sessions.md#signed-security-event-webhooks); requires `EVENT_WEBHOOK_SECRET` and, in production, an https URL |
| `EVENT_WEBHOOK_SECRET` | unset | HMAC-SHA256 secret for the `X-Headless-Auth-Signature` header (`t=<unix>,v1=<hex>` over `"<t>.<raw body>"`); 16+ chars, 24+ in production |
| `HEADLESS_AUTH_OTEL` | `disabled` | `enabled` exports metrics over OTLP/HTTP via standard `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_SERVICE_NAME` / `OTEL_RESOURCE_ATTRIBUTES` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |

Schema bootstrap converges declaratively on both backends: SQLite reconciles its `main` namespace to `SQLITE_SCHEMA_DDL` (`packages/db/schema.sql`) via `@epicquest-studios/schema-reconciler-sqlite`, and PostgreSQL reconciles the `DB_SCHEMA` namespace to `POSTGRES_SCHEMA_DDL` via `@epicquest-studios/schema-reconciler-postgresql`. In both cases the desired script replays in a temporary scratch namespace, the catalog diff applies additively under the reconciler's namespace lock (a `BEGIN IMMEDIATE` transaction on SQLite, an advisory lock on PostgreSQL), and destructive or unsupported changes fail startup rather than dropping data.

The JWKS ES256 keypair is generated automatically on first boot. The private JWK is envelope-encrypted at rest with a key derived from `JWKS_ENCRYPTION_KEY`; public keys are served from `/.well-known/jwks.json`. Changing `JWKS_ENCRYPTION_KEY` makes the stored key undecryptable — rotating it means deleting the `jwks_keys` row and restarting so a fresh keypair is generated under the new secret (the `kid` changes and unexpired `id_token`s become unverifiable). See [docs/secret-rotation.md](secret-rotation.md) for the full procedure plus `OPERATOR_TOKEN`/`CLIENT_SECRET` rotation and the `APP_SUB_PEPPER` migration runbook.

## Email delivery and verification

With `EMAIL_AUTH_ENABLED=true`, verification, reset, and passwordless-login challenges are one-time, hashed at rest, purpose-scoped (`verify_email`, `password_reset`, `email_login`), and emailed with the code in the message. Mail is written to a database queue (`email_outbox`) in the same transaction as the code and sent by a timer inside the API (no separate worker service), so a provider outage never fails a request and a restart loses nothing; delivery is at-least-once and safe with several replicas on PostgreSQL. Providers: `smtp` (any SMTP service, including Cloudflare Email Service), a signed `webhook` to your own sender, and `console` (metadata only, for wiring checks). The emails are branded and editable (name, colour, logo, font, footer, button, per-email wording) and can link to a page in your own app. `headlessauthctl email test --to <address>` sends one sample through the configured provider. See [Email delivery](account-management.md#email-delivery) and [packages/email](../packages/email/README.md). Owners with a verified address also get [security notices](account-management.md#security-notices) when their email, password, passkeys or TOTP change; an email change is reported to the old address. Unverified email is never used for identity linking, password login, or email OTP login. Sign-up and verification never reveal that an address belongs to someone else: the answer is the same, and the owner is told by mail.
