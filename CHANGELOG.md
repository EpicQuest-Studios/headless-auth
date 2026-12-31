# Release notes

headless-auth is at 0.x and makes clean breaks: a minor version can contain
breaking changes, and the old way is removed rather than kept alongside.

**Upgrading?** Go through every version between yours and the new one, oldest
first. Each breaking change says what to look for in your app, what to change,
and, where nothing would fail visibly, what goes wrong if you skip it.

- [0.8.0](#080--2026-12-31)
- [0.7.3](#073--2026-12-24)
- [0.7.2](#072--2026-12-24)
- [0.7.1](#071--2026-12-24)
- [0.7.0](#070--2026-12-24)
- [0.6.4](#064--2026-12-23)
- [0.6.3](#063--2026-12-23)
- [0.6.2](#062--2026-12-22)
- [0.6.1](#061--2026-12-22)
- [0.6.0](#060--2026-12-22)
- [0.5.0](#050--2026-12-22)
- [0.4.0](#040--2026-12-22)
- 0.3.2 and earlier: see the git history

## 0.8.0 — 2026-12-31

Adds opt-in stateless ES256 JWT API keys (`api_key+jwt`), credential-less service accounts,
optional self-service human API keys with recovery auto-revocation, signed hash-chained audit
log verification, and full `headlessauthctl` CLI coverage.

### Upgrade notes

- **Audit log chaining:** upgrades from `0.7.3` are additive; `GET /v1/audit/verify` reports
  `status: "partial"` while authentic pre-`0.8.0` unchained rows remain (until the janitor
  prunes them after 90 days). On multi-pod PostgreSQL deployments, finish rolling all pods
  onto `0.8.0` before treating `partial` or `head_mismatch` as tampering.
- **No breaking changes:** API keys and self-service keys remain opt-in (`false` by default).

### Added

- **Stateless ES256 API keys and service accounts (opt-in):** set `API_KEYS_ENABLED=true`
  (defaults: `API_KEY_DEFAULT_TTL_SECONDS=2592000` [30 d], `API_KEY_MAX_TTL_SECONDS=7776000`
  [90 d, hard ceiling 365 d], `API_KEY_MAX_PER_USER=25`, `API_KEY_AUDIENCES=<CLIENT_ID>:api`)
  to mint bare compact `api_key+jwt` tokens (`nbf`/`iat`/`exp`) via operator-authenticated
  `POST /v1/api-keys`, inspect metadata with `GET /v1/api-keys` (supports
  `?expiring_within_seconds=<n>`) and `GET /v1/api-keys/:id`, rotate with
  `POST /v1/api-keys/:id/rotate` (`revoke_old` optional), revoke with
  `DELETE /v1/api-keys/:id` or bulk `DELETE /v1/users/:sub/api-keys`, and poll unexpired
  revocations (including suspended and erased-user tombstones) at `GET /v1/api-keys/revoked`.
  Each key uses a unified UUIDv7 `id === jti`, defaults to least-privilege empty `roles`
  and `groups` (pass explicit subsets or opt into `inherit_roles: true` /
  `inherit_groups: true`), supports RFC 9068 space-delimited `scope` and bounded `ext`
  policy claims, and never stores or logs raw tokens. Removing a role or group
  surgically auto-revokes affected keys in the same transaction (`reason: "rbac_changed"`).
  Suspending a user permanently revokes active API keys; reactivation does not restore
  them.
- **Self-service human API keys (opt-in):** set `API_KEY_SELF_SERVICE_ENABLED=true`
  (requires `API_KEYS_ENABLED=true` **and** an explicit `API_KEY_SELF_SERVICE_AUDIENCE`
  included in `API_KEY_AUDIENCES`; optional `API_KEY_SELF_SERVICE_DEFAULT_TTL_SECONDS`
  [defaults to `min(7 d, API_KEY_SELF_SERVICE_MAX_TTL_SECONDS)`],
  `API_KEY_SELF_SERVICE_MAX_TTL_SECONDS`, and `API_KEY_SELF_SERVICE_SCOPES`) to expose
  `/v1/inline/account/api-keys` (`GET`, `POST`, `DELETE /:id`) behind `account_token` +
  MFA/strong-sign-in checks, plus matching helpers in `@headless-auth/sdk-web`. Keys carry
  `origin: "self_service"`, queue an `api_key_created` security notice on mint, and are
  automatically revoked (`reason: "credential_recovery"`) on password set/reset, passkey
  recovery, passkey revocation, TOTP disable/reset, and verified-email replacement.
  Operator-minted keys (`origin: "operator"`) survive user credential changes; use
  `DELETE /v1/users/:sub/api-keys` to purge all keys if needed. `GET /v1/api-keys` supports
  `?origin=operator|self_service`, and `POST /v1/api-keys/:id/rotate` re-validates
  `audience`, `scopes`, and `ext` against current configuration.
- **Hash-chained audit log verification:** new audit entries are buffered per transaction
  and flushed atomically under one final leaf lock on `audit_chain_state` right before
  commit (with PostgreSQL deadlock/serialization retry). `audit_chain_state` is signed
  under a separate HKDF domain (`state_mac`) sealing `last_seq`, `last_mac`,
  `pruned_through_seq`, `pruned_through_mac`, `current_key_id`, `current_key_start_seq`,
  and `legacy_other_key_unchained`; boot seals rotation checkpoints (`audit.chain_key_rotated`).
  `GET /v1/audit/verify` (and `headlessauthctl audit verify [--anchor-seq --anchor-mac] [--strict]`)
  streams in 1,000-row batches, detects tampering, mid-log deletions, reordering,
  `integrity_key_id` downgrades at or after `current_key_start_seq`, arbitrary in-DB
  head/tail truncation, and unverified/forged legacy unchained rows (returning `partial`
  while authentic legacy rows remain). Whole-database rollback or wipe-to-empty detection
  requires comparing `tailSeq`/`tailMac` against an external anchor via
  `?anchor_seq=&anchor_mac=`. During rolling upgrades from pre-chaining releases, finish
  replacing old pods before treating `partial` or `head_mismatch` as tampering.
- **CLI coverage:** `headlessauthctl` adds `api-keys list|get|create|rotate|revoke|revoke-user|revoked`
  (including `--origin`), `users create --kind`, `users list --kind`, `jwks retire --force`,
  `activeApiKeyCount` in `jwks list`, and `audit verify [--anchor-seq --anchor-mac] [--strict]`.
- **Service accounts:** `POST /v1/users` accepts `kind: "service"` when
  `API_KEYS_ENABLED=true` (no password, email, or passkey allowed; protected from orphan
  reaping and isolated from human sign-in endpoints). `GET /v1/users` accepts
  `?kind=human|service`.
- **JWKS retirement guard:** `POST /v1/api-keys` loads the active signing key inside the
  JWKS advisory lock (bypassing the 15 s cache), `GET /v1/jwks/keys` adds
  `activeApiKeyCount`, and `DELETE /v1/jwks/keys/:kid` returns `409 key_in_use` while
  active API keys reference that `kid` unless `?force=true` is supplied.
- **Additive response fields and metrics:** `kind` on `POST /v1/users`,
  `GET /v1/users/resolve`, `GET /v1/users`, and `GET /v1/users/:sub`; `apiKeyCount` on
  `GET /v1/users` and `GET /v1/users/:sub`; `api_keys_active` and
  `api_keys_expiring_7d` on `GET /v1/stats` with Prometheus gauges
  `headless_auth_api_keys_active_total` and `headless_auth_api_keys_expiring_7d_total`.

## 0.7.3 — 2026-12-24

Closes gaps in protections from 0.7.0 and 0.7.2, keeps webhook events your receiver missed,
and asks before the CLI deletes something for good.

### Breaking changes

#### Deleting the account can need more than a password sign-in

`DELETE /v1/inline/account` now returns `403 reauth_required` to an account token from a
password-only sign-in if the account also has a passkey, or a verified email with
`EMAIL_AUTH_ENABLED`. Before, someone who had only stolen the password could delete the
account. Accounts with only a password are not affected.

- **Look for:** "delete my account" on settings pages used after a password sign-in, and
  `deleteAccount` in the SDK.
- **Change:** on `reauth_required`, show the login element with `methods` set to
  `error.methods` and repeat the deletion, as for the
  [other changes](docs/account-management.md#the-account-token). For someone who lost both
  their passkey and their mailbox, delete it from your backend with `DELETE /v1/users/:sub`.
- **If you skip it:** these users see an error and their account stays.

#### The CLI refuses `http://` in every command

In 0.7.2 only `headlessauthctl connect` did. An address from `--url`, `HEADLESS_AUTH_URL`
or a saved profile was still used, and the operator token sent over it unencrypted.

- **Look for:** `http://` addresses other than `localhost` in scripts, in
  `HEADLESS_AUTH_URL` and in `headlessauthctl config list`.
- **Change:** use `https://`. If you trust the network, add `--allow-http` to the command,
  or run `headlessauthctl connect http://… --allow-http` once: the profile remembers it.
- **If you skip it:** the command fails with exit code 2 before it sends anything. **If you
  used such an address on a network you don't trust, replace `OPERATOR_TOKEN`**; see
  [secret rotation](docs/secret-rotation.md).

#### The CLI asks before deleting something for good

These commands now wait for a `y`: `users erase`, `users revoke-credential`,
`users reset-totp`, `account delete`, `account revoke`, `roles delete`, `groups delete`,
`invites revoke` and `jwks retire`.

- **Look for:** these commands in scripts, cron jobs and CI.
- **Change:** add `--yes`.
- **If you skip it:** the command changes nothing and ends with exit code 2. A script that
  ignores exit codes goes on as if the user or passkey were gone.

#### Audit entries can have `integrity: other_key`

After `JWKS_ENCRYPTION_KEY` was replaced, all older entries showed `invalid`, as if someone
had changed them. Entries now record which key signed them, and those show `other_key`.

- **Look for:** code that reads `integrity` from `GET /v1/audit`, and alerts on `invalid`.
- **Change:** accept the new value. Alert on it only for entries newer than your last key
  change; see [what the audit log can prove](docs/security.md#what-the-audit-log-can-prove).
- **If you skip it:** a check for `invalid` alone misses an entry that someone signed with
  a key of their own.

#### The login element no longer shows the server's messages

An error without a text of its own showed the server's English message, also on translated
pages, unless `error.unknown` was replaced. It now shows `error.unknown`.

- **Look for:** `event.detail.message` in handlers of `headless-auth-error`.
- **Change:** use `event.detail.code` to tell errors apart. The server's message is in the
  browser's console. If you translate the element, add the five
  [new texts](docs/login-element-texts.md#errors): `error.password_too_weak`,
  `error.assertion_failed`, `error.attestation_failed`, `error.expired` and
  `error.bad_request`.
- **If you skip it:** those five show in English on a translated page.

### New

- **Webhook events your receiver missed are kept for 30 days.** Until now they were deleted
  after 72 hours of retries. `GET /v1/webhooks/failed` lists them and
  `POST /v1/webhooks/failed/resend` sends them again, as does
  `headlessauthctl webhooks resend --all`. Alert on the new metric
  `headless_auth_webhook_outbox_failed`. See
  [security-event webhooks](docs/architecture-and-sessions.md#signed-security-event-webhooks).
- The docs explain [when SQLite is enough](docs/deployment.md#sqlite-or-postgresql) and
  [what the audit log can prove](docs/security.md#what-the-audit-log-can-prove).

`audit_events` gets a new column at startup. There is nothing to run by hand.

### Fixes

- **Adding a passkey checks the sign-in again at the end.** The request stays open for five
  minutes. If the account got a passkey, a verified email or TOTP in that time, someone who
  had begun with only the password could still finish. `credentials/add/verify` now returns
  `403 reauth_required`; handle it like the one from `credentials/add/options`.
- **An emailed code no longer works while the email is being replaced** (PostgreSQL only).
  A code sent to the old address and used at that very moment could still sign in or reset
  the password.
- Using an emailed code while the user is being suspended no longer fails with a `500`, for
  the user or for the operator (PostgreSQL only).

## 0.7.2 — 2026-12-24

Releases are signed, the CLI no longer sends the operator token over an unencrypted
connection, and misspelled settings no longer go unnoticed.

### Breaking changes

#### A misspelled setting stops the start

- **Look for:** environment variables of the service that are almost the name of a setting,
  such as `REGISTRATON_MODE` or `EMAIL_AUTH_ENABLE`.
- **Change:** correct the name. The error message names both. If the variable belongs to
  another program, set the suggested setting as well.
- **If you skip it:** the service does not start. Until now it ran with the default, for
  example with open registration although you had meant to close it.

The log message `unknown_settings_ignored` lists variables that look like settings but
are not. See [Configuration](docs/configuration.md).

#### `headlessauthctl connect` refuses `http://`

- **Look for:** `headlessauthctl connect http://…` with an address other than `localhost`.
- **Change:** use `https://`, or add `--allow-http` if you trust the network.
- **If you skip it:** the command fails before it sends anything. Before, it warned only
  after the operator token had been sent. **If you connected over `http://` with 0.7.1,
  replace `OPERATOR_TOKEN`** unless you trust that network; see
  [secret rotation](docs/secret-rotation.md).

#### Requests to unknown addresses share one metrics label

- **Look for:** dashboards or alerts that use the `route` label of
  `headless_auth_http_requests_total` and the duration metrics, or `http.route` over OTLP.
- **Change:** requests that match no route now have the value `unmatched`, not their
  address or `/*`. Requests refused early, for example by a rate limit, now have the
  pattern of their route. Unusual HTTP methods are counted as `OTHER`.
- **If you skip it:** a panel that filters by an old value stays empty.

Before, anyone could fill the memory of the service and of your metrics system by
requesting made-up addresses.

### Also new

- **The image, the SDK package and the CLI are signed** by GitHub for the release workflow.
  See [Checking where a download came from](docs/security.md#checking-where-a-download-came-from).
- **Webhooks report deleted roles and groups**, as `role.deleted` and `group.deleted`. Both
  can take roles away from many users at once, and only the audit log showed it. If you
  cache roles, refresh them all on these events. See
  [the event list](docs/architecture-and-sessions.md#signed-security-event-webhooks).
- The CLI no longer follows a redirect from `https` to `http`, which would have sent the
  operator token unencrypted.
- schema-reconciler, which updates the database schema at startup, is now 0.14.1. The
  schema itself is the same as in 0.7.1.

## 0.7.1 — 2026-12-24

The CLI is easier to install, connect and keep up to date. Nothing changes in the service or the
SDK, and apps need no changes.

- **The CLI installs with one command** on macOS and Linux. It checks the download and
  adds the CLI to your `PATH`. See [Install](docs/cli.md#install).
- **`headlessauthctl upgrade`** replaces the CLI with the latest release, or with the
  version you name. The CLI of 0.7.0 does not have this command yet: run the install
  command once instead.
- **`headlessauthctl connect https://auth.example.com`** asks for the operator token, checks
  it and remembers your service, so later commands need no settings. See
  [Connect it to your service](docs/cli.md#connect-it-to-your-service).
- **The CLI warns you when its version is not the one of your service**, and says which
  command brings them together.
- The CLI tells you, at most once a day, when there is a newer version. To find out, it
  asks github.com; `HEADLESS_AUTH_NO_UPDATE_CHECK=1` turns this off.
- The README is now a short introduction. The details moved to [docs](docs), one page per
  topic.

## 0.7.0 — 2026-12-24

Stolen passwords and account tokens do less harm, the login element speaks your language,
and the SDK and CLI can be installed.

### Breaking changes

#### Changing how you sign in ends account tokens

Setting a password, removing a passkey, turning TOTP off and replacing a verified email
now end every account token and unused code of that user. Before, someone with a stolen
account token could keep going for up to 15 minutes. Calls made with an account token
return a new one, `account_token`, that is valid just as long.

- **Look for:** settings pages that make more than one change with the same account
  token.
- **Change:** when a reply from `password/set`, `email/verify/confirm`,
  `DELETE account/credentials/:id` or `DELETE account/totp` has an `account_token`, use
  it from then on.
- **If you skip it:** the change itself works, but the next call on that page returns
  `401`, as if the sign-in had expired.

#### Some account changes need more than a password sign-in

If an account has a passkey, or a verified email while `EMAIL_AUTH_ENABLED` is on, an
account token from a password-only sign-in can no longer turn on TOTP, verify another
email, add or remove a passkey, or make new recovery codes. The answer is
`403 reauth_required`, with the sign-ins that would do in `error.methods`. Before,
someone who had stolen a password could lock the owner out for good.

- **Look for:** settings pages used after a password sign-in, above all "add a passkey"
  right after signing in with a password.
- **Change:** on `reauth_required`, show the login element with `methods` set to
  `error.methods` joined by spaces, then repeat the change with the new account token.
- **If you skip it:** these users see an error where the change used to work.

#### Recovery always removes the old passkeys and password

`revoke_existing` on `recover/options`, and `revokeExisting` in the SDK, are gone. The
browser could switch the clean-up off, so an intruder's passkey and account token
survived the owner's recovery.

- **Look for:** `revoke_existing` and `revokeExisting`.
- **Change:** remove them. To add a device and keep the others, use
  `addCredentialInline`.
- **If you skip it:** the field is ignored without an error, and recovery removes the
  passkeys and the password you meant to keep.

### Login element

- **Every text can be replaced**, for another language or your own wording:
  `element.texts = { "signin.title": "Anmelden" }`. What you leave out stays English. See
  [all texts and their keys](docs/login-element-texts.md).
- "Show" now sits above the password field instead of inside it, so a longer word can't
  cover what was typed.

### SDK, CLI and releases

- **The browser SDK can be installed**: `@headless-auth/sdk-web`, with types and no
  dependencies, for apps with a build step. Pages without one keep using
  `/v1/elements.js`. See
  [Integrating your frontend](docs/frontend.md).
- The SDK can be imported on a server, for example by Next.js, without crashing.
- `/v1/inline/config` returns the server's `version`, and the SDK exports `SDK_VERSION`.
  The login element warns in the browser console when they differ.
- **The CLI can be downloaded** for macOS, Linux and Windows from the GitHub release. See
  [Install](docs/cli.md#install).
- Every version now has a tag and a GitHub release.
- [SECURITY.md](SECURITY.md) says how to report a vulnerability privately.

### Fixes

- **SQLite: requests no longer end up in each other's transactions.** All requests share
  one connection, so a write made while another request's transaction was open was undone
  when that one failed. A failed sign-in could go unrecorded, a passkey prompt could fail
  with `invalid_request`, and a used proof-of-work could be used again. PostgreSQL was
  not affected.

## 0.6.4 — 2026-12-23

A published container image that is smaller and locked down.

### Dependencies

- Hono, the web framework, is now 4.13.28. It fixes a low-severity issue in its AWS
  Lambda adapters, which this service does not use.

### Container image

- Releases are published to `ghcr.io/epicquest-studios/headless-auth`, for x86-64 and
  ARM64. See [Run the published image](docs/deployment.md#run-the-published-image).
- The image is about 145 MB instead of 213 MB.
- **Breaking:** the image has no shell, `wget` or package manager. Look for a
  `healthcheck` that runs `wget` or `curl`, and for scripts that `docker exec` a shell.
  Remove the health check, because the image now has its own.
- **Breaking:** `server.port` in `CONFIG_FILE` now takes effect. It was silently
  ignored, so if your file names another port than 3000, the server moves to it. Check
  your port mappings and probes, or remove the line.

## 0.6.3 — 2026-12-23

A dependency upgrade. There are no breaking changes and nothing to change in your app.

### Database

- schema-reconciler, which updates the database schema at startup, is now 0.14.0. The
  schema itself is the same as in 0.6.2.

## 0.6.2 — 2026-12-22

A dependency upgrade. There are no breaking changes and nothing to change in your app.

### Database

- schema-reconciler, which updates the database schema at startup, is now 0.12.2. The
  schema itself is the same as in 0.6.1.

## 0.6.1 — 2026-12-22

A dependency upgrade. There are no breaking changes and nothing to change in your app.

### Database

- schema-reconciler, which updates the database schema at startup, is now 0.12.0. The
  schema itself is the same as in 0.6.0.

## 0.6.0 — 2026-12-22

Closes the findings of a second security review, mainly around account recovery and
imported password hashes.

### Breaking changes

#### Costly argon2id hashes are refused

One wrong password against an imported hash could keep the server busy for minutes.
argon2id now has limits: memory up to 256 MiB, memory × passes up to 768 MiB,
parallelism up to 8, and a hash of at least 16 bytes. Hashes made by headless-auth and
common presets are well inside them.

- **Look for:** users you imported with `password_hash` starting with `$argon2id$` and
  an `m=` above 262144, an unusually high `t=`, or a `p=` above 8.
- **Change:** import such users without the hash and let them reset their password. New
  imports of these hashes return `unsupported_password_hash`.
- **If you skip it:** users already imported with such a hash get
  `401 invalid_credentials` for the right password until they reset it.

#### Recovery and password reset end account tokens

Using a recovery code or resetting the password by email now ends every account token,
unused code, half-finished sign-in or passkey addition, and emailed code of that user.
Suspending does too, and they stay dead after a reactivation.

- **Look for:** a settings page that stays open while the user recovers the account or
  resets the password, and code that treats `401` from account calls as an error.
- **Change:** on `401 unauthorized`, have the user sign in again. This was already
  needed after 15 minutes.
- Account tokens issued before the upgrade stop working once. `revoke_existing: false`
  still leaves everything alone.

#### Recovery shows the email and TOTP that are left

Recovery keeps the verified email and TOTP, so someone who changed the email while they
controlled the account could use it to get back in. The response now has `email` and
`totpEnabled`.

- **Look for:** your own `/v1/inline/recover/verify` or `recoverInline` screen.
- **Change:** show both and ask whether they are the user's. If not, have them verify
  their own address, and turn TOTP off with one of the new recovery codes. The login
  element shows them for you.
- **If you skip it:** nothing fails, but the owner may not notice that somebody else can
  still sign in.

#### Changing the email needs the second factor

With TOTP on, `/v1/inline/email/verify/start` and `/confirm` answer
`403 reauth_required` to an account token from a sign-in without TOTP, like the other
sensitive account changes. Calls with your client credentials are not affected.

- **Look for:** settings pages that call these endpoints with an account token.
- **Change:** on `403 reauth_required`, have the user sign in again with TOTP or a
  passkey, then repeat the call.

#### Webhook URLs with a username or password stop the start-up

`https://user:pass@host/…` in `EVENT_WEBHOOK_URL` or `EMAIL_WEBHOOK_URL` never worked:
every delivery failed. The server now refuses to start instead.

- **Change:** remove the credentials and check the request signature in the receiver.

### Added

- Two security notices: `totp_enabled` and `recovery_codes_rotated`. If you use
  `EMAIL_PROVIDER=webhook`, your receiver gets these two new `kind` values.

### Fixed

- Common passwords with accents, such as `contraseña2024`, are refused like the same
  password without them.
- The login element stops passkey autofill when a form is submitted, so two sign-ins
  cannot both finish.
- An account change or sign-in that was already running when the user was suspended,
  recovered or reset the password could still finish afterwards. It is now refused with
  the usual `401`, or `404` for your backend.

## 0.5.0 — 2026-12-22

Closes the remaining findings of a security review: account lockouts, weak
passwords, revealing sign-up answers, silent account changes and lost webhooks.

### Breaking changes

#### Sign-up no longer reports a taken email

`POST /v1/inline/password/register` and `POST /v1/inline/email/verify/start`
answer the same for a taken address as for a free one. The address is not
attached, no code is sent, and its owner is told by email.

- **Look for:** `email_taken`, a `409` from `email/verify/start`, and messages
  such as "email confirmed" or "email available" after sign-up.
- **Change:** remove the `email_taken` handling. After sign-up, say that a code is
  on its way and to check the inbox. Treat an email as the user's only once it is
  verified.
- **If you skip it:** nothing fails, but people may be told that an address is
  theirs when it is not.
- `409 username_taken` is unchanged. `POST /v1/users` and `/v1/users/import`
  (operator only) still report `email_taken`.
- Without `EMAIL_AUTH_ENABLED`, the email given at sign-up is ignored: ask for a
  username.

#### Easy-to-guess passwords are refused

A new password made only of common words, keyboard runs, repeats or the account's
own details gets `400 password_too_common`. Existing and imported passwords keep
working.

- **Look for:** `password_too_weak`, in every form that sets a password: sign-up,
  reset, change, and operator tools.
- **Change:** handle `password_too_common` next to it. Replace test and seed
  passwords such as `password1234`.
- **Optional:** set `PASSWORD_BLOCKLIST_FILE` to refuse more passwords, one per line.

#### Recovery removes the old password too

Using a recovery code now removes the password together with the old passkeys.

- **Look for:** your `/v1/inline/recover/verify` or `recoverInline` handling.
- **Change:** when the response has `passwordRemoved: true`, offer to set a new
  password. Send `revoke_existing: false` to keep the passkeys and the password.
- **If you skip it:** people try their old password after recovery and get
  `401 invalid_credentials`.

#### Webhooks can repeat, and there are more of them

Events are queued in the database and retried for 72 hours, instead of being sent
once and lost on failure. Only relevant when `EVENT_WEBHOOK_URL` is set.

- **Look for:** the handler that checks `X-Headless-Auth-Signature`.
- **Change:**
  - Store each event `id` and skip those you have already handled.
  - Don't rely on arrival order; compare `occurredAt`.
  - Allow `sub` to be `null`, as it is for `group.role.assigned` and
    `group.role.revoked`.
  - Answer `2xx` to event types you don't use. Newly sent: `credential.enrolled`,
    `credential.added`, `credentials.purged_on_recovery`, `user.role.assigned`,
    `user.group.assigned`, `group.role.assigned`, `group.role.revoked`.
  - Answer within 5 seconds. Anything but `2xx` is sent again.
- **If you skip it:** an event may be processed twice, or a handler may crash on
  `null` and receive the same event for three days.
- `token.exchanged` was listed as a webhook but never sent. It is in the audit log
  only.

#### Account changes email the owner

A verified address now gets a notice when its email, password or passkeys change,
when TOTP is turned off, or when a recovery code is used. There is no off switch.

- **Look for:** `EMAIL_PROVIDER=webhook` and the service that receives those mails.
- **Change:** accept messages without `code`, and the new `kind` values
  `email_changed`, `password_changed`, `passkey_added`, `passkey_removed`,
  `account_recovered`, `totp_disabled` and `address_in_use`.
- **Optional:** reword them in `EMAIL_TEMPLATES_FILE`.
- In code that uses `@headless-auth/email`: `renderCodeEmail` is now `renderEmail`,
  `CodeEmailInput` is now `EmailContent`, and `code` is optional.

#### A mismatched `RP_ID` stops startup

This applies only with `RP_ID_MODE=configured`. The default, `origin`, is not
affected.

- **Look for:** `RP_ID` (`auth.rpId` in a `CONFIG_FILE`) and `ALLOWED_ORIGINS`.
- **Change:** `RP_ID` must be the host, or a parent domain, of every allowed origin:
  `example.com` for `https://app.example.com`, not `auth.example.com`. The
  Kubernetes example had this mistake; check it if you copied from it.

### Added

- Failed passwords, TOTP codes and recovery codes are in the audit log as
  `password.login_failed`, `totp.verify_failed` and `recovery_code.verify_failed`.
- Password sign-in, sign-up and reset return a `device_token`. Send it with the next
  password sign-in, and wrong guesses against the account from elsewhere cannot lock
  that device out. The limit per IP still applies, so people who share an IP address can
  still block each other. The SDK and login element do this for you.
- `TOKEN_RATE_LIMIT_PER_MINUTE` sets the `/v1/token` limit per IP. The default is
  3000; it was fixed at 300.
- Metrics for the webhook queue: `headless_auth_webhook_outbox_pending`,
  `headless_auth_webhook_outbox_oldest_age_seconds` and
  `headless_auth_event_webhook_submissions_total`.

### Fixed

- Junk requests can no longer block someone else's password reset.
- Rate limits count an IPv6 /64 as one address.
- CI runs the PostgreSQL tests.

### Database

A `webhook_outbox` table is created at startup. There is nothing to run by hand.

## 0.4.0 — 2026-12-22

Users can be suspended, created and imported, the login element covers every
sign-in method, and two serious bugs are fixed.

### Security fixes

- **Email hijack.** The emailed code alone could confirm an address, so someone who
  registered with your address could have it verified on their own account.
  Verification now needs proof of the account.
- **Deleted accounts.** The cleanup job deleted users older than 24 hours who had a
  verified email but no passkey or password. They are now kept. Accounts already
  deleted can only come back from a backup, and those deletions left no audit event.

### Breaking changes

#### An account token replaces the `id_token` for account changes

`/v1/inline/account/*`, `/v1/inline/credentials/add/options`,
`/v1/inline/password/set` and `/v1/inline/email/verify/*` no longer accept an
`id_token`.

- **Look for:** `id_token` sent as `Authorization: Bearer`, `idToken:` passed to SDK
  functions, and `--id-token` or `HEADLESS_AUTH_ID_TOKEN` in scripts.
- **Change:**
  - When the user opens their settings, have your backend add `scope: "account"` to
    its `/v1/token` call, and use the `account_token` it returns.
  - SDK: pass `accountToken` instead of `idToken`.
  - CLI: use `--account-token` or `HEADLESS_AUTH_ACCOUNT_TOKEN`.
- The token works until 15 minutes after the sign-in and can delete the account.
  Keep it in memory and don't ask for it on ordinary sign-ins.

#### Email verification needs proof of the account

Starting and confirming a verification returns `401` without an account token, or
your client credentials plus the user's `sub`. The anonymous resend is gone.

- **Look for:** browser calls to `/v1/inline/email/verify/start` and `/confirm`.
- **Change:** have the page behind the emailed link send the code to your backend,
  which confirms it with the client credentials. Take `sub` from your own session,
  never from the request, or the hijack above becomes possible again.

#### `assertion` is gone from the `/v1/token` response

- **Look for:** `.assertion` where your backend reads the token response.
- **Change:** read `id_token`; it held the same value. The WebAuthn `assertion` in
  passkey requests is unrelated and unchanged.

#### Request bodies accept snake_case only

- **Look for:** these names in JSON sent to headless-auth: `clientId`,
  `clientSecret`, `redirectUri`, `codeChallenge`, `recoveryCode`, `inviteToken`,
  `totpToken`, `deviceName`, `revokeExisting`, `actionContext`,
  `authorizationDetails`, `expiresInSeconds`.
- **Change:** use `client_id`, `client_secret`, `redirect_uri` and so on;
  `authorizationDetails` becomes `action_context`. SDK options stay camelCase.

#### The login element shows every enabled method

`<headless-auth-login>` reads `GET /v1/inline/config` and shows each sign-in method
the server has enabled, not only passkeys. Its `start()` method is gone.

- **Look for:** `.start()` calls, and pages that have their own password or email
  form next to the element.
- **Change:** let people use the element's own buttons, or call `signInInline`. Set
  `methods="passkey"` to keep showing passkeys only.
- **If you skip it:** a page with its own form shows two.

### Added

- Suspend and reactivate users: `POST /v1/users/:sub/suspend` and `/reactivate`, with
  matching `headlessauthctl` commands. End your own sessions on `user.suspended`.
- Create and import users with bcrypt or argon2id password hashes: `POST /v1/users`,
  `POST /v1/users/import`, `headlessauthctl users create` and `users import`. Until an
  imported bcrypt user first signs in, slower wrong-password replies can reveal that
  the account exists.
- SDK functions for password, email code and TOTP sign-in, sign-up and reset.
- Readable passkey names from `account_name` (`accountName` in the SDK). The name is
  never stored on the server.
- Passkey autofill in username and email fields: `autofillSignInInline`, built into
  the login element.
- Settings from a YAML file with `CONFIG_FILE`, including OpenTelemetry.
