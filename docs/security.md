# Security

What to check before production, and protection against abuse.

## Security notes

Found a vulnerability? [Report it privately](../SECURITY.md).

- Change `CLIENT_SECRET`, `OPERATOR_TOKEN`, `APP_SUB_PEPPER`, and `JWKS_ENCRYPTION_KEY` before production. Startup validation rejects development defaults in production.
- The RP `CLIENT_ID`/`CLIENT_SECRET` pair and `OPERATOR_TOKEN` are deliberately separate credentials: the RP pair authorizes `POST /v1/token` and the `/v1/inline/*` on-behalf-of endpoints, while the operator surface (`/v1/users`, `/v1/roles`, `/v1/groups`, `/v1/invites`, `/v1/webhooks`, `/v1/audit`, `/v1/stats`, `/metrics`) only accepts `Authorization: Bearer $OPERATOR_TOKEN`.
- `ALLOWED_ORIGINS` is exact-origin matching. Browser `Origin` must match the `redirect_uri` origin.
- PKCE S256 is mandatory; authorization codes are single-use and expire quickly.
- Inline ceremony completion requires the opaque `bindToken` returned by the options call.
- Rotate `APP_SUB_PEPPER` only with a migration plan: it changes pairwise subjects. Changing `JWKS_ENCRYPTION_KEY` makes the stored private JWKS key undecryptable; rotating it requires regenerating the signing keypair. [docs/secret-rotation.md](secret-rotation.md) has the step-by-step procedures.
- The service is single-tenant by design. Use one deployment per relying-party application: SQLite for a single pod, PostgreSQL when scaling horizontally across multiple pods.
- Stateless API keys (`typ: "api_key+jwt"`) are bearer JWTs with no sender-constraining (no DPoP or mTLS `cnf` binding). Keep `API_KEY_AUDIENCES` distinct from `CLIENT_ID`, enforce `typ`/`aud`/`nbf`/`exp` at the verifying API, use least-privilege `roles`/`groups` defaults, and subscribe to `api_key.revoked` webhooks or poll `GET /v1/api-keys/revoked`.

## What the audit log can prove

Every entry is signed with a key derived from `JWKS_ENCRYPTION_KEY` and chained to the
previous entry (`chain_seq`, `prev_mac`). `GET /v1/audit` checks each entry's signature
and reports it as `integrity`, while `GET /v1/audit/verify` walks the chain from genesis
(or the janitor's `pruned_through_seq`) to the tail to detect **tampering, mid-log
deletions, reordering, and head/tail truncation**:

| `integrity` | Meaning |
| --- | --- |
| `valid` | Unchanged since it was written |
| `invalid` | Changed in the database afterwards. Entries from before 0.7.3 also show this once you have replaced `JWKS_ENCRYPTION_KEY` |
| `other_key` | Signed with another key, so it can't be checked. Normal for entries older than your last change of `JWKS_ENCRYPTION_KEY`; on a newer one, treat it as tampering |
| `unauthenticated` | Not signed. The service signs every entry, so treat it as tampering |

**Deleted entries are not detected**, because entries are signed one by one. If someone with access to the database is among the people you guard against, copy the log somewhere they can't reach: read `GET /v1/audit` regularly with `from` set to your last run, and store what you get. This also keeps entries for longer than the 90 days here.

## Checking where a download came from

GitHub signs everything a release publishes: the container image, the SDK package, and the CLI with its install script. The signature proves that a file was built by this repository's release workflow and not changed since. Releases older than the signing are not signed; the [release notes](../CHANGELOG.md) say when it began.

To check, install the [GitHub CLI](https://cli.github.com) and sign in with `gh auth login`. Replace `<version>`, and expect "Verification succeeded".

The container image:

```bash
gh attestation verify oci://ghcr.io/epicquest-studios/headless-auth:<version> \
  --repo EpicQuest-Studios/headless-auth \
  --signer-workflow EpicQuest-Studios/headless-auth/.github/workflows/release.yml
```

The SDK package, in your app's folder, where `.npmrc` is:

```bash
npm pack @headless-auth/sdk-web@<version>
gh attestation verify headless-auth-sdk-web-<version>.tgz \
  --repo EpicQuest-Studios/headless-auth \
  --signer-workflow EpicQuest-Studios/headless-auth/.github/workflows/release.yml
```

A file from the [releases page](https://github.com/EpicQuest-Studios/headless-auth/releases), such as `install.sh`, a CLI archive or `SHA256SUMS`: use the second command with that file's name.

The install script and `headlessauthctl upgrade` compare checksums, which finds a damaged download. They do not check the signature. Apple and Microsoft have not signed the CLI either.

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
