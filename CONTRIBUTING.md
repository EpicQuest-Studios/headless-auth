# Contributing

How to work on headless-auth itself, and how to release it.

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

## Releasing a new version

Bump the version, give its section in [CHANGELOG.md](CHANGELOG.md) a date, push `main`, then run **Actions → Release → Run workflow** on GitHub with that version. It publishes, in this order:

1. the container image, only if [smoke-test.sh](infra/docker/smoke-test.sh) and a vulnerability scan pass,
2. the SDK package, on the `gh-pages` branch,
3. the tag `v<version>` and a GitHub release with the release notes and the CLI.

Each of the three is [signed](docs/security.md#checking-where-a-download-came-from) for this workflow, without a key anyone has to keep.

A published version is never overwritten. If a job fails, fix the cause and choose **Re-run failed jobs**, not a new run.

After the first release, make two settings once: set the container package to public in its package settings, and choose the `gh-pages` branch under **Settings → Pages**.
