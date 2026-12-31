# The command-line tool, `headlessauthctl`

`headlessauthctl` lets an administrator manage a running headless-auth service: users,
roles, groups, invites and the audit log. It is optional. It runs on your own computer or
in a CI job, talks only to the service's HTTP API, and is not part of the container image.

## Install

On macOS and Linux:

```bash
curl -fsSL https://github.com/EpicQuest-Studios/headless-auth/releases/latest/download/install.sh | sh
```

It picks the download for your computer, checks its checksum, and installs it to
`~/.local/bin` without `sudo`. If that folder is not on your `PATH`, it adds it to the file
your shell reads at startup; open a new terminal afterwards. To see first what it does, open
[install.sh](../apps/cli/install.sh).

Optional settings, written before `sh`, for example `… | HEADLESS_AUTH_CLI_VERSION=0.8.0 sh`:

| Variable | Effect |
| --- | --- |
| `HEADLESS_AUTH_CLI_VERSION` | Install this version instead of the latest |
| `HEADLESS_AUTH_CLI_DIR` | Install into this folder |
| `HEADLESS_AUTH_CLI_KEEP_PATH=1` | Leave your shell's files alone |

**On Windows**, download the `.zip` for your computer from the
[latest release](https://github.com/EpicQuest-Studios/headless-auth/releases/latest), unpack
`headlessauthctl.exe` into a folder of your choice, and add that folder to your `PATH`.
`headlessauthctl upgrade` works there too.

**By hand:** every release has the files for macOS, Linux and Windows, on x86-64 (`amd64`)
and ARM64, with their checksums in `SHA256SUMS`. The Mac version is not signed by Apple, so
macOS refuses to start a copy downloaded with a browser until you run
`xattr -d com.apple.quarantine headlessauthctl`. The install script does not have this
problem.

The files are signed; see [how to check one](security.md#checking-where-a-download-came-from).

**From source:** `pnpm -F @headless-auth/cli build` writes `apps/cli/dist/headlessauthctl`.

To uninstall, delete `~/.local/bin/headlessauthctl`.

## Upgrade

```bash
headlessauthctl upgrade
```

This downloads the latest release, checks its checksum and replaces the program. If anything
is wrong with the download, the old version stays.

**Keep it at the version of your service.** Versions before 1.0 can change the API. When the
two differ, the tool warns you after each command and in the full-screen interface, and says
what to run. Upgrade the service first, or name the version you need, newer or older:
`headlessauthctl upgrade 0.8.0`. In scripts only `headlessauthctl status` warns.

At most once a day, the tool looks on github.com for a newer version and tells you about it
after your command's output. It sends nothing about you or your service. It does not look in
scripts, in CI or with `--json`; to turn it off everywhere, set
`HEADLESS_AUTH_NO_UPDATE_CHECK=1`.

## Connect it to your service

```bash
headlessauthctl connect https://auth.example.com
```

It asks for the operator token without showing it, checks that the service accepts it, and
remembers both. Every later command uses this service.

**The address has to start with `https`**, except on your own computer (`localhost`). Over
plain `http`, others on the network could read the token, so every command stops before it
sends anything. If you trust the network, for example inside a VPN, add `--allow-http`.
`connect` and `config init` remember that for the address you give them. With `--url` or
`HEADLESS_AUTH_URL`, add it to each command.

**Where the token is kept:** in `~/.config/headlessauthctl/config.json`, which only you can
read. It is not encrypted and gives full control over all accounts. To keep it out of that
file, for example because a password manager fills it in, set it in an environment variable
before you connect: `HEADLESS_AUTH_OPERATOR_TOKEN`, or any other with
`--operator-token-env NAME`. Then only the name of the variable is saved, and it has to be
set whenever you use the tool.

**Several services:** connect to each once; the last one is active. Each is saved under its
address, or under the name you give:

```bash
headlessauthctl connect https://auth.staging.example.com --name staging
headlessauthctl config list                # the active one is marked with *
headlessauthctl config use staging         # switch
headlessauthctl --profile staging status   # or for a single command
```

**In CI**, skip `connect` and set `HEADLESS_AUTH_URL` and `HEADLESS_AUTH_OPERATOR_TOKEN`.
They go before what is saved.

### All settings

Profiles live at `$XDG_CONFIG_HOME/headlessauthctl/config.json` (fallback `~/.config/headlessauthctl/config.json`) and are written atomically with `0600` permissions. A profile contains `url`, `clientId`, normally `clientSecretEnv` rather than plaintext secret material, optional explicit local-development `clientSecret`, the same `operatorTokenEnv`/`operatorToken` pair for the operator bearer token, `theme`, `defaultLimit`, and `allowHttp` if you used `--allow-http`:

```bash
headlessauthctl config init --name local --url http://localhost:3000 --client-id default --client-secret-env HEADLESS_AUTH_CLIENT_SECRET --operator-token-env HEADLESS_AUTH_OPERATOR_TOKEN
export HEADLESS_AUTH_CLIENT_SECRET="$CLIENT_SECRET"
export HEADLESS_AUTH_OPERATOR_TOKEN="$OPERATOR_TOKEN"

headlessauthctl config list
headlessauthctl config show
headlessauthctl config use local
headlessauthctl config set profile.local.defaultLimit 100
```

Effective configuration precedence is **CLI flags** (`--profile`, `--url`, `--allow-http`, `--client-id`, `--client-secret`, `--operator-token`) > **environment** (`HEADLESS_AUTH_*`, plus generic `CLIENT_ID`/`CLIENT_SECRET`/`OPERATOR_TOKEN` fallbacks) > **active profile** > **defaults** (`http://localhost:3000`, dark theme, limit 50). The operator token is sent as `Authorization: Bearer` on every management endpoint while the RP client credentials stay on the `/v1/inline/*` surface (`users set-password`); secrets are never printed in CLI output, TUI screens, or error messages, and config display shows only `env:NAME` or `stored:••••`.

## The full-screen interface

Running `headlessauthctl` with no arguments in a terminal opens the full-screen TUI; `headlessauthctl tui` is the explicit alias. In a pipe or other non-TTY, no-argument invocation prints help for automation.

TUI views:

1. **Tenant Overview** — `/healthz`, `/readyz`, `/v1/stats`, OIDC discovery, public JWKS, and Prometheus reachability.
2. **Users** — keyset-pagination, `/` query filter, `s`/`o` sort/order, and an Enter inspector for passkeys, effective/direct roles, groups, password setup, credential revocation, and confirmed GDPR erasure.
3. **Roles** — list, create, and confirmed delete.
4. **Groups** — list, create, confirmed delete, and attach/detach group roles.
5. **Invites** — status filter, mint invites, copy the once-shown `pki_…` token, and confirmed revoke.
6. **Audit Log** — exact action/actor/target filters, pagination, ordering, and event detail.

Shared keys: `1`-`6`/`tab` switch views, `j`/`k` or arrows move, `n`/`b` walk keyset pages, `r` refresh, `p` switch profile, `?` help, and `q`/`ctrl+c` quit. Destructive actions always use a confirmation modal.

## Commands for scripts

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

# Webhook events your receiver did not accept within 72 hours
headlessauthctl webhooks failed
headlessauthctl webhooks resend EVENT_ID
headlessauthctl webhooks resend --all

# Invites and audit
headlessauthctl invites create --label "launch cohort" --expires-in 86400
headlessauthctl invites list --status active --order asc
headlessauthctl invites revoke INVITE_ID
headlessauthctl audit list --action role.created --actor operator --target role:admin --from 1700000000000 --to 1700001000000 --order desc
headlessauthctl audit verify --anchor-seq 120 --anchor-mac <64-hex-mac> --strict

# Stateless API keys and service accounts (when API_KEYS_ENABLED=true)
headlessauthctl users create --kind service --username billing-worker
headlessauthctl users list --kind service
headlessauthctl api-keys create billing-worker --audience my-api:inference --roles reader --groups tenant-acme --scopes inference:chat --ext '{"tenant":"acme"}'
headlessauthctl api-keys list --origin self_service --expiring-within 604800
headlessauthctl api-keys get KEY_ID
headlessauthctl api-keys rotate KEY_ID --revoke-old
headlessauthctl api-keys revoke KEY_ID
headlessauthctl api-keys revoke-user billing-worker
headlessauthctl api-keys revoked --since 1700000000000
headlessauthctl jwks retire OLD_KID --force
```

**What can't be undone needs a yes.** `users erase`, `users revoke-credential`, `users reset-totp`, `api-keys revoke`, `api-keys revoke-user`, `account delete`, `account revoke`, `roles delete`, `groups delete`, `invites revoke` and `jwks retire` name what they are about to delete, and on which service, and wait for `y`. In a script there is nobody to ask, so add `--yes`. Without it they change nothing and end with exit code 2.

User arguments may be a pairwise sub, username, or verified email (`users get` and `users verify-email --sub` take the literal pairwise sub). The Go client covers the complete operator/RP-management surface: health, readiness, OIDC discovery, public JWKS, Prometheus metrics, stats, paginated users, user resolution and per-sub descriptors, credential list/revoke, RP-authenticated password set and email verification start, GDPR erasure, all role/group/user assignment endpoints, invites, audit search, and the `/v1/inline/account/*` self-service endpoints via `account` (bearer account token).
