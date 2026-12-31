# headless-auth

headless-auth is a sign-in and service-identity service that you host yourself. It gives
your web app passkeys and, if you turn them on, passwords, emailed codes and TOTP — and
gives API-only services [stateless ES256 API keys and service accounts](docs/api-keys.md).
Your users sign in on your own pages: there are no redirects to another site.

It is one container for one application, open source under [Apache-2.0](LICENSE). It stores
its data in SQLite, or in PostgreSQL when you run several instances, and needs nothing else.

| Part | What it is for | Where it runs |
| --- | --- | --- |
| **Service** | Signs users in and stores accounts, roles and groups | Your server, from the container image |
| **SDK** | The login form `<headless-auth-login>`, and functions for your own forms | Your web app |
| **CLI** `headlessauthctl` | Managing users, roles and invites from a terminal; optional | An administrator's computer |

**How it fits together:** the login form in your page talks to the service and gets a
one-time code. Your backend exchanges that code for a signed `id_token` that says who the
user is, and then keeps its own session. It is not an OpenID Connect provider, so ready-made
"log in with OIDC" clients [do not work with it](docs/architecture-and-sessions.md#protocol-positioning).

## Run the service

**1. Write `config.yaml`:**

```yaml
auth:
  rpId: example.com            # the domain passkeys belong to
  rpIdMode: configured
  rpName: Acme
  apiOrigin: https://auth.example.com
  allowedOrigins:
    - https://app.example.com
```

**2. Create the secrets, once:**

```bash
for name in CLIENT_SECRET OPERATOR_TOKEN APP_SUB_PEPPER JWKS_ENCRYPTION_KEY; do
  echo "$name=$(openssl rand -hex 32)"
done > secrets.env
```

Keep `secrets.env` safe and out of git. With new values, users get new IDs and the service
can no longer read its signing key.

**3. Start it**, behind a proxy that serves HTTPS:

```bash
docker run -d --name headless-auth -p 3000:3000 \
  -v headless-auth-data:/data \
  -v "$PWD/config.yaml:/etc/headless-auth/config.yaml:ro" \
  -e CONFIG_FILE=/etc/headless-auth/config.yaml \
  --env-file secrets.env \
  ghcr.io/epicquest-studios/headless-auth:0.8.0
```

Check it with `curl http://localhost:3000/readyz`. All your data is in the
`headless-auth-data` volume, so back it up. [Deployment](docs/deployment.md) covers stricter
container settings, PostgreSQL and Kubernetes, and [Configuration](docs/configuration.md)
lists every setting.

## Add sign-in to your app

Put the login form in your page:

```html
<script type="module" src="https://auth.example.com/v1/elements.js"></script>
<headless-auth-login
  api-url="https://auth.example.com"
  client-id="default"
  redirect-uri="https://app.example.com/callback">
</headless-auth-login>
```

Apps with a build step can [install the SDK as a package](docs/frontend.md) instead. Then
[exchange the code in your backend](docs/backend.md); there are
[examples](examples/backends/README.md) in Node.js, Go, Java and Python.

## Manage it from a terminal

Install the CLI on your own computer, on macOS or Linux
([Windows and other ways](docs/cli.md#install)):

```bash
curl -fsSL https://github.com/EpicQuest-Studios/headless-auth/releases/latest/download/install.sh | sh
```

Connect it to your service, once. It asks for the operator token from `secrets.env` and
remembers both:

```bash
headlessauthctl connect https://auth.example.com
```

```bash
headlessauthctl                            # full-screen interface
headlessauthctl users list                 # or single commands, also for scripts
headlessauthctl users suspend alice
headlessauthctl invites create
headlessauthctl upgrade                    # it tells you when you need to
```

The operator token gives full control over all accounts, so only administrators should have
it. [The command-line tool](docs/cli.md) lists every command and explains how to use it with
several services.

## Documentation

| | |
| --- | --- |
| [Deployment](docs/deployment.md) | Docker, PostgreSQL, Kubernetes, upgrading |
| [Configuration](docs/configuration.md) | Every setting, and sending email |
| [Frontend](docs/frontend.md) | The SDK, the login element, your own forms, Content-Security-Policy |
| [Login element texts](docs/login-element-texts.md) | Translating or rewording the login form |
| [Backend](docs/backend.md) | Exchanging the code, verifying the token, all endpoints |
| [Users and access](docs/users-and-access.md) | Passwords and email, invites, roles and groups, erasure |
| [API keys](docs/api-keys.md) | Stateless ES256 API keys and service accounts for API-only services |
| [Account management](docs/account-management.md) | Settings pages: passkeys, passwords, email, TOTP, recovery, importing users |
| [Sessions and webhooks](docs/architecture-and-sessions.md) | What your app is responsible for, and reacting to changes |
| [Command-line tool](docs/cli.md) | Installing, upgrading and using `headlessauthctl` |
| [Security](docs/security.md) | Checks before production, protection against abuse |
| [Secret rotation](docs/secret-rotation.md) | Changing keys and tokens safely |
| [API contract](openapi/openapi.yaml) | OpenAPI description of every endpoint |
| [Release notes](CHANGELOG.md) | What changed, and what to change in your app when upgrading |

Found a vulnerability? [Report it privately](SECURITY.md). Want to work on headless-auth
itself? See [CONTRIBUTING.md](CONTRIBUTING.md).
