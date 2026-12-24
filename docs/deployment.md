# Deployment

How to run headless-auth with Docker, on one server or several.

## Run the published image

Each release is published for x86-64 and ARM64 to `ghcr.io/epicquest-studios/headless-auth`, under its version number and as `latest`. Pin a version in production, so an upgrade happens only when you choose it. Images are signed; see [how to check one](security.md#checking-where-a-download-came-from).

**1. Write `config.yaml`** with your settings. [config.example.yaml](../infra/kubernetes/config.example.yaml) lists every key.

```yaml
auth:
  rpId: example.com            # the domain passkeys belong to
  rpIdMode: configured
  rpName: Acme
  apiOrigin: https://auth.example.com
  allowedOrigins:
    - https://app.example.com
```

**2. Write `secrets.env`.** Secrets are only read from environment variables; startup refuses them in `config.yaml`. Keep this file out of git, and generate each value with `openssl rand -hex 32`.

```bash
CLIENT_SECRET=
OPERATOR_TOKEN=
APP_SUB_PEPPER=
JWKS_ENCRYPTION_KEY=
```

Some features need more: `DATABASE_URL` (PostgreSQL), `TOTP_ENCRYPTION_KEY` (TOTP), `EMAIL_QUEUE_ENCRYPTION_KEY` (email), `EMAIL_SMTP_PASSWORD`, `EMAIL_WEBHOOK_SECRET` and `EVENT_WEBHOOK_SECRET`. Read [secret rotation](secret-rotation.md) before you change `APP_SUB_PEPPER` or `JWKS_ENCRYPTION_KEY`.

**3. Run it**, behind a proxy that serves HTTPS:

```bash
docker run -d --name headless-auth -p 3000:3000 \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -v headless-auth-data:/data \
  -v "$PWD/config.yaml:/etc/headless-auth/config.yaml:ro" \
  -e CONFIG_FILE=/etc/headless-auth/config.yaml \
  --env-file secrets.env \
  ghcr.io/epicquest-studios/headless-auth:0.7.2
```

- **Data:** without `DATABASE_URL`, everything is in SQLite in `/data`. Keep and back up that volume. See [SQLite or PostgreSQL](#sqlite-or-postgresql).
- **Port:** 3000, or `server.port` from your file.
- **Health:** the image checks itself. On Kubernetes, use `/healthz` and `/readyz`.
- **Upgrading:** read the [release notes](../CHANGELOG.md), then start the new version with the same settings and data. The database schema is updated at startup.
- **Locked down:** it runs as user `10001` and contains only the server and the libraries it needs, with no shell or package manager, so `docker exec ... sh` does not work. Use `docker logs`.

## SQLite or PostgreSQL

SQLite needs no set-up and is fine for one instance with light traffic. It handles one transaction at a time: while one is being written, every other request that needs the database waits. A slow disk, or a network drive under `/data`, therefore slows down all sign-ins at once. Checking a password takes the most computing time, but it happens outside the database and does not hold up the others.

Use PostgreSQL if many people sign in at the same time, or to run more than one instance. There is no built-in way to move the data from one to the other, so decide before you go live.

## Five-minute Docker Compose quickstart (SQLite, single node)

```bash
docker compose -f infra/docker/docker-compose.yml up --build
```

The API is now at <http://localhost:3000>. Useful checks:

```bash
curl http://localhost:3000/healthz
curl http://localhost:3000/.well-known/openid-configuration
curl http://localhost:3000/.well-known/jwks.json
```

SQLite lives in the `headless_auth_data` volume at `/data/headless-auth.db`. The default compose file uses development credentials so it starts locally; **never use those values in production** — production startup rejects them.

## Multi-pod PostgreSQL example

The default Compose file is intentionally single-node and zero-config. To exercise two stateless API replicas sharing PostgreSQL behind a local ingress:

```bash
docker compose -f infra/docker/docker-compose.multipod.yml up --build
```

The ingress is at <http://localhost:9080>. Both replicas use the same `DATABASE_URL`, converge on one active JWKS signing key, share fixed-window rate-limit counters, and use PostgreSQL advisory locks so schema convergence and janitor cleanup are safe during simultaneous pod starts. This example uses development credentials and is not a production secret model.

## Kubernetes example

[infra/kubernetes](../infra/kubernetes) contains a Kustomize-based development example mirroring the multi-pod Compose topology: one PostgreSQL 18 StatefulSet, two stateless API replicas, readiness/liveness probes, and a ClusterIP service. PostgreSQL is used because embedded SQLite is a single-node backend rather than a shared multi-replica database. See [infra/kubernetes/README.md](../infra/kubernetes/README.md) for local-cluster commands, image loading, port-forwarding, and the production caveats around ingress, TLS, secrets, and highly available PostgreSQL.
