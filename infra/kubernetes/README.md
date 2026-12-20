# Kubernetes example

This directory contains a self-contained **development/example** Kubernetes deployment mirroring `../docker/docker-compose.multipod.yml`:

- one single-instance PostgreSQL 18 StatefulSet backed by a persistent volume claim;
- two stateless headless-auth API replicas sharing that PostgreSQL database with a `PodDisruptionBudget` (`minAvailable: 1`);
- a ClusterIP Service for the API;
- `NetworkPolicy` isolation (limiting PostgreSQL `:5432` ingress strictly to `headless-auth-api` pods and denying outbound database egress) and `restricted` Pod Security Standards enforcement on the `headless-auth` namespace; and
- an optional, intentionally unreferenced HTTPS ingress template.

It is not a production chart. In particular, it does not provide highly available PostgreSQL, backups, TLS, DNS, or external secret management.

## Why PostgreSQL?

SQLite is the zero-config embedded default for one headless-auth node. It is not a shared multi-writer database, so do not run multiple SQLite API replicas against one volume. This example uses PostgreSQL because Kubernetes deployments are normally horizontally scaled and restarted independently. headless-auth coordinates schema bootstrap, JWKS initialization, janitor cleanup, and shared rate-limit counters across those replicas through PostgreSQL.

## Quick start with a local cluster

Prerequisites: `docker`, `kubectl`, and a local cluster such as kind, minikube, k3d, or Docker Desktop Kubernetes.

Build the image from the repository root:

```bash
docker build -f infra/docker/Dockerfile -t headless-auth:local .
```

Load it into your local cluster if needed:

```bash
# kind
kind load docker-image headless-auth:local

# or minikube
minikube image load headless-auth:local
```

If you use a remote cluster, push the image to your registry instead and update `image:` in `api-deployment.yaml`.

Apply the manifests with Kustomize:

```bash
kubectl apply -k infra/kubernetes
kubectl -n headless-auth rollout status statefulset/postgres
kubectl -n headless-auth rollout status deployment/headless-auth-api
```

Expose the API locally with port-forwarding:

```bash
kubectl -n headless-auth port-forward svc/headless-auth-api 3000:80
```

Then verify it from another terminal:

```bash
curl http://localhost:3000/healthz
curl http://localhost:3000/readyz
curl http://localhost:3000/.well-known/openid-configuration
```

Remove the example when finished:

```bash
kubectl delete namespace headless-auth
```

Deleting the namespace also deletes the example PostgreSQL persistent volume claims. Whether the backing volumes are removed depends on the storage class reclaim policy.

## Configuration notes

- `api-configmap.yaml` uses `API_ORIGIN=http://localhost:3000` and localhost `ALLOWED_ORIGINS` because the quickstart uses port-forwarding. When exposing the API through ingress, update these values to the public API and relying-party origins.
- **Optional YAML config file:** Instead of flat ConfigMap env vars, you can keep non-secret settings in a single YAML file (see [config.example.yaml](config.example.yaml), e.g. `_deployment/vars/prd.yaml` in your deployment repo), mount it into the pods, and set `CONFIG_FILE=/etc/headless-auth/config.yaml`. Environment variables still take precedence, and secret keys (`DATABASE_URL`, `CLIENT_SECRET`, `OPERATOR_TOKEN`, encryption keys, SMTP/webhook secrets) are explicitly rejected inside the YAML file so secrets stay in CI/CD-delivered Kubernetes `Secret`s.
- `CLIENT_IP_HEADER` is unset by default, which matches the direct port-forward quickstart: only the connection peer address is trusted. Set it to the single header your ingress/controller overwrites (for example `x-real-ip` for ingress-nginx or `cf-connecting-ip` behind Cloudflare); every other client-supplied forwarded header is always ignored.
- `ingress.yaml` is an editable template only; ingress classes and DNS are cluster-specific, so `kustomization.yaml` deliberately does not reference it.
- The committed secret manifests use the same public development values as the Docker Compose examples. `NODE_ENV=production` rejects them. Use your cluster's secret-management mechanism for real credentials.
- `OPERATOR_TOKEN` (in `api-secret.yaml`) is the bearer credential for the admin/management API (`/v1/users`, `/v1/roles`, `/v1/invites`, `/v1/audit`, `/v1/stats`, `/metrics`); it is separate from the RP `CLIENT_SECRET` and production requires a non-default value of 24+ characters.
- Email is queued in PostgreSQL and sent by a timer in every API pod. `EMAIL_QUEUE_ENCRYPTION_KEY` seals the queued rows and **must be identical on every replica** (a pod with a different key never deletes mail it cannot read, but cannot send it either). The commented `EMAIL_*` settings in `api-configmap.yaml` and `api-secret.yaml` show SMTP (Cloudflare) delivery, branding, the link to your app, and a mounted templates file; the API pods need outbound access to the SMTP host or webhook URL, which the bundled NetworkPolicy does not restrict. After rolling back to a version without the queue, run `DELETE FROM email_outbox`. See [docs/account-management.md](../../docs/account-management.md#email-delivery).
- `APP_SUB_PEPPER` derives pairwise subjects; rotating it without a migration plan changes user subjects. `JWKS_ENCRYPTION_KEY` encrypts private JWKS material; rotating it requires regenerating the stored signing key. See [docs/secret-rotation.md](../../docs/secret-rotation.md) for rotation procedures and the `APP_SUB_PEPPER` migration runbook.
- The PostgreSQL StatefulSet is only a convenience for a self-contained demo. Prefer a managed PostgreSQL service or a production-grade PostgreSQL operator for real deployments.
