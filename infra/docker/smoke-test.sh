#!/usr/bin/env bash
# Checks a built image the way a customer runs it: a config file, secrets in
# the environment, and a locked-down container. Needs Docker and openssl.
#
#   infra/docker/smoke-test.sh <image>
set -euo pipefail

image="${1:?usage: smoke-test.sh <image>}"
id="ha-smoke-$$"
work="$(mktemp -d "${TMPDIR:-/tmp}/ha-smoke.XXXXXX")"
node=/usr/local/bin/node

cleanup() {
  docker rm -f -v "$id" "$id-pg-app" "$id-pg" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1" >&2
  docker logs "$id" 2>&1 | tail -20 >&2 || true
  docker logs "$id-pg-app" 2>&1 | tail -20 >&2 || true
  exit 1
}
ok() { echo "ok: $1"; }

export CLIENT_SECRET OPERATOR_TOKEN APP_SUB_PEPPER JWKS_ENCRYPTION_KEY
CLIENT_SECRET="$(openssl rand -hex 24)"
OPERATOR_TOKEN="$(openssl rand -hex 24)"
APP_SUB_PEPPER="$(openssl rand -hex 24)"
JWKS_ENCRYPTION_KEY="$(openssl rand -hex 24)"
secrets=(-e CLIENT_SECRET -e OPERATOR_TOKEN -e APP_SUB_PEPPER -e JWKS_ENCRYPTION_KEY)
locked=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges)

cat >"$work/config.yaml" <<'YAML'
server:
  port: 8080
auth:
  rpId: example.com
  rpIdMode: configured
  apiOrigin: https://auth.example.com
  allowedOrigins:
    - https://app.example.com
  passwordAuthEnabled: true
YAML
printf 'auth:\n  clientSecret: not-allowed-here\n' >"$work/bad.yaml"
chmod 644 "$work"/*.yaml
config_at=/etc/headless-auth/config.yaml

# get <container> <url>: print the body, fail on anything but 200.
get() {
  docker exec "$1" "$node" -e \
    'fetch(process.argv[1]).then(async r=>{if(!r.ok)process.exit(1);process.stdout.write(await r.text())},()=>process.exit(1))' \
    "$2"
}

# has <url> <text>: the whole body is read first, so grep cannot cut the pipe short.
has() {
  local body
  body="$(get "$id" "$1")" && grep -q "$2" <<<"$body"
}

wait_for() {
  for _ in $(seq 1 60); do
    get "$1" "$2" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

[ "$(docker image inspect --format '{{.Config.User}}' "$image")" = "10001:10001" ] || fail "image does not run as user 10001"
ok "runs as an unprivileged user"

if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "image contains a shell"
fi
ok "has no shell"

docker run -d --name "$id" "${locked[@]}" "${secrets[@]}" \
  -v "$work/config.yaml:$config_at:ro" -e CONFIG_FILE="$config_at" "$image" >/dev/null
wait_for "$id" http://127.0.0.1:8080/healthz || fail "not listening on the port set in the config file"
ok "listens on the port set in the config file, with a read-only filesystem"

has http://127.0.0.1:8080/v1/inline/config '"password"' || fail "config file settings not applied"
has http://127.0.0.1:8080/readyz . || fail "/readyz"
has http://127.0.0.1:8080/.well-known/jwks.json '"kid"' || fail "no signing key"
has http://127.0.0.1:8080/openapi.yaml '^openapi:' || fail "OpenAPI document missing"
has http://127.0.0.1:8080/v1/elements.js . || fail "login element missing"
ok "serves settings, readiness, keys, the API description and the login element"

# A real sign-up and code exchange: password hashing and token signing both run.
docker exec -e CLIENT_SECRET "$id" "$node" -e '
  const { createHash, randomBytes } = require("node:crypto");
  const post = async (path, body) => {
    const res = await fetch("http://127.0.0.1:8080" + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(path + " " + res.status + " " + (await res.text()));
    return res.json();
  };
  (async () => {
    const verifier = randomBytes(32).toString("base64url");
    const redirect_uri = "https://app.example.com/callback";
    const { code } = await post("/v1/inline/password/register", {
      redirect_uri,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      username: "smoke-test",
      password: randomBytes(18).toString("base64url"),
    });
    const { id_token } = await post("/v1/token", {
      grant_type: "authorization_code", code, redirect_uri, code_verifier: verifier,
      client_id: "default", client_secret: process.env.CLIENT_SECRET,
    });
    if (!id_token) throw new Error("no id_token");
  })().catch((error) => { console.error(error.message); process.exit(1); });
' || fail "sign-up and token exchange"
ok "signs a user up and issues a token"

docker exec -e CONFIG_FILE="$config_at" "$id" "$node" /app/api/dist/healthcheck.mjs || fail "health check"
ok "health check follows the configured port"

docker stop "$id" >/dev/null
[ "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = "0" ] || fail "did not shut down cleanly"
ok "shuts down cleanly"

if out="$(docker run --rm "${secrets[@]}" -v "$work/bad.yaml:$config_at:ro" -e CONFIG_FILE="$config_at" "$image" 2>&1)"; then
  fail "accepted a secret in the config file"
fi
grep -q "secrets must not be stored" <<<"$out" || fail "wrong error for a secret in the config file"
ok "refuses secrets in the config file"

# PostgreSQL loads extra SQL files from the image, so SQLite passing proves nothing here.
docker network create "$id" >/dev/null
docker run -d --name "$id-pg" --network "$id" -e POSTGRES_PASSWORD=smoke-only -e POSTGRES_DB=smoke postgres:18-alpine >/dev/null
for _ in $(seq 1 60); do
  docker exec "$id-pg" pg_isready -h 127.0.0.1 -U postgres -d smoke >/dev/null 2>&1 && break
  sleep 1
done
docker run -d --name "$id-pg-app" --network "$id" "${locked[@]}" "${secrets[@]}" \
  -e DATABASE_URL="postgres://postgres:smoke-only@$id-pg:5432/smoke" \
  -e API_ORIGIN=https://auth.example.com -e ALLOWED_ORIGINS=https://app.example.com "$image" >/dev/null
wait_for "$id-pg-app" http://127.0.0.1:3000/readyz || fail "did not start on PostgreSQL"
ok "starts on PostgreSQL"

docker image inspect --format '{{.Size}}' "$image" | awk '{printf "image size: %.0f MB\n", $1/1000000}'
