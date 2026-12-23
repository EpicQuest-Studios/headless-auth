# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f infra/docker/Dockerfile -t headless-auth .

# The output is JavaScript, the same for every CPU, so this stage runs natively.
FROM --platform=$BUILDPLATFORM node:26-alpine AS build
ENV PNPM_HOME=/pnpm
ENV PATH="$PNPM_HOME:$PATH"
RUN npm install -g corepack && corepack enable
WORKDIR /repo
COPY pnpm-workspace.yaml pnpm-lock.yaml package.json turbo.json tsconfig.base.json .npmrc ./
COPY apps/api/ apps/api/
COPY packages/ packages/
COPY sdks/web/ sdks/web/
COPY openapi/ openapi/
RUN pnpm install --frozen-lockfile
RUN pnpm build
RUN pnpm --filter=@headless-auth/api deploy --prod /prod/api
# Type declarations and source maps are only used while developing.
RUN find /prod/api -type f \( -name '*.d.ts' -o -name '*.d.mts' -o -name '*.d.cts' -o -name '*.map' \) -delete

# The operating system files the server needs and nothing else: no shell and no
# package manager. apk records what it installs, so scanners can still check it.
FROM node:26-alpine AS rootfs
RUN mkdir -p /rootfs/etc/apk /rootfs/data /rootfs/tmp /rootfs/usr/local/bin \
  && cp -r /etc/apk/keys /etc/apk/repositories /rootfs/etc/apk/ \
  && apk add --root /rootfs --initdb --no-cache musl libatomic libgcc libstdc++ \
  && cp /etc/alpine-release /etc/os-release /rootfs/etc/ \
  && echo 'headless-auth:x:10001:10001::/data:/sbin/nologin' > /rootfs/etc/passwd \
  && echo 'headless-auth:x:10001:' > /rootfs/etc/group \
  && chown 10001:10001 /rootfs/data \
  && chmod 1777 /rootfs/tmp \
  && rm -rf /rootfs/var /rootfs/etc/apk/keys \
  && apk add --no-cache binutils \
  && strip -o /rootfs/usr/local/bin/node /usr/local/bin/node

FROM scratch AS runtime
LABEL org.opencontainers.image.title="headless-auth" \
      org.opencontainers.image.description="Passkey-first authentication service" \
      org.opencontainers.image.source="https://github.com/EpicQuest-Studios/headless-auth" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=rootfs /rootfs/ /
# Owned by root, so the running server cannot change its own code.
COPY --from=build /prod/api /app/api
# The schema reconciler loads its PostgreSQL catalog queries through
# import.meta.url-relative paths, which break once bundled into
# dist/index.mjs; the bundle looks for them at /app/api/sql/postgresql.
COPY --from=build /prod/api/node_modules/.pnpm/@epicquest-studios+schema-reconciler-postgresql@*/node_modules/@epicquest-studios/schema-reconciler-postgresql/dist/sql /app/api/sql
COPY --from=build /repo/openapi/openapi.yaml /app/openapi/openapi.yaml
COPY --from=build /repo/sdks/web/dist/browser/headless-auth.js /app/elements.js
COPY LICENSE /app/LICENSE
# No PORT here: an environment variable would override server.port in CONFIG_FILE.
ENV NODE_ENV=production \
    PATH=/usr/local/bin \
    DATABASE_URL=/data/headless-auth.db \
    HEADLESS_AUTH_ELEMENTS_PATH=/app/elements.js \
    HEADLESS_AUTH_OPENAPI_PATH=/app/openapi/openapi.yaml
WORKDIR /app
USER 10001:10001
EXPOSE 3000
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s CMD ["/usr/local/bin/node", "/app/api/dist/healthcheck.mjs"]
CMD ["/usr/local/bin/node", "/app/api/dist/index.mjs"]
