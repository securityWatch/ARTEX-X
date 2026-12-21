# artex-x single-image deploy.
#
# Base image is the reference artex runtime (Debian 12) because it already ships
# the exact agent toolchain the workers rely on: node 22, npm, nmap, curl,
# python3+pip, bash, git, jq. Building on it keeps recon tool parity without
# re-deriving the toolset.
#
# One image runs two processes via start.sh:
#   - Fastify API on 127.0.0.1:8787 (internal)
#   - Next.js web on 0.0.0.0:3000 (exposed); rewrites /api/* -> localhost:8787
# Build context is the repository root.
FROM docker.1ms.run/ruoji6/artex:latest

RUN npm install -g pnpm@9

# Workers execute shell tools as an unprivileged uid. The API keeps root for
# bind-mounted data/keys, but worker subprocesses must not inherit its secrets or
# be able to read /app/keys and other tasks' directories.
RUN (getent group 10001 >/dev/null || groupadd --gid 10001 worker) \
 && (getent passwd 10001 >/dev/null || useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /bin/bash worker)

WORKDIR /app

# Manifests first for layer caching.
COPY pnpm-workspace.yaml pnpm-lock.yaml package.json .npmrc tsconfig.base.json ./
COPY packages/ ./packages/
COPY apps/api/package.json ./apps/api/package.json

# Install API + shared workspace deps (build tools included: tsc).
RUN pnpm install --frozen-lockfile || pnpm install --no-frozen-lockfile

# Full API sources, then build shared -> norma -> api.
COPY apps/api ./apps/api
RUN pnpm -r --filter './packages/*' build \
 && pnpm --filter @artex-x/api build

# Web frontend is a standalone npm project (ported reference UI, pixel-parity).
# Install from its own lockfile and build; /api/* is reverse-proxied to the API.
COPY apps/web ./apps/web
RUN cd /app/apps/web \
 && (npm ci --no-audit --no-fund || npm install --no-audit --no-fund) \
 && npm run build

COPY deploy/start.sh /app/start.sh
RUN chmod +x /app/start.sh

# Controlled CUSTOM nuclei templates, baked into the image so `nuclei_scan`
# discovers them on any redeploy without relying on the writable /app/data
# mount. Path matches resolveCustomDirs() in apps/api/src/agent/checks/nuclei.ts.
COPY deploy/nuclei-templates /opt/artex-x/nuclei-templates-custom

ENV NODE_ENV=production \
    ARTEX_X_HTTP_ADDR=127.0.0.1:8787 \
    ARTEX_X_BASE_DIR=/app \
    ARTEX_X_DATA_DIR=/app/data \
    ARTEX_X_SKILL_DIR=/app/skills \
    ARTEX_X_WORKER_UID=10001 \
    ARTEX_X_WORKER_GID=10001 \
    PORT=3000 \
    NEXT_TELEMETRY_DISABLED=1

EXPOSE 3000
CMD ["/app/start.sh"]
