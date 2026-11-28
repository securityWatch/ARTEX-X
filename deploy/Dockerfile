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

ENV NODE_ENV=production \
    ARTEX_X_HTTP_ADDR=127.0.0.1:8787 \
    ARTEX_X_BASE_DIR=/app \
    ARTEX_X_DATA_DIR=/app/data \
    ARTEX_X_SKILL_DIR=/app/skills \
    PORT=3000 \
    NEXT_TELEMETRY_DISABLED=1

EXPOSE 3000
CMD ["/app/start.sh"]
