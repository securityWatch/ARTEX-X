#!/usr/bin/env bash
# artex-x one-click deploy.
#
# Brings up a self-contained stack (Postgres + artex-x API/web) with a single
# command. Mirrors the reference ARTEX deploy model but also supports building
# the image locally when no prebuilt image is published.
#
# Usage (from the deploy directory, next to docker-compose.yml):
#   ./install.sh
#
# Environment knobs (put them in .env; install.sh generates a starter .env on
# first run if none exists):
#   ARTEX_X_IMAGE            image name to build/run   (default: artex-x)
#   ARTEX_X_TAG              image tag                 (default: latest)
#   ARTEX_X_PULL=1           pull ARTEX_X_IMAGE instead of building locally
#   ARTEX_X_HOST_PORT        published host port       (default: 8799)
#   ARTEX_X_BIND_ADDR        published bind address    (default: 0.0.0.0)
#   POSTGRES_PASSWORD        Postgres password         (auto-generated if unset)
#   OPENAI_API_KEY           LLM key for the gateway   (prompted if missing)
set -euo pipefail

cd "$(dirname "$0")"

log() { printf '\033[1;36m[artex-x]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[artex-x] %s\033[0m\n' "$*" >&2; exit 1; }

# --- prerequisites ----------------------------------------------------------
command -v docker >/dev/null 2>&1 || die "未找到 docker，请先安装 Docker Engine。"
docker compose version >/dev/null 2>&1 || die "未找到 'docker compose'（v2 插件），请升级 Docker。"
COMPOSE=(docker compose)

# --- build context autodetect ----------------------------------------------
# Production layout: repo checked out at ./src. Fresh checkout: repo is the
# parent of deploy/, so build from '..'.
if [[ -z "${ARTEX_X_BUILD_CONTEXT:-}" ]]; then
  if [[ -d ./src ]]; then
    ARTEX_X_BUILD_CONTEXT=./src
  elif [[ -f ../pnpm-workspace.yaml ]]; then
    ARTEX_X_BUILD_CONTEXT=..
  else
    ARTEX_X_BUILD_CONTEXT=./src
  fi
  export ARTEX_X_BUILD_CONTEXT
fi

# --- .env bootstrap ---------------------------------------------------------
gen_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 16
  else
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

if [[ ! -f .env ]]; then
  log "未找到 .env，基于 .env.example 生成初始配置。"
  [[ -f .env.example ]] || die "缺少 .env.example，无法生成 .env。"
  cp .env.example .env
fi

# Replace the placeholder Postgres password with a strong random one on first run.
if grep -q '^POSTGRES_PASSWORD=change-me$' .env 2>/dev/null; then
  PW="$(gen_password)"
  # Portable in-place edit (GNU sed on Linux, BSD sed on macOS).
  if sed --version >/dev/null 2>&1; then
    sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=${PW}/" .env
  else
    sed -i '' "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=${PW}/" .env
  fi
  log "已生成随机 POSTGRES_PASSWORD 并写入 .env。"
fi

# Warn (do not hard-fail) if no LLM key is configured: the UI can set it later.
if ! grep -Eq '^OPENAI_API_KEY=.+' .env 2>/dev/null; then
  log "警告：.env 中未配置 OPENAI_API_KEY，可在启动后于「系统设置」中填写 LLM 密钥。"
fi

# Load only the handful of keys install.sh needs, WITHOUT sourcing .env as shell
# (secrets may contain characters that would break/execute). docker compose reads
# .env on its own; we just need values for control flow + the printed URLs.
env_get() {
  local key="$1" def="${2:-}" val
  val="$(grep -E "^${key}=" .env 2>/dev/null | tail -n1 | cut -d= -f2- || true)"
  val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
  printf '%s' "${val:-$def}"
}

HOST_PORT="$(env_get ARTEX_X_HOST_PORT 8799)"
PULL="$(env_get ARTEX_X_PULL 0)"
IMAGE="$(env_get ARTEX_X_IMAGE artex-x)"
TAG="$(env_get ARTEX_X_TAG latest)"

# --- pull or build ----------------------------------------------------------
if [[ "$PULL" == "1" ]]; then
  log "拉取预构建镜像 ${IMAGE}:${TAG} …"
  "${COMPOSE[@]}" pull
  log "启动容器（不重建镜像）…"
  "${COMPOSE[@]}" up -d
else
  log "本地构建镜像 ${IMAGE}:${TAG}（首次较慢）…"
  "${COMPOSE[@]}" up -d --build
fi

# --- wait for health --------------------------------------------------------
health_url="http://127.0.0.1:${HOST_PORT}/api/health"
log "等待服务健康检查：${health_url}"
ready=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 3 "${health_url}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done

echo
if [[ "$ready" == "1" ]]; then
  log "部署完成，服务已就绪。"
else
  log "容器已启动，但健康检查尚未通过（可能仍在初始化）。查看日志："
  echo "    ${COMPOSE[*]} logs -f --tail=100"
fi

cat <<EOF

  访问地址 : http://<服务器IP>:${HOST_PORT}
  首次使用 : 打开页面按提示设置管理员密码（用户名固定为 artex-x）
  查看状态 : ${COMPOSE[*]} ps
  查看日志 : ${COMPOSE[*]} logs -f
  停止服务 : ${COMPOSE[*]} down
  配置文件 : $(pwd)/.env

EOF
