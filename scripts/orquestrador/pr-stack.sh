#!/usr/bin/env bash
# Stack isolada do Tabularium para validar uma PR (build + evidência de tela).
#
# Uso (rodar de dentro do worktree da PR):
#   scripts/orquestrador/pr-stack.sh check  <n>   # compileall + node --check + docker compose build
#   scripts/orquestrador/pr-stack.sh up     <n>   # sobe a stack e espera /api/health
#   scripts/orquestrador/pr-stack.sh seed   <n>   # popula hosts fictícios (backend/scripts/seed_demo.py)
#   scripts/orquestrador/pr-stack.sh url    <n>   # imprime a URL do frontend
#   scripts/orquestrador/pr-stack.sh logs   <n>   # logs do backend
#   scripts/orquestrador/pr-stack.sh down   <n>   # derruba e APAGA o volume do MySQL da PR
#
# <n> é o número da PR (ou da issue, antes de existir PR). Projeto compose: tabpr<n>.
# Frontend em http://127.0.0.1:$((19000 + n)). Backend e MySQL não são expostos.
# O .env é gerado com segredos aleatórios em .pr-stack/<n>.env (ignorado pelo git):
# a stack da PR nunca usa o .env de dev nem credenciais de AD/WinRM reais.
set -euo pipefail

cmd=${1:-}; n=${2:-}
[[ -n "$cmd" && "$n" =~ ^[0-9]+$ && "$n" -lt 1000 ]] || { sed -n '2,15p' "$0"; exit 2; }

root=$(git rev-parse --show-toplevel)
cd "$root"
project="tabpr$n"
export PR_FRONT_PORT=$((19000 + n))
url="http://127.0.0.1:$PR_FRONT_PORT"
envfile="$root/.pr-stack/$n.env"

ensure_env() {
  [[ -f "$envfile" ]] && return
  mkdir -p "$(dirname "$envfile")"
  local rnd; rnd() { python3 -c 'import secrets;print(secrets.token_hex(16))'; }
  local dbpass; dbpass=$(rnd)
  umask 077
  cat > "$envfile" <<ENV
MYSQL_ROOT_PASSWORD=$(rnd)
MYSQL_DATABASE=tabularium
MYSQL_USER=tabularium
MYSQL_PASSWORD=$dbpass
DATABASE_URL=mysql+pymysql://tabularium:$dbpass@mysql:3306/tabularium
API_SECRET_KEY=$(rnd)
API_DEBUG=false
JWT_SECRET_KEY=$(rnd)
JWT_ALGORITHM=HS256
JWT_EXPIRATION_HOURS=8
ADMIN_EMAIL=admin@tabularium.local
ADMIN_PASSWORD=admin123
COLLECTOR_API_TOKEN=$(rnd)
DNS_SERVERS=
DNS_SEARCH=
ENV
}

dc() { docker compose -p "$project" --env-file "$envfile" -f docker-compose.yml -f scripts/orquestrador/docker-compose.pr.yml "$@"; }

case "$cmd" in
  check)
    ensure_env
    python3 -m compileall -q backend/app collector >/dev/null
    echo "[ok] python compileall"
    if command -v node >/dev/null; then
      for f in frontend/js/*.js; do node --check "$f"; done
      echo "[ok] node --check frontend/js"
    fi
    dc build
    echo "[ok] docker compose build ($project)"
    ;;
  up)
    ensure_env
    dc up -d --build mysql backend frontend
    for _ in $(seq 1 90); do
      if curl -fsS "$url/api/health" >/dev/null 2>&1; then echo "[ok] $url"; exit 0; fi
      sleep 2
    done
    echo "[erro] /api/health não respondeu em 180s" >&2
    dc logs --tail 80 backend >&2
    exit 1
    ;;
  seed)
    ensure_env
    # O checkin exige Authorization: Bearer <COLLECTOR_API_TOKEN>; o seed roda no
    # host, então o token vem do .env da stack (via variável, sem imprimi-lo).
    # seed_demo.py só lê --api quando há mais de 3 argumentos; o '--' extra é proposital.
    COLLECTOR_API_TOKEN=$(sed -n 's/^COLLECTOR_API_TOKEN=//p' "$envfile" | tail -n1) \
      python3 backend/scripts/seed_demo.py --api "$url" --
    ;;
  url)  echo "$url" ;;
  logs) ensure_env; dc logs --tail "${TAIL:-200}" backend ;;
  down)
    ensure_env
    dc down -v --remove-orphans
    rm -f "$envfile"
    ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
