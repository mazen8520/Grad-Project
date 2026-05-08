#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$ROOT_DIR/backend"
ENV_FILE="$ROOT_DIR/.env"
BACKEND_PORT=8000
FRONTEND_PORT=8080

backend_pid=""
frontend_pid=""

cleanup() {
  if [[ -n "$frontend_pid" ]] && kill -0 "$frontend_pid" 2>/dev/null; then
    kill "$frontend_pid" 2>/dev/null || true
  fi

  if [[ -n "$backend_pid" ]] && kill -0 "$backend_pid" 2>/dev/null; then
    kill "$backend_pid" 2>/dev/null || true
  fi
}

trap cleanup EXIT INT TERM

require_file() {
  local path="$1"
  local message="$2"
  if [[ ! -f "$path" ]]; then
    echo "$message" >&2
    exit 1
  fi
}

require_exec() {
  local path="$1"
  local message="$2"
  if [[ ! -x "$path" ]]; then
    echo "$message" >&2
    exit 1
  fi
}

assert_port_free() {
  local port="$1"
  local label="$2"

  if lsof -tiTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "$label port $port is already in use. Stop that process and retry." >&2
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >&2 || true
    exit 1
  fi
}

warn_missing_env() {
  local key="$1"
  local warning="$2"

  local value
  value="$(python3 - "$ENV_FILE" "$key" <<'PY'
from pathlib import Path
import sys

env_file = Path(sys.argv[1])
key = sys.argv[2]

if not env_file.exists():
    raise SystemExit(1)

for line in env_file.read_text().splitlines():
    s = line.strip()
    if not s or s.startswith('#') or '=' not in s:
        continue
    name, raw = s.split('=', 1)
    if name == key:
        print(raw.strip().strip('"'))
        break
PY
)"

  if [[ -z "$value" ]]; then
    echo "Warning: $warning" >&2
  fi
}

wait_for_url() {
  local url="$1"
  local label="$2"
  local pid="$3"

  for _ in $(seq 1 60); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi

    if ! kill -0 "$pid" 2>/dev/null; then
      echo "$label exited before becoming ready." >&2
      exit 1
    fi

    sleep 1
  done

  echo "Timed out waiting for $label at $url" >&2
  exit 1
}

require_file "$ENV_FILE" "Missing $ENV_FILE"
require_exec "$BACKEND_DIR/.venv/bin/uvicorn" "Missing backend virtualenv. Create it before running dev:local."

assert_port_free "$BACKEND_PORT" "Backend"
assert_port_free "$FRONTEND_PORT" "Frontend"

warn_missing_env "SUPABASE_SERVICE_ROLE_KEY" "SUPABASE_SERVICE_ROLE_KEY is missing; scan execution will return 503."
warn_missing_env "GROQ_API_KEY" "GROQ_API_KEY is missing; AI analysis and chat will fail."

echo "Starting backend on http://localhost:${BACKEND_PORT}"
(
  cd "$BACKEND_DIR"
  set -a
  source "$ENV_FILE"
  set +a
  source .venv/bin/activate
  exec uvicorn app.main:app --host 0.0.0.0 --port "$BACKEND_PORT"
) &
backend_pid=$!

wait_for_url "http://localhost:${BACKEND_PORT}/health" "Backend" "$backend_pid"

echo "Starting frontend on http://localhost:${FRONTEND_PORT}"
(
  cd "$ROOT_DIR"
  export VITE_API_URL="http://localhost:${BACKEND_PORT}"
  exec npm run dev -- --host 0.0.0.0 --port "$FRONTEND_PORT"
) &
frontend_pid=$!

wait_for_url "http://localhost:${FRONTEND_PORT}" "Frontend" "$frontend_pid"

echo "Local app is ready:"
echo "  Frontend: http://localhost:${FRONTEND_PORT}"
echo "  Backend:  http://localhost:${BACKEND_PORT}"
echo "Press Ctrl+C to stop both processes."

while kill -0 "$backend_pid" 2>/dev/null && kill -0 "$frontend_pid" 2>/dev/null; do
  sleep 1
done

if ! kill -0 "$backend_pid" 2>/dev/null; then
  wait "$backend_pid" || true
  echo "Backend exited." >&2
fi

if ! kill -0 "$frontend_pid" 2>/dev/null; then
  wait "$frontend_pid" || true
  echo "Frontend exited." >&2
fi

exit 1
