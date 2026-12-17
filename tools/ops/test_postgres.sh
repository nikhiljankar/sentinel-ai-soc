#!/usr/bin/env bash
# Disposable PostgreSQL for the test suite. Never touches the live container.
#
#   tools/ops/test_postgres.sh up      # start sentinel-test-postgres on 127.0.0.1:55433
#   tools/ops/test_postgres.sh status  # show whether it is running and ready
#   tools/ops/test_postgres.sh down    # stop and delete it (data lives in RAM only)
#
# The pytest fixtures auto-detect this container (tests/test_postgres_infrastructure.py)
# and refuse any server that holds the live database (tests/pg_safety.py).
# Passwords are random per start, kept only inside the container, never printed.
set -euo pipefail

NAME="sentinel-test-postgres"
PORT="${SENTINEL_TEST_POSTGRES_PORT:-55433}"
IMAGE="${SENTINEL_TEST_POSTGRES_IMAGE:-docker.io/library/postgres:16-alpine}"
LABEL="sentinel.disposable-test=1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INIT="$ROOT/infra/postgres/init/00-sentinel-roles.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
command -v podman >/dev/null || die "podman is not installed"

is_ours() {
  [[ "$(podman inspect --format '{{index .Config.Labels "sentinel.disposable-test"}}' "$NAME" 2>/dev/null)" == "1" ]]
}

ready() { podman exec "$NAME" pg_isready -q -U postgres -d sentinel_test 2>/dev/null; }

case "${1:-}" in
  up)
    [[ "$PORT" != "55432" ]] || die "port 55432 belongs to the live database"
    if podman container exists "$NAME"; then
      is_ours || die "$NAME exists but is not a disposable test container; not touching it"
      podman start "$NAME" >/dev/null
    else
      [[ -f "$INIT" ]] || die "missing $INIT"
      rand() { python3 -c 'import secrets; print("Aa1" + secrets.token_hex(24))'; }
      podman run -d --name "$NAME" --label "$LABEL" \
        -p "127.0.0.1:${PORT}:5432" \
        --tmpfs /var/lib/postgresql/data:rw,size=1g \
        -e POSTGRES_USER=postgres -e POSTGRES_DB=sentinel_test \
        -e POSTGRES_PASSWORD="$(rand)" \
        -e SENTINEL_OWNER_PASSWORD="$(rand)" -e SENTINEL_APP_PASSWORD="$(rand)" \
        -v "$INIT:/docker-entrypoint-initdb.d/00-sentinel-roles.sh:ro,Z" \
        "$IMAGE" >/dev/null
    fi
    for _ in $(seq 1 60); do
      # The entrypoint restarts the server once after init; wait for the final one.
      if ready && podman exec "$NAME" psql -XAtq -U postgres -d sentinel_test \
           -c "SELECT 1 FROM pg_roles WHERE rolname='sentinel_app'" 2>/dev/null | grep -q 1; then
        sleep 2; ready && { echo "READY $NAME on 127.0.0.1:$PORT (database sentinel_test)"; exit 0; }
      fi
      sleep 1
    done
    podman logs --tail 30 "$NAME" >&2 || true
    die "$NAME did not become ready"
    ;;
  status)
    if podman container exists "$NAME"; then
      if ready; then echo "RUNNING $NAME on 127.0.0.1:$PORT"; else echo "STOPPED $NAME"; fi
    else
      echo "ABSENT $NAME"
    fi
    ;;
  down)
    podman container exists "$NAME" || { echo "ABSENT $NAME"; exit 0; }
    is_ours || die "$NAME is not a disposable test container; not removing it"
    podman rm -f "$NAME" >/dev/null
    echo "REMOVED $NAME"
    ;;
  *)
    sed -n '2,10p' "$0"; exit 2 ;;
esac
