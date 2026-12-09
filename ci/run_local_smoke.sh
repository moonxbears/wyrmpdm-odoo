#!/usr/bin/env bash
# Local version of .github/workflows/ci.yml: offline seed/unit checks,
# PostgreSQL 15 + Odoo 16.0 addon tests, smoke seed, and security E2E suite.
# Usage: ci/run_local_smoke.sh [--addon-only | --security-only]
# Env: ODOO_PORT (8069), KEEP (0), NO_BUILD (0)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="${1:-all}"
ODOO_PORT="${ODOO_PORT:-8069}"
NET=hackpdm-smoke
PG=hackpdm-smoke-pg
ODOO=hackpdm-smoke-odoo
ODOO_IMAGE=hackpdm-odoo:16.0
export ODOO_DB=hackpdm_ci ODOO_USER=admin ODOO_PASSWORD=admin
export ODOO_URL="http://127.0.0.1:${ODOO_PORT}"
RESULTS="$ROOT/TestResults"
mkdir -p "$RESULTS"

log() {
	printf '\n\033[1m== %s\033[0m\n' "$*"
}

rm_containers() {
	docker rm -f "$ODOO" "$PG" >/dev/null 2>&1 || true
	docker network rm "$NET" >/dev/null 2>&1 || true
}

wait_until() {
	local attempts="$1"
	local delay="$2"
	shift 2
	for _ in $(seq 1 "$attempts"); do
		"$@" >/dev/null 2>&1 && return 0
		sleep "$delay"
	done
	return 1
}

cleanup() {
	local code=$?
	if [[ "${KEEP:-0}" != 1 ]]; then
		log "Removing containers"
		rm_containers
	else
		log "KEEP=1: Odoo left running at $ODOO_URL (docker rm -f $ODOO $PG; docker network rm $NET)"
	fi
	exit "$code"
}
trap cleanup EXIT

log "Running offline seed XML & release-publisher unit tests"
python3 -m compileall -q addons/hackpdm deploy tests
python3 -m unittest discover -s tests -t . -p "test_*.py" -v

docker info >/dev/null 2>&1 || {
	echo "docker is not reachable (is your user in the docker group? log out/in after adding it)"
	exit 2
}

if [[ "${NO_BUILD:-0}" != 1 ]]; then
	log "Building multi-stage Odoo CI image"
	docker build -q -f ci/Dockerfile --target ci -t "$ODOO_IMAGE" "$ROOT" >/dev/null
fi

log "Starting PostgreSQL"
rm_containers
docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" \
	-e POSTGRES_USER=odoo -e POSTGRES_PASSWORD=odoo -e POSTGRES_DB=postgres \
	postgres:15 >/dev/null
wait_until 60 1 docker exec "$PG" pg_isready -U odoo || {
	docker exec "$PG" pg_isready -U odoo
	exit 1
}

ODOO_ENV=(-e HOST="$PG" -e USER=odoo -e PASSWORD=odoo -v "$ROOT/addons:/mnt/extra-addons:ro")

run_odoo_oneshot() {
	docker run --rm --network "$NET" "${ODOO_ENV[@]}" "$ODOO_IMAGE" odoo "$@"
}

log "Installing hackpdm addon into $ODOO_DB"
run_odoo_oneshot -d "$ODOO_DB" -i hackpdm --without-demo=all --stop-after-init >"$RESULTS/odoo-install.log" 2>&1 || {
	tail -50 "$RESULTS/odoo-install.log"
	exit 1
}
state=$(docker exec "$PG" psql -U odoo -d "$ODOO_DB" -tAc "select state from ir_module_module where name = 'hackpdm'")
echo "hackpdm module state: $state"
[[ "$state" == installed ]]

status=0
if [[ "$MODE" != --security-only ]]; then
	log "Running the hackpdm addon's server tests"
	run_odoo_oneshot -d "${ODOO_DB}_tests" -i hackpdm --without-demo=all \
		--test-enable --test-tags /hackpdm --stop-after-init >"$RESULTS/odoo-tests.log" 2>&1 || {
		grep -E "FAIL|ERROR" "$RESULTS/odoo-tests.log" | tail -40
		echo "addon tests failed (see $RESULTS/odoo-tests.log)"
		exit 1
	}
	for suite in TestSafeguards TestServerFunctions; do
		grep -q "Starting $suite" "$RESULTS/odoo-tests.log" || {
			echo "addon tests $suite did not run"
			exit 1
		}
	done
	! grep -E "^.* (ERROR|CRITICAL) .*(FAIL|ERROR):" "$RESULTS/odoo-tests.log" || exit 1
	grep -E "tests? .*(passed|failed)|of [0-9]+ tests" "$RESULTS/odoo-tests.log" | tail -2 || true
fi

if [[ "$MODE" != --addon-only ]]; then
	log "Starting Odoo on $ODOO_URL"
	docker run -d --name "$ODOO" --network "$NET" -p "${ODOO_PORT}:8069" "${ODOO_ENV[@]}" "$ODOO_IMAGE" \
		odoo -d "$ODOO_DB" --db-filter="^${ODOO_DB}\$" >/dev/null
	wait_until 60 2 curl -fsS "$ODOO_URL/web/health" || {
		docker logs "$ODOO" | tail -100
		exit 1
	}

	log "Seeding smoke data"
	python3 ci/seed_smoke_data.py "$ODOO_URL" "$ODOO_DB" "$ODOO_USER" "$ODOO_PASSWORD"

	log "Running security E2E suite (63 RBAC/guard tests)"
	python3 tests/e2e/run_e2e.py --suite security \
		--odoo-url "$ODOO_URL" --db "$ODOO_DB" \
		--json-out "$RESULTS/security-e2e.json" || status=1

	docker logs "$ODOO" >"$RESULTS/odoo-server.log" 2>&1 || true
fi

log "Done (status $status). Logs in $RESULTS"
exit "$status"
