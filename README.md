# wyrmpdm-odoo

Odoo 16.0 server addon (`hackpdm` `16.0.1.2.0`, LGPL-3), multi-stage OCI container build, production deployment assets, and opaque-box RPC security test suite for **HackPDM** (`wyrmpdm-lite` & `wyrmpdm-full`).

## Repository Layout

- `addons/hackpdm/` — Production Odoo 16.0 PDM addon (`LGPL-3`), including server-side RBAC, `hp.domain.guard`, `hp_settings_data.xml` (`protocol_version` + `client_releases_json`), and 136 Odoo `TransactionCase` tests (`TestSafeguards`, `TestServerFunctions`, `TestDependencyGraph`, `TestTransfer`, `TestAttacks`).
- `addons/hackpdm_test/` — Test-only helper addon (never mount in production).
- `ci/` — Multi-stage OCI `Dockerfile` (`prod` baking `addons/hackpdm`; `ci` adding `ci/seed_smoke_data.py`), `seed_smoke_data.py`, and smoke helpers.
- `deploy/` — Production Docker Compose (`docker-compose.prod.yml`), Caddy/nginx TLS templates, backup/restore/healthcheck scripts, and `publish_client_release.py` (multi-edition `client_releases_json` publisher).
- `config/` — Bare-metal Odoo configuration template (`odoo.conf.example`).
- `tests/` — Offline seed/release unit tests (`tests/test_seed_data.py`, `tests/test_publish_client_release.py`) and the 63-test opaque-box security E2E suite (`tests/e2e/security/` + `tests/e2e/run_e2e.py`).

## Offline Verification

```bash
python3 -m compileall -q addons/hackpdm deploy tests
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 tests/e2e/run_e2e.py --help
```

## Container Build & Security E2E (Requires Docker)

```bash
# Multi-stage OCI images (build context is repository root)
docker build -f ci/Dockerfile --target prod -t hackpdm-odoo:16.0-local .
docker build -f ci/Dockerfile --target ci   -t hackpdm-odoo:16.0-ci .

# Run all 63 RBAC/guard/invariant security E2E tests against an ephemeral Postgres 15 + Odoo 16.0 stack
python3 tests/e2e/run_e2e.py --suite security --json-out TestResults/security-e2e.json
```

## Publishing Client Releases (`deploy/publish_client_release.py`)

Atomically merge-upserts an edition (`lite` or `full`) and target RID (`win-x64`, `linux-x64`, `osx-arm64`, `osx-x64`) into `hp.settings.client_releases_json`, optionally updating legacy 1.1.x scalar keys via `--update-legacy-scalars`:

```bash
ODOO_URL=https://pdm.example.com ODOO_DB=hackpdm_prod ODOO_USER=admin ODOO_PASSWORD=... \
  python3 deploy/publish_client_release.py ">=1.2.0, <2.0.0" \
    https://github.com/moonxbears/wyrmpdm-lite/releases/download/v1.2.0/HackPDM-Lite-1.2.0-win-x64-setup.exe \
    <64-char-sha256> --latest-version 1.2.0 --edition lite --rid win-x64
```
