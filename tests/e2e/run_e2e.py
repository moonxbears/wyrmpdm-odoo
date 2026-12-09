#!/usr/bin/env python3
"""CLI entrypoint for HackPDM Odoo 16.0 opaque-box security E2E tests and infra self-check."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

# Ensure repo root is importable when invoked as `python3 tests/e2e/run_e2e.py`.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.e2e.harness.config import E2EConfig  # noqa: E402
from tests.e2e.harness.docker_stack import EphemeralOdooStack  # noqa: E402
from tests.e2e.harness.odoo_rpc import OdooJsonRpcClient  # noqa: E402
from tests.e2e.harness.reporting import (  # noqa: E402
    E2ERunner,
    E2ESuiteReport,
    E2ETestCaseResult,
    TestRegistry,
    VALID_TIERS,
)
from tests.e2e.harness.seed_e2e import seed_vault  # noqa: E402


_CLI_ARG_SPECS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("--suite", {"choices": ("security", "self-check", "all"), "default": "security",
                 "help": "Test suite to run (default: security)"}),
    ("--tier", {"default": "all",
                "help": "Tier filter: 1, 2, 3, 4, comma-separated (e.g. 1,2), or all (default: all)"}),
    ("--odoo-url", {"default": None,
                    "help": "External Odoo base URL (skips ephemeral Docker lifecycle when set)"}),
    ("--odoo-port", {"type": int, "default": None,
                     "help": "Host loopback port for ephemeral Odoo container (default: 28069; port 8069 refused)"}),
    ("--db", {"default": None, "help": "Odoo database name (default: e2e_hackpdm)"}),
    ("--keep-stack", {"action": "store_true",
                      "help": "Keep ephemeral e2e_* Docker containers running after exit"}),
    ("--baseline-mode", {"action": "store_true",
                         "help": "Mark report as pre-fix baseline mode (records failures transparently; "
                                 "still exits 1 unless --allow-baseline-failures is set)"}),
    ("--allow-baseline-failures", {"action": "store_true",
                                   "help": "Exit 0 when tests fail under --baseline-mode "
                                           "(requires --baseline-mode; failures remain recorded in report)"}),
    ("--artifacts-dir", {"default": None, "help": "Directory for logs and run artifacts"}),
    ("--json-out", {"default": None, "help": "Optional output path for structured JSON summary report"}),
    ("--filter", {"dest": "name_filter", "default": None, "help": "Substring filter on test IDs"}),
)


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _parse_tiers(tier_arg: str) -> set[int] | None:
    raw = (tier_arg or "all").strip().lower()
    if raw == "all":
        return None
    selected: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        val = int(part)
        if val not in VALID_TIERS:
            raise ValueError(f"Invalid tier {val!r}; expected 1..4 or 'all'.")
        selected.add(val)
    return selected or None


def _docker_lines(args: list[str]) -> list[str]:
    proc = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=15.0, check=False)
    return [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]


def _list_stray_e2e_docker(prefix: str = "e2e_") -> tuple[list[str], list[str]]:
    return (
        _docker_lines(["ps", "-a", "--filter", f"name={prefix}", "--format", "{{.Names}}"]),
        _docker_lines(["network", "ls", "--filter", f"name={prefix}", "--format", "{{.Name}}"]),
    )


def _check_rbac_roles(rpc: OdooJsonRpcClient, vault: Any) -> dict[str, int]:
    role_sessions: dict[str, int] = {}
    for role_name in ("viewer", "engineer", "pdm_admin", "sys_admin"):
        user = getattr(vault, role_name)
        sess = rpc.authenticate(user.login, user.password)
        dirs = sess.search_read("hp.directory", [("id", "=", vault.root_dir_id)], fields=["id", "name"])
        assert_true(len(dirs) == 1 and dirs[0]["name"] == "root", f"{role_name} failed to read root dir: {dirs!r}")
        entries = sess.search_read("hp.entry", [("id", "=", vault.sample_entries["clean"])], fields=["id", "name"])
        assert_true(len(entries) == 1, f"{role_name} failed to read sample entry: {entries!r}")
        if role_name in ("pdm_admin", "sys_admin"):
            rows = sess.search_read(
                "hp.settings",
                [("name", "=", "client_version")],
                fields=["id", "name", "type", "char_value"],
                limit=1,
            )
            assert_true(len(rows) == 1, f"{role_name} failed to read hp.settings")
        role_sessions[role_name] = sess.uid
    return role_sessions


def _base_metadata(config: E2EConfig, allow_baseline_failures: bool, **extra: Any) -> dict[str, Any]:
    return {
        "mode": "baseline" if config.baseline_mode else "strict",
        "allow_baseline_failures": bool(config.baseline_mode and allow_baseline_failures),
        "odoo_url": config.odoo_url,
        "db_name": config.db_name,
        **extra,
    }


def _run_self_check(config: E2EConfig, allow_baseline_failures: bool = False) -> E2ESuiteReport:
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_suite_start = time.perf_counter()
    results: list[E2ETestCaseResult] = []
    metadata = _base_metadata(config, allow_baseline_failures)

    def _append_result(
        step_id: str, status: str, dur: float = 0.0, message: str = "", tier_num: int = 1, feat: str = "F2"
    ) -> None:
        results.append(E2ETestCaseResult(step_id, status, dur, tier_num, feat, message))
        suffix = (f" ({dur:.2f}s)" if dur or status == "passed" else "") + (f" - {message}" if message else "")
        print(f"  {status.upper():7s} [T{tier_num}/{feat}] {step_id}{suffix}", flush=True)

    def _record_step(step_id: str, fn, tier_num: int = 1, feat: str = "F2") -> Any:
        t0 = time.perf_counter()
        try:
            value = fn()
            _append_result(step_id, "passed", round(time.perf_counter() - t0, 4), "", tier_num, feat)
            return value
        except Exception as exc:
            _append_result(
                step_id, "failed", round(time.perf_counter() - t0, 4), f"{type(exc).__name__}: {exc}", tier_num, feat
            )
            return None

    stack: EphemeralOdooStack | None = None
    try:
        if not config.external_odoo:
            stack = EphemeralOdooStack(config)
            _record_step(
                "self_check.docker_stack_start",
                lambda: (stack.start(), assert_true(stack.is_running(), "stack not running")),
            )
        else:
            print(f"Using external Odoo URL {config.odoo_url} (db={config.db_name})", flush=True)
        if stack is None and not config.external_odoo:
            raise RuntimeError("Docker stack initialization did not complete.")

        rpc = OdooJsonRpcClient(config.odoo_url, config.db_name)

        def _check_rpc_version():
            ver = rpc.version()
            assert_true(isinstance(ver, dict) and "server_version" in ver, f"Unexpected version payload: {ver!r}")
            metadata["odoo_server_version"] = ver.get("server_version")
            return ver

        _record_step("self_check.odoo_rpc_version", _check_rpc_version)
        admin_session = _record_step(
            "self_check.odoo_admin_auth", lambda: rpc.authenticate(config.admin_login, config.admin_password)
        )
        vault = None
        if admin_session is not None:
            def _seed_and_check():
                seeded = seed_vault(admin_session)
                assert_true(seeded.root_dir_id == 1, f"Expected root_dir_id == 1, got {seeded.root_dir_id}")
                assert_true(seeded.sample_release_id > 0, "Expected seeded release_id > 0")
                assert_true(seeded.sample_review_id > 0, "Expected seeded review_id > 0")
                return seeded

            vault = _record_step("self_check.seed_vault", _seed_and_check)
        if vault is not None:
            _record_step("self_check.rbac_4_roles_jsonrpc", lambda: _check_rbac_roles(rpc, vault))
    finally:
        if stack is not None and not config.keep_stack:
            stack.stop()

    if stack is not None and not config.keep_stack:
        def _verify_docker_hygiene() -> None:
            containers, networks = _list_stray_e2e_docker(config.container_prefix)
            assert_true(
                not containers and not networks,
                f"Stray e2e_* docker resources found: containers={containers}, networks={networks}",
            )

        _record_step("self_check.docker_hygiene", _verify_docker_hygiene)

    return E2ERunner.aggregate_report(
        suite_name="self-check",
        records=results,
        started_at=started_at,
        duration_s=time.perf_counter() - t_suite_start,
        baseline_mode=config.baseline_mode,
        metadata=metadata,
    )


def _run_security_suite(
    config: E2EConfig,
    suite_name: str,
    tiers: set[int] | None,
    name_filter: str | None,
    allow_baseline_failures: bool = False,
) -> E2ESuiteReport:
    e2e_root = config.repo_root / "tests" / "e2e"
    registry = TestRegistry()
    registry.discover(e2e_root / "security", top_level_dir=config.repo_root)

    filtered = registry.filtered_suite(tiers=tiers, name_filter=name_filter)
    if filtered.countTestCases() == 0:
        raise RuntimeError(
            f"No E2E test cases matched suite={suite_name!r}, tiers={tiers!r}, filter={name_filter!r}."
        )

    stack: EphemeralOdooStack | None = None
    try:
        if not config.external_odoo:
            stack = EphemeralOdooStack(config)
            stack.start()
            rpc = OdooJsonRpcClient(config.odoo_url, config.db_name)
            seed_vault(rpc.authenticate(config.admin_login, config.admin_password))

        os.environ.update(
            {
                "HACKPDM_E2E_ODOO_URL": config.odoo_url,
                "HACKPDM_E2E_DB": config.db_name,
                "HACKPDM_E2E_ARTIFACTS_DIR": str(config.artifacts_dir),
            }
        )
        runner = E2ERunner(suite_name=suite_name, baseline_mode=config.baseline_mode)
        return runner.run_suite(filtered, metadata=_base_metadata(config, allow_baseline_failures))
    finally:
        if stack is not None and not config.keep_stack:
            stack.stop()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HackPDM Odoo 16.0 opaque-box security E2E test runner"
    )
    for flag, kwargs in _CLI_ARG_SPECS:
        parser.add_argument(flag, **kwargs)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        tiers = _parse_tiers(args.tier)
        config = E2EConfig.from_env_and_args(args)
        if args.allow_baseline_failures and not config.baseline_mode:
            raise ValueError(
                "--allow-baseline-failures requires --baseline-mode (or HACKPDM_E2E_BASELINE_MODE=1)."
            )
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    try:
        report = (
            _run_self_check(config, allow_baseline_failures=args.allow_baseline_failures)
            if args.suite == "self-check"
            else _run_security_suite(
                config=config,
                suite_name="security",
                tiers=tiers,
                name_filter=args.name_filter,
                allow_baseline_failures=args.allow_baseline_failures,
            )
        )
    except Exception as exc:
        print(f"E2E harness failure: {exc}", file=sys.stderr)
        return 2

    print()
    print(report.format_console_summary())
    if args.json_out:
        print(f"JSON report written to: {report.write_json(args.json_out)}")

    if report.ok:
        return 0
    if config.baseline_mode and args.allow_baseline_failures:
        print(
            f"Baseline mode (--allow-baseline-failures): exiting 0 despite "
            f"{report.failed} failed and {report.errors} error test(s); failures remain recorded in report.",
            flush=True,
        )
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
