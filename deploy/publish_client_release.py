#!/usr/bin/env python3
"""Publish a HackPDM client release to Odoo's hp.settings records over XML-RPC."""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys
from typing import Any
import xmlrpc.client

VALID_EDITIONS = ("lite", "full")
DEFAULT_RELEASE_NOTES = {
    "lite": "https://github.com/moonxbears/wyrmpdm-lite/releases",
    "full": "https://github.com/moonxbears/wyrmpdm-full/releases",
}

_DESCRIPTIONS = {
    "client_version": (
        "required HackPDM client version or range; clients outside this range are denied access until updated"
    ),
    "client_latest_version": (
        "latest published HackPDM client version; "
        "compatible older clients are prompted to update without blocking login"
    ),
    "client_download_url": "where clients download the installer (https URL, or a file or network-share path)",
    "client_download_sha256": (
        "SHA-256 of the installer at client_download_url; clients refuse a file that does not match"
    ),
    "client_releases_json": (
        "JSON manifest (schema 1) of published HackPDM client editions and per-platform packages"
    ),
}


def default_manifest() -> dict[str, Any]:
    return {
        "schema": 1,
        "required_version": ">=1.2.0, <2.0.0",
        "editions": {
            edition: {
                "latest_version": "",
                "release_notes_url": DEFAULT_RELEASE_NOTES[edition],
                "packages": {},
            }
            for edition in VALID_EDITIONS
        },
    }


def merge_client_releases_manifest(
    existing_raw: str | None,
    *,
    edition: str,
    rid: str,
    version_rule: str,
    download_url: str,
    sha256: str,
    latest_version: str | None = None,
    release_notes_url: str | None = None,
) -> dict[str, Any]:
    """Merge a single edition + RID package into schema-1 client_releases_json without clobbering siblings."""
    if edition not in VALID_EDITIONS:
        raise ValueError(f"Unsupported edition {edition!r}; expected one of {VALID_EDITIONS}.")

    if existing_raw and existing_raw.strip():
        parsed = json.loads(existing_raw)
        if not isinstance(parsed, dict):
            raise ValueError("Existing client_releases_json must be a JSON object.")
        manifest = copy.deepcopy(parsed)
    else:
        manifest = default_manifest()

    manifest["schema"] = 1
    manifest["required_version"] = version_rule

    editions = manifest.get("editions")
    if not isinstance(editions, dict):
        editions = {}
        manifest["editions"] = editions

    for ed_key in VALID_EDITIONS:
        if not isinstance(editions.get(ed_key), dict):
            editions[ed_key] = {
                "latest_version": "",
                "release_notes_url": DEFAULT_RELEASE_NOTES[ed_key],
                "packages": {},
            }

    ed_entry = editions[edition]
    if latest_version is not None:
        ed_entry["latest_version"] = latest_version
    elif "latest_version" not in ed_entry:
        ed_entry["latest_version"] = ""

    if release_notes_url:
        ed_entry["release_notes_url"] = release_notes_url
    elif not ed_entry.get("release_notes_url"):
        ed_entry["release_notes_url"] = DEFAULT_RELEASE_NOTES[edition]

    packages = ed_entry.get("packages")
    if not isinstance(packages, dict):
        packages = {}
        ed_entry["packages"] = packages

    packages[rid] = {"url": download_url, "sha256": sha256}
    return manifest


def upsert_char_setting(models, db: str, uid: int, password: str, key: str, value: str, description: str = "") -> None:
    ids = models.execute_kw(db, uid, password, "hp.settings", "search", [[("name", "=", key)]], {"limit": 1})
    if ids:
        models.execute_kw(db, uid, password, "hp.settings", "write", [ids, {"char_value": value}])
        print(f"Updated hp.settings.{key}")
    else:
        vals = {"name": key, "type": "char", "char_value": value, "description": description}
        models.execute_kw(db, uid, password, "hp.settings", "create", [vals])
        print(f"Created hp.settings.{key}")


def atomic_upsert_client_releases_json(
    models,
    db: str,
    uid: int,
    password: str,
    *,
    edition: str,
    rid: str,
    version_rule: str,
    download_url: str,
    sha256: str,
    latest_version: str | None = None,
    release_notes_url: str | None = None,
    max_attempts: int = 3,
) -> dict[str, Any]:
    """Read, merge-upsert, and write client_releases_json with optimistic concurrency retry."""
    last_manifest: dict[str, Any] = {}
    for attempt in range(1, max_attempts + 1):
        rows = models.execute_kw(
            db,
            uid,
            password,
            "hp.settings",
            "search_read",
            [[("name", "=", "client_releases_json")]],
            {"fields": ["id", "char_value", "write_date"], "limit": 1},
        )
        existing_raw = rows[0].get("char_value") if rows else None
        prior_write_date = rows[0].get("write_date") if rows else None

        manifest = merge_client_releases_manifest(
            existing_raw,
            edition=edition,
            rid=rid,
            version_rule=version_rule,
            download_url=download_url,
            sha256=sha256,
            latest_version=latest_version,
            release_notes_url=release_notes_url,
        )
        encoded = json.dumps(manifest, separators=(",", ":"))
        last_manifest = manifest

        if rows:
            rec_id = rows[0]["id"]
            if prior_write_date:
                current = models.execute_kw(
                    db,
                    uid,
                    password,
                    "hp.settings",
                    "read",
                    [[rec_id], ["write_date"]],
                )
                if current and current[0].get("write_date") != prior_write_date and attempt < max_attempts:
                    continue
            models.execute_kw(db, uid, password, "hp.settings", "write", [[rec_id], {"char_value": encoded}])
            print(f"Updated hp.settings.client_releases_json ({edition}/{rid})")
        else:
            vals = {
                "name": "client_releases_json",
                "type": "char",
                "char_value": encoded,
                "description": _DESCRIPTIONS["client_releases_json"],
            }
            models.execute_kw(db, uid, password, "hp.settings", "create", [vals])
            print(f"Created hp.settings.client_releases_json ({edition}/{rid})")
        return last_manifest

    raise RuntimeError("Concurrent modification prevented updating hp.settings.client_releases_json.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Publish a HackPDM client release to Odoo hp.settings.")
    parser.add_argument("version", help="Required client_version or range (e.g. '1.2.0', '>=1.2.0, <2.0.0')")
    parser.add_argument("download_url", help="Installer https:// URL or UNC network share path")
    parser.add_argument("sha256", help="Installer SHA-256 hex digest (64 hex chars)")
    parser.add_argument(
        "--latest-version",
        dest="latest_version",
        default=None,
        help="Optional recommended version (e.g. '1.2.0') for non-blocking update prompts",
    )
    parser.add_argument(
        "--edition",
        choices=VALID_EDITIONS,
        default="full",
        help="Client edition to update in client_releases_json (default: full)",
    )
    parser.add_argument(
        "--rid",
        default="win-x64",
        help="Target RuntimeIdentifier (e.g. win-x64, linux-x64, osx-arm64, osx-x64; default: win-x64)",
    )
    parser.add_argument(
        "--release-notes-url",
        dest="release_notes_url",
        default=None,
        help="Optional release notes https:// URL for this edition",
    )
    parser.add_argument(
        "--update-legacy-scalars",
        action="store_true",
        help="Also update legacy scalar keys (client_version, client_latest_version, client_download_url, client_download_sha256)",
    )
    return parser


def _parse_and_validate(argv: list[str] | None = None) -> argparse.Namespace:
    args = build_arg_parser().parse_args(argv)

    args.version = args.version.strip()
    args.download_url = args.download_url.strip()
    args.sha256 = args.sha256.strip().lower()
    args.latest_version = args.latest_version.strip() if args.latest_version else None
    args.rid = args.rid.strip().lower()
    args.release_notes_url = args.release_notes_url.strip() if args.release_notes_url else None

    if not args.version or not re.fullmatch(r"[0-9.<>=,\s\-;]+", args.version):
        sys.exit(f"Invalid version or range '{args.version}' (e.g. '1.2.0', '>=1.2.0, <2.0.0', or '1.1.0 - 1.3.0')")
    if args.latest_version is not None and not re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", args.latest_version):
        sys.exit(f"Invalid --latest-version '{args.latest_version}' (expected e.g. '1.2.0')")
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        sys.exit(f"Invalid SHA-256 '{args.sha256}' (expected 64 lowercase hex characters)")
    if not (args.download_url.startswith("https://") or args.download_url.startswith("\\\\")):
        sys.exit("download_url must be an https:// URL or UNC network share path (\\\\server\\share\\...)")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", args.rid):
        sys.exit(f"Invalid --rid '{args.rid}' (expected e.g. 'win-x64', 'linux-x64', 'osx-arm64')")
    if args.release_notes_url is not None and not args.release_notes_url.startswith("https://"):
        sys.exit("--release-notes-url must start with https://")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_and_validate(argv)
    url = os.environ["ODOO_URL"].rstrip("/")
    db = os.environ["ODOO_DB"]
    user = os.environ["ODOO_USER"]
    password = os.environ["ODOO_PASSWORD"]

    uid = xmlrpc.client.ServerProxy(f"{url}/xmlrpc/2/common", allow_none=True).authenticate(db, user, password, {})
    if not uid:
        sys.exit("Odoo authentication failed")
    models = xmlrpc.client.ServerProxy(f"{url}/xmlrpc/2/object", allow_none=True)

    atomic_upsert_client_releases_json(
        models,
        db,
        uid,
        password,
        edition=args.edition,
        rid=args.rid,
        version_rule=args.version,
        download_url=args.download_url,
        sha256=args.sha256,
        latest_version=args.latest_version,
        release_notes_url=args.release_notes_url,
    )

    if args.update_legacy_scalars:
        updates = [
            ("client_version", args.version),
            *([] if args.latest_version is None else [("client_latest_version", args.latest_version)]),
            ("client_download_url", args.download_url),
            ("client_download_sha256", args.sha256),
        ]
        for key, value in updates:
            upsert_char_setting(models, db, uid, password, key, value, _DESCRIPTIONS[key])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
