"""Unit tests for deploy/publish_client_release.py manifest merge and CLI parsing."""

from __future__ import annotations

import json
import unittest

from deploy.publish_client_release import (
    _parse_and_validate,
    merge_client_releases_manifest,
)


_SHA_LITE = "a" * 64
_SHA_FULL = "b" * 64
_SHA_MAC = "c" * 64


class PublishClientReleaseTests(unittest.TestCase):
    def test_merge_preserves_other_edition_and_other_rids(self) -> None:
        m1 = merge_client_releases_manifest(
            None,
            edition="lite",
            rid="win-x64",
            version_rule=">=1.2.0, <2.0.0",
            download_url="https://github.com/moonxbears/wyrmpdm-lite/releases/download/v1.2.0/HackPDM-Lite-1.2.0-win-x64-setup.exe",
            sha256=_SHA_LITE,
            latest_version="1.2.0",
        )
        m2 = merge_client_releases_manifest(
            json.dumps(m1),
            edition="full",
            rid="win-x64",
            version_rule=">=1.2.0, <2.0.0",
            download_url="https://github.com/moonxbears/wyrmpdm-full/releases/download/v1.2.0/HackPDM-1.2.0-win-x64-setup.exe",
            sha256=_SHA_FULL,
            latest_version="1.2.0",
        )
        m3 = merge_client_releases_manifest(
            json.dumps(m2),
            edition="full",
            rid="osx-arm64",
            version_rule=">=1.2.0, <2.0.0",
            download_url="https://github.com/moonxbears/wyrmpdm-full/releases/download/v1.2.0/HackPDM-1.2.0-osx-arm64.tar.gz",
            sha256=_SHA_MAC,
            latest_version="1.2.0",
        )

        self.assertEqual(m3["schema"], 1)
        self.assertEqual(m3["editions"]["lite"]["packages"]["win-x64"]["sha256"], _SHA_LITE)
        self.assertEqual(m3["editions"]["full"]["packages"]["win-x64"]["sha256"], _SHA_FULL)
        self.assertEqual(m3["editions"]["full"]["packages"]["osx-arm64"]["sha256"], _SHA_MAC)

    def test_cli_parses_edition_rid_and_legacy_flag(self) -> None:
        args = _parse_and_validate([
            ">=1.2.0, <2.0.0",
            "https://github.com/moonxbears/wyrmpdm-lite/releases/download/v1.2.0/HackPDM-Lite-1.2.0-linux-x64.tar.gz",
            _SHA_LITE,
            "--latest-version", "1.2.0",
            "--edition", "lite",
            "--rid", "linux-x64",
            "--update-legacy-scalars",
        ])
        self.assertEqual(args.edition, "lite")
        self.assertEqual(args.rid, "linux-x64")
        self.assertEqual(args.latest_version, "1.2.0")
        self.assertTrue(args.update_legacy_scalars)


if __name__ == "__main__":
    unittest.main()
