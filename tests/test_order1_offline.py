"""Offline validation for Order 1 wyrmpdm-odoo hardening without a live Odoo server."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import py_compile
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
ADDON_MODELS = REPO_ROOT / "addons" / "hackpdm" / "models"


def _load_link_or_copy():
    """Extract _link_or_copy from hp_upload.py without requiring Odoo runtime imports."""
    src = (ADDON_MODELS / "hp_upload.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    func_node = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_link_or_copy"
    )
    ns: dict[str, object] = {
        "os": os,
        "secrets": __import__("secrets"),
        "shutil": __import__("shutil"),
        "_remove_file": lambda p: os.remove(p) if os.path.exists(p) else None,
    }
    mod = ast.Module(body=[func_node], type_ignores=[])
    exec(compile(mod, str(ADDON_MODELS / "hp_upload.py"), "exec"), ns)
    return ns["_link_or_copy"]


class Order1OfflineTests(unittest.TestCase):

    def test_link_or_copy_does_not_overwrite_existing_target_on_file_exists_error(self) -> None:
        _link_or_copy = _load_link_or_copy()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "spool"
            dst = Path(tmp) / "target"
            src.write_bytes(b"new-attacker-or-dup-bytes")
            dst.write_bytes(b"original-content")

            with patch("os.link", side_effect=FileExistsError("already exists")):
                _link_or_copy(str(src), str(dst))

            self.assertEqual(dst.read_bytes(), b"original-content")
            self.assertEqual(len(list(Path(tmp).glob("target.tmp.*"))), 0)

    def test_link_or_copy_cross_device_oserror_copies_atomically_without_tmp_leftovers(self) -> None:
        _link_or_copy = _load_link_or_copy()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "spool"
            dst = Path(tmp) / "target"
            src.write_bytes(b"payload-12345")

            with patch("os.link", side_effect=OSError("EXDEV cross-device link")):
                _link_or_copy(str(src), str(dst))

            self.assertEqual(dst.read_bytes(), b"payload-12345")
            self.assertEqual(len(list(Path(tmp).glob("target.tmp.*"))), 0)

    def test_backup_sh_quiesces_odoo_and_dumps_filestore_before_pg_dump(self) -> None:
        backup_sh = (REPO_ROOT / "deploy" / "backup.sh").read_text(encoding="utf-8")
        non_comment = "\n".join(line for line in backup_sh.splitlines() if not line.lstrip().startswith("#"))
        for token in ("QUIESCE_ODOO", "trap cleanup_quiesce EXIT", "docker pause", "docker unpause"):
            self.assertIn(token, non_comment)
        self.assertLess(non_comment.index("filestore.tar.gz"), non_comment.index("pg_dump"))

    def test_docker_compose_prod_hardening(self) -> None:
        compose = (REPO_ROOT / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
        for token in (
            "ODOO_RC: /tmp/.odoo-prod.conf",
            "list_db = False",
            "gevent_port = 8072",
            "--gevent-port=8072",
            '"8072"',
        ):
            self.assertIn(token, compose)

    def test_all_hackpdm_addon_python_files_compile(self) -> None:
        for py_file in (REPO_ROOT / "addons" / "hackpdm").rglob("*.py"):
            py_compile.compile(str(py_file), doraise=True)


if __name__ == "__main__":
    unittest.main()
