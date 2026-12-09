"""Unit and E2E test suites for wyrmpdm-odoo."""

from __future__ import annotations

from pathlib import Path
import unittest


def load_tests(loader: unittest.TestLoader, standard_tests: unittest.TestSuite, pattern: str) -> unittest.TestSuite:
    """Discover offline unit tests in tests/ without descending into live-Odoo tests/e2e/."""
    tests_dir = Path(__file__).resolve().parent
    repo_root = tests_dir.parent
    suite = unittest.TestSuite()
    for path in sorted(tests_dir.glob(pattern or "test_*.py")):
        if path.is_file():
            rel_mod = path.relative_to(repo_root).with_suffix("")
            mod_name = ".".join(rel_mod.parts)
            suite.addTests(loader.loadTestsFromName(mod_name))
    return suite
