"""Reusable E2E test harness modules for HackPDM Odoo server tests."""

from tests.e2e.harness.config import E2EConfig
from tests.e2e.harness.docker_stack import EphemeralOdooStack
from tests.e2e.harness.odoo_rpc import (
    AuthenticatedSession,
    OdooJsonRpcClient,
    OdooRpcFault,
)
from tests.e2e.harness.reporting import (
    E2ERunner,
    E2ESuiteReport,
    E2ETestCaseResult,
    TestRegistry,
    feature,
    tier,
)
from tests.e2e.harness.seed_e2e import SeededUser, SeededVault, seed_vault

__all__ = [
    "AuthenticatedSession",
    "E2EConfig",
    "E2ERunner",
    "E2ESuiteReport",
    "E2ETestCaseResult",
    "EphemeralOdooStack",
    "OdooJsonRpcClient",
    "OdooRpcFault",
    "SeededUser",
    "SeededVault",
    "TestRegistry",
    "feature",
    "seed_vault",
    "tier",
]
