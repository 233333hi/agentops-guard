"""AgentShield MCP & CI Security Suite.

Ultra-fast, zero-dependency core security scanner for AI agents, MCP servers,
LLM prompts, tool manifests, Python AST code, and software supply chains.
"""

from __future__ import annotations

__version__ = "1.0.0"
__product_id__ = "agentshield-pro"

from .rules import OWASP_LLM_CATALOG, Finding, Rule, RULES, get_rule, list_rules
from .scanner import (
    ScanResult,
    audit_mcp_manifest,
    audit_supply_chain,
    scan_file,
    scan_path,
    scan_text,
)
from .license_verifier import (
    LicenseStatus,
    TIER_FEATURES,
    verify_license,
)

__all__ = [
    "__version__",
    "__product_id__",
    "OWASP_LLM_CATALOG",
    "Rule",
    "Finding",
    "RULES",
    "get_rule",
    "list_rules",
    "ScanResult",
    "scan_text",
    "scan_file",
    "scan_path",
    "audit_mcp_manifest",
    "audit_supply_chain",
    "LicenseStatus",
    "TIER_FEATURES",
    "verify_license",
]
