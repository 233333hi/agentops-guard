"""Repo-local pure-stdlib engine loader for standalone AgentOps Guard."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Tuple


def ensure_engines_on_path() -> None:
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)


def load_engines() -> Tuple[Any, ...]:
    ensure_engines_on_path()
    from agentshield.scanner import audit_mcp_manifest, scan_text  # type: ignore
    from tokenforge.budget_proxy import (  # type: ignore
        BudgetConfig,
        BudgetLedger,
        _extract_actual_usage,
        estimate_request_cost,
    )
    from tokenforge.pricing import calculate_call_cost, resolve_model_rate  # type: ignore

    return (
        scan_text,
        audit_mcp_manifest,
        BudgetConfig,
        BudgetLedger,
        estimate_request_cost,
        calculate_call_cost,
        resolve_model_rate,
        _extract_actual_usage,
    )
