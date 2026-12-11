"""TokenForge Pro — AI Agent FinOps Analyzer & Hard Budget Circuit-Breaker Proxy.

Pure Python 3.10+ standard library core. Zero external runtime dependencies, zero telemetry.
"""

from .analyzer import (
    FinOpsReport,
    analyze_events,
    analyze_jsonl_file,
    generate_synthetic_trajectory,
)
from .budget_proxy import BudgetConfig, BudgetLedger, BudgetProxyServer
from .cache_and_routing_optimizer import (
    DEFAULT_ROUTING_TIERS,
    RoutingTierSpec,
    optimize_multi_model_routing,
    run_optimizer_bundle,
    simulate_prompt_cache,
    simulate_runaway_blast_radius,
)
from .license_verifier import (
    LicenseStatus,
    require_tier,
    sign_license_ed25519,
    sign_license_hmac,
    verify_license_key,
)
from .pricing import (
    MODEL_PRICING,
    ModelRate,
    calculate_call_cost,
    load_custom_pricing,
    resolve_model_rate,
)
from .reporter import format_terminal_report, render_finops_html

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "MODEL_PRICING",
    "ModelRate",
    "resolve_model_rate",
    "calculate_call_cost",
    "load_custom_pricing",
    "FinOpsReport",
    "analyze_events",
    "analyze_jsonl_file",
    "generate_synthetic_trajectory",
    "BudgetConfig",
    "BudgetLedger",
    "BudgetProxyServer",
    "DEFAULT_ROUTING_TIERS",
    "RoutingTierSpec",
    "simulate_prompt_cache",
    "simulate_runaway_blast_radius",
    "optimize_multi_model_routing",
    "run_optimizer_bundle",
    "LicenseStatus",
    "verify_license_key",
    "sign_license_hmac",
    "sign_license_ed25519",
    "require_tier",
    "format_terminal_report",
    "render_finops_html",
]
