"""AgentOps Guard — Unified Local AI-Agent Security & FinOps Firewall Proxy.

Combines AgentShield v1.0.1 (72 OWASP LLM rules, HTTP 403 block) and TokenForge Pro
(SQLite WAL hard USD caps, HTTP 429 block) in one pure-stdlib loopback gateway.
"""

from .firewall_proxy import (
    AgentOpsFirewallServer,
    FirewallAuditLedger,
    FirewallConfig,
    inspect_outbound_payload,
    render_firewall_telemetry_html,
    scrub_pii,
)
from .license_verifier import (
    LicenseStatus,
    require_tier,
    sign_license_ed25519,
    sign_license_hmac,
    verify_license_key,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "FirewallConfig",
    "FirewallAuditLedger",
    "AgentOpsFirewallServer",
    "inspect_outbound_payload",
    "render_firewall_telemetry_html",
    "scrub_pii",
    "LicenseStatus",
    "verify_license_key",
    "sign_license_hmac",
    "sign_license_ed25519",
    "require_tier",
]
