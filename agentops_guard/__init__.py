"""AgentOps Guard v1.1.0 — Unified Local AI-Agent Security, MCP Policy & FinOps Firewall Proxy.

Combines AgentShield v1.1.0 (72 OWASP LLM rules, HTTP 403 block), pure-stdlib MCP `tools/call`
policy enforcement (`MCP_POLICY_BLOCKED`), per-session spend-velocity & consecutive tool-loop
circuit-breaker (`HTTP 429` + `Retry-After`), and TokenForge Pro (SQLite WAL hard USD caps)
in one pure-stdlib loopback gateway.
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
from .mcp_tool_policy import (
    MCPPolicyConfig,
    SpendVelocityBreaker,
    canonical_tool_signature,
    evaluate_mcp_tool_call,
    extract_mcp_tool_calls,
)

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "FirewallConfig",
    "FirewallAuditLedger",
    "AgentOpsFirewallServer",
    "inspect_outbound_payload",
    "render_firewall_telemetry_html",
    "scrub_pii",
    "MCPPolicyConfig",
    "SpendVelocityBreaker",
    "evaluate_mcp_tool_call",
    "extract_mcp_tool_calls",
    "canonical_tool_signature",
    "LicenseStatus",
    "verify_license_key",
    "sign_license_hmac",
    "sign_license_ed25519",
    "require_tier",
]
