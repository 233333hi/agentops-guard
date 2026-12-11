# AgentOps Guard — Unified Local AI-Agent Security (HTTP 403) + Hard Budget (HTTP 429) Firewall

![AgentOps Guard Banner](docs/assets/agentops-github-og-1280x640.png)

![AgentOps Guard Live Demo](docs/assets/agentops_firewall_demo.gif)

**One zero-dependency loopback (`127.0.0.1`) proxy that stops BOTH prompt-injection / secret-exfiltration attacks (`HTTP 403 AGENTSHIELD_BLOCKED`) AND runaway API token cost loops (`HTTP 429 BUDGET_CAP_EXCEEDED`) BEFORE any request leaves your host.**

## Why One Dual-Gate Firewall?

Shipping autonomous AI coding, support, or MCP agents without pre-request guardrails exposes two immediate production failure modes:
1. **Security Exploits (`Gate 1 — HTTP 403 AGENTSHIELD_BLOCKED`)**: Prompt injection, MCP `<IMPORTANT>` tool poisoning, invisible Unicode Tags (`U+E0000`), Trojan Source BiDi controls, Base64 smuggling, and accidental secret/credential exfiltration — stopped in **`0.136 ms` avg / `0.181 ms` p95** BEFORE upstream transmission.
2. **Runaway API Spend (`Gate 2 — HTTP 429 BUDGET_CAP_EXCEEDED`)**: Infinite retry loops and uncached context blowups burning `$500–$5,000` overnight — halted atomically via SQLite WAL per-session, daily UTC, and per-minute velocity USD caps across 28 built-in LLM rates BEFORE hitting your card.

## Verified Benchmarks (Pure Python Stdlib, Zero Core Deps)

| Benchmark | Verified Result | Notes |
|---|---:|---|
| **Gate 1 Security Latency** | **`0.136 ms` avg / `0.181 ms` p95** | 72 OWASP LLM rules + MCP schema inspector |
| **Upstream Isolation Proof** | **`upstream_hits == 1`** | Clean `200` forwarded; `403` & `429` never hit upstream |
| **Network Posture** | **Loopback `127.0.0.1` Only** | Hard-refuses `0.0.0.0` bind; zero telemetry |
| **Telemetry & Audit Hygiene** | **PII-Scrubbed SQLite WAL** | Auto-redacts emails, credentials & long numbers |

## 30-Second Quickstart

```bash
pip install -e .

# 1. Run built-in loopback E2E self-test (200 ALLOW + 403 SECURITY + 429 BUDGET)
python -m agentops_guard.cli self-test

# 2. Generate a zero-CDN interactive HTML Firewall Telemetry Report
python -m agentops_guard.cli report --demo --html examples/firewall_telemetry_demo.html

# 3. Start the local loopback Dual-Gate Firewall Proxy
python -m agentops_guard.cli serve --port 8420 --session-cap 2.00 --daily-cap 10.00 --minute-cap 1.00 --fail-on HIGH
```

## Commercial Enterprise Bundle (Team & Org Unlimited)

![AgentOps Guard Feature Card](docs/assets/agentops-feature-1200x675.png)

Need commercial team/org distribution rights, offline Ed25519 `AGOPS` licensing, bundled `AgentShield Pro` + `TokenForge Pro` CI/MCP policy packs, and 14-day refund protection?
- **AgentOps Guard Enterprise Bundle ($129 Team [5 seats] · $299 Org Unlimited — Live Paid Checkout):** [https://lllooo165.itch.io/agentops-guard](https://lllooo165.itch.io/agentops-guard)
- **Standalone AgentShield Pro ($19 / $49 / $149):** [https://lllooo165.itch.io/agentshield-pro](https://lllooo165.itch.io/agentshield-pro)
- **Standalone TokenForge Pro ($29 / $79 / $199):** [https://lllooo165.itch.io/tokenforge-pro](https://lllooo165.itch.io/tokenforge-pro)
- **Try Live Firewall Sandbox:** [https://caliperdev.site/playgrounds/agentops_firewall_sandbox.html](https://caliperdev.site/playgrounds/agentops_firewall_sandbox.html)
- **Official Storefront & Pricing:** [https://caliperdev.site/pricing.html](https://caliperdev.site/pricing.html)

## License

MIT License — see [LICENSE](LICENSE).
