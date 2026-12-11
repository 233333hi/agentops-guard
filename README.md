# AgentOps Guard v1.1.0: Local AI-Agent Security, MCP Policy (HTTP 403) + Velocity/Budget (HTTP 429) Firewall

![AgentOps Guard Banner](docs/assets/agentops-github-og-1280x640.png)

![AgentOps Guard Live Demo](docs/assets/agentops_firewall_demo.gif)

**One zero-dependency loopback (`127.0.0.1`) proxy that stops prompt-injection, unsafe MCP `tools/call` arguments (`HTTP 403`), runaway spend velocity, and stuck identical tool-call loops (`HTTP 429` + `Retry-After`) before any request leaves your host.**

## Why One Dual-Gate Firewall?

Running autonomous coding or MCP agents without pre-request gates exposes three failure modes I hit immediately:
1. **MCP `tools/call` Policy Gate (`mcp_tool_policy.py`, *new in v1.1.0* · `HTTP 403 MCP_POLICY_BLOCKED`)**: Inspects JSON-RPC 2.0 `tools/call` payloads locally in under `0.2 ms` — enforces tool-name allowlists/denylists and blocks `../` path traversal, shell command chaining (`&&`, `||`, `; rm`, `| sh`, `$(...)`), `.env` / environment dumps, and unauthorized external webhook hosts with PII-scrubbed SQLite WAL audit trails.
2. **OWASP LLM Security Gate (`Gate 1: HTTP 403 AGENTSHIELD_BLOCKED`)**: Stops prompt injection, MCP `<IMPORTANT>` tool poisoning, invisible Unicode Tags (`U+E0000`), Trojan Source BiDi controls, Base64 smuggling, and accidental credential exfiltration in **`0.136 ms` avg / `0.181 ms` p95** before upstream transmission.
3. **Spend-Velocity, Loop & Hard Budget Caps (`Gate 2: HTTP 429` + `Retry-After`)**: Halts consecutive identical tool-call infinite loops (`TOOL_LOOP_BREAKER_TRIPPED`, default limit `3`), rolling 60-second per-session spend bursts (`SPEND_VELOCITY_EXCEEDED`), and hard per-session / daily UTC SQLite WAL USD caps (`BUDGET_CAP_EXCEEDED`) across 28 built-in LLM rates before hitting your card.

## Verified Benchmarks (Pure Python Stdlib, Zero Core Deps)

| Benchmark | Verified Result | Notes |
|---|---:|---|
| **Gate 1 Security & MCP Policy Latency** | **`< 0.2 ms` avg** | 72 OWASP LLM rules + pure-stdlib JSON-RPC 2.0 `tools/call` policy |
| **Upstream Isolation Proof** | **`upstream_hits == 1`** | Clean `200` forwarded; `403` & `429` never hit upstream |
| **Loop & Velocity 429 Headers** | **`HTTP 429` + `Retry-After`** | Halts stuck tool loops & spend bursts before draining daily budget |
| **Network Posture** | **Loopback `127.0.0.1` Only** | Hard-refuses `0.0.0.0` bind; zero telemetry |
| **Audit Hygiene** | **PII-Scrubbed SQLite WAL** | Auto-redacts emails, credentials & long numbers |

## 30-Second Quickstart

```bash
pip install -e .

# 1. Run built-in loopback E2E self-test (200 ALLOW + 403 SECURITY/MCP + 429 LOOP/VELOCITY/BUDGET)
python -m agentops_guard.cli self-test

# 2. Audit an MCP JSON-RPC 2.0 tools/call payload offline
python -m agentops_guard.cli audit-mcp --tool read_file --args-json '{"path":"../../.env"}' --allow-tools read_file,search_code

# 3. Generate a zero-CDN interactive HTML Firewall Telemetry Report
python -m agentops_guard.cli report --demo --html examples/firewall_telemetry_demo.html

# 4. Start the local loopback Dual-Gate Firewall Proxy
python -m agentops_guard.cli serve --port 8420 --session-cap 2.00 --daily-cap 10.00 --minute-cap 1.00 --max-tool-repeats 3 --fail-on HIGH
```

## Commercial Enterprise Bundle (Team & Org Unlimited)

![AgentOps Guard Feature Card](docs/assets/agentops-feature-1200x675.png)

Need commercial team/org distribution rights, offline Ed25519 `AGOPS` licensing, bundled `AgentShield Pro v1.1.0` + `TokenForge Pro v1.1.0` CI/MCP policy packs, and a 14-day refund policy?
- **AgentOps Guard v1.1.0 Bundle ($129 Team [5 seats] · $299 Org Unlimited):** [https://lllooo165.itch.io/agentops-guard](https://lllooo165.itch.io/agentops-guard)
- **Standalone AgentShield Pro ($19 / $49 / $149):** [https://lllooo165.itch.io/agentshield-pro](https://lllooo165.itch.io/agentshield-pro)
- **Standalone TokenForge Pro ($29 / $79 / $199):** [https://lllooo165.itch.io/tokenforge-pro](https://lllooo165.itch.io/tokenforge-pro)
- **Try Live Firewall & MCP Policy Sandbox:** [https://caliperdev.site/playgrounds/agentops_firewall_sandbox.html](https://caliperdev.site/playgrounds/agentops_firewall_sandbox.html)
- **AI Developer Tools Portal & Pricing:** [https://caliperdev.site/devtools.html](https://caliperdev.site/devtools.html) · [https://caliperdev.site/pricing.html](https://caliperdev.site/pricing.html)

## License

MIT License (see [LICENSE](LICENSE)).
