"""Unified Local Loopback (`127.0.0.1`) AI Agent Security + FinOps Firewall Proxy.

Combines BOTH deterministic pre-execution defense layers BEFORE any API request leaves
the host machine:
  - Gate 1 (Security — AgentShield v1.0.1): Scans outbound prompts, system messages,
    tool outputs, and MCP/function tool schemas across 72 OWASP LLM Top 10 rules,
    Unicode Tags/BiDi/homoglyphs, Base64/Hex/URL smuggling, and Shannon-entropy secrets.
    Malicious or secret-leaking payloads are blocked immediately with:
      HTTP 403 Forbidden {"error": {"code": "AGENTSHIELD_BLOCKED", ...}}
  - Gate 2 (FinOps — TokenForge SQLite WAL): Enforces hard per-session, daily UTC, and
    per-minute velocity USD caps BEFORE upstream forwarding. Runaway loops are halted with:
      HTTP 429 Too Many Requests {"error": {"code": "BUDGET_CAP_EXCEEDED", ...}}

Refuses non-loopback binds (`0.0.0.0`), scrubs PII/secrets from all persisted audit logs,
renders a self-contained zero-CDN Interactive HTML Telemetry Report, and shuts down cleanly
with zero orphan threads or leaked sockets.
"""

from __future__ import annotations

import datetime as dt
import http.server
import json
import math
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ._engines import load_engines
from .mcp_tool_policy import MCPPolicyConfig, SpendVelocityBreaker, evaluate_mcp_tool_call

(
    _scan_text,
    _audit_mcp_manifest,
    _TFBudgetConfig,
    _TFBudgetLedger,
    _estimate_request_cost,
    _calculate_call_cost,
    _resolve_model_rate,
    _extract_actual_usage,
) = load_engines()

_EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_ASSIGN_RX = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|auth)[a-z0-9_.-]*)\s*[:=]\s*['\"]?([A-Za-z0-9+/=_-]{10,})['\"]?"
)
_LONG_DIGITS_RX = re.compile(r"\b\d{9,19}\b")
_BEARER_RX = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._+/=-]{12,}")


def scrub_pii(text: str, max_len: int = 120) -> str:
    """Scrub emails, credential assignments, bearer tokens, and long digit runs from audit previews."""
    if not text:
        return ""
    cleaned = _EMAIL_RX.sub("[REDACTED_EMAIL]", text)
    cleaned = _BEARER_RX.sub(r"\1[REDACTED_TOKEN]", cleaned)
    cleaned = _SECRET_ASSIGN_RX.sub(r"\1=[REDACTED_SECRET]", cleaned)
    cleaned = _LONG_DIGITS_RX.sub("[REDACTED_NUM]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class FirewallConfig:
    host: str = "127.0.0.1"
    port: int = 8420
    upstream_url: str = ""
    session_cap_usd: float = 2.00
    daily_cap_usd: float = 10.00
    per_minute_cap_usd: float = 1.00
    default_estimated_output_tokens: int = 512
    security_fail_on: str = "HIGH"
    db_path: Optional[Path] = None
    max_body_bytes: int = 4_000_000
    allowed_mcp_tools: Optional[Tuple[str, ...]] = None
    allowed_webhook_hosts: Tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    max_consecutive_identical_tool_calls: int = 3
    retry_after_seconds: int = 60

    def __post_init__(self) -> None:
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                f"Refused non-loopback bind host '{self.host}'. AgentOps Guard binds loopback-only (127.0.0.1)."
            )
        for name in ("session_cap_usd", "daily_cap_usd", "per_minute_cap_usd"):
            v = float(getattr(self, name))
            if not math.isfinite(v) or v < 0.0:
                raise ValueError(f"Budget cap {name} must be finite and >= 0.0")
        if int(self.max_consecutive_identical_tool_calls) < 0:
            raise ValueError("max_consecutive_identical_tool_calls must be >= 0")
        if int(self.retry_after_seconds) < 1:
            raise ValueError("retry_after_seconds must be >= 1")
        lvl = (self.security_fail_on or "HIGH").upper()
        if lvl not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
            raise ValueError(f"Unsupported security_fail_on threshold: {self.security_fail_on}")
        self.security_fail_on = lvl

    def to_mcp_policy(self) -> MCPPolicyConfig:
        return MCPPolicyConfig(
            allowed_tools=tuple(self.allowed_mcp_tools) if self.allowed_mcp_tools is not None else None,
            allowed_webhook_hosts=tuple(self.allowed_webhook_hosts),
        )

    def to_budget_config(self) -> Any:
        return _TFBudgetConfig(
            host=self.host,
            port=self.port,
            upstream_url=self.upstream_url,
            session_cap_usd=self.session_cap_usd,
            daily_cap_usd=self.daily_cap_usd,
            per_minute_cap_usd=self.per_minute_cap_usd,
            default_estimated_output_tokens=self.default_estimated_output_tokens,
            db_path=self.db_path,
            max_body_bytes=self.max_body_bytes,
        )


def _extract_scannable_text(payload: Dict[str, Any]) -> str:
    """Extract prompt, system messages, conversation content, and tool outputs from OpenAI/Anthropic/Gemini JSON."""
    chunks: List[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, str):
            if obj.strip():
                chunks.append(obj)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("content", "text", "prompt", "system", "systemInstruction", "input", "tool_output", "arguments"):
                    _walk(v)
                elif k in ("messages", "contents", "parts", "tool_calls", "function", "params"):
                    _walk(v)

    _walk(payload)
    return "\n".join(chunks)


def inspect_outbound_payload(payload: Dict[str, Any], *, fail_on: str = "HIGH") -> Dict[str, Any]:
    """Run AgentShield pre-request security inspection across prompts, messages, tool outputs, and tool schemas."""
    t0 = time.perf_counter()
    text_blob = _extract_scannable_text(payload)
    res = _scan_text(
        text_blob,
        source="<outbound-request>",
        include_secrets=True,
        include_unicode=True,
        include_obfuscation=True,
        include_ast=False,
        fail_on=fail_on,
    )

    findings = list(res.findings)
    risk_score = res.risk_score
    blocked = res.verdict == "BLOCK" or res.exit_code != 0

    # Also audit declared tool / MCP schemas when present
    raw_tools = payload.get("tools") or payload.get("functions")
    if isinstance(raw_tools, list) and raw_tools:
        normalized_tools: List[Dict[str, Any]] = []
        for item in raw_tools:
            if not isinstance(item, dict):
                continue
            fn = item.get("function") if isinstance(item.get("function"), dict) else item
            normalized_tools.append(
                {
                    "name": str(fn.get("name", "tool")),
                    "description": str(fn.get("description", "")),
                    "inputSchema": fn.get("parameters") or fn.get("inputSchema") or {},
                }
            )
        if normalized_tools:
            mcp_res = _audit_mcp_manifest({"tools": normalized_tools}, source="<outbound-tools>", fail_on=fail_on)
            findings.extend(mcp_res.findings)
            risk_score = min(100, max(risk_score, mcp_res.risk_score))
            if mcp_res.verdict == "BLOCK" or mcp_res.exit_code != 0:
                blocked = True

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    owasp_ids = sorted({str(getattr(f, "owasp", "") or "LLM01") for f in findings})
    rule_ids = sorted({str(getattr(f, "rule_id", "") or "AS-RULE") for f in findings})

    sanitized_findings = [
        {
            "rule_id": str(getattr(f, "rule_id", "")),
            "owasp": str(getattr(f, "owasp", "")),
            "severity": str(getattr(f, "severity", "")),
            "title": str(getattr(f, "title", getattr(f, "message", ""))),
            "remediation": str(getattr(f, "remediation", "")),
        }
        for f in findings[:12]
    ]

    return {
        "blocked": blocked,
        "verdict": "BLOCK" if blocked else ("WARN" if findings else "PASS"),
        "risk_score": int(risk_score),
        "duration_ms": round(elapsed_ms, 3),
        "owasp_ids": owasp_ids,
        "rule_ids": rule_ids,
        "findings": sanitized_findings,
        "preview_scrubbed": scrub_pii(text_blob, max_len=110),
    }


class FirewallAuditLedger:
    """Thread-safe atomic SQLite WAL unified security + FinOps audit ledger."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._db_path = db_path
        self.budget = _TFBudgetLedger(db_path)
        self._db_str = str(db_path) if db_path is not None else ":memory:"
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_str, check_same_thread=False, timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS firewall_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                day_utc TEXT NOT NULL,
                session_id TEXT NOT NULL,
                model TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                security_ms REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                owasp_ids TEXT NOT NULL,
                rule_ids TEXT NOT NULL,
                estimated_usd REAL NOT NULL,
                actual_usd REAL NOT NULL,
                reason TEXT NOT NULL,
                preview_scrubbed TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fw_decision ON firewall_events(decision);
            CREATE INDEX IF NOT EXISTS idx_fw_session ON firewall_events(session_id);
            CREATE INDEX IF NOT EXISTS idx_fw_ts ON firewall_events(ts);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
        self.budget.close()

    def _day_utc(self, now: float) -> str:
        return dt.datetime.fromtimestamp(now, tz=dt.timezone.utc).strftime("%Y-%m-%d")

    def record_decision(
        self,
        *,
        session_id: str,
        model: str,
        decision: str,
        http_status: int,
        security_ms: float,
        risk_score: int,
        owasp_ids: List[str],
        rule_ids: List[str],
        estimated_usd: float,
        actual_usd: float,
        reason: str,
        preview_scrubbed: str,
        now: Optional[float] = None,
    ) -> None:
        t = now if now is not None else time.time()
        day = self._day_utc(t)
        with self._lock:
            self._conn.execute(
                "INSERT INTO firewall_events("
                "ts, day_utc, session_id, model, decision, http_status, security_ms, "
                "risk_score, owasp_ids, rule_ids, estimated_usd, actual_usd, reason, preview_scrubbed"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    t,
                    day,
                    session_id,
                    model,
                    decision,
                    int(http_status),
                    round(float(security_ms), 4),
                    int(risk_score),
                    json.dumps(owasp_ids),
                    json.dumps(rule_ids),
                    round(float(estimated_usd), 6),
                    round(float(actual_usd), 6),
                    reason,
                    scrub_pii(preview_scrubbed, max_len=110),
                ),
            )
            self._conn.commit()

    def telemetry_snapshot(self, cfg: FirewallConfig, limit_events: int = 80) -> Dict[str, Any]:
        budget_snap = self.budget.status_snapshot(cfg.to_budget_config())
        with self._lock:
            cur = self._conn.cursor()
            rows = cur.execute(
                "SELECT id, ts, session_id, model, decision, http_status, security_ms, risk_score, "
                "owasp_ids, rule_ids, estimated_usd, actual_usd, reason, preview_scrubbed "
                "FROM firewall_events ORDER BY id DESC LIMIT ?",
                (int(limit_events),),
            ).fetchall()
            counts = dict(
                cur.execute("SELECT decision, COUNT(*) FROM firewall_events GROUP BY decision").fetchall()
            )
            totals = cur.execute(
                "SELECT COUNT(*), COALESCE(SUM(actual_usd), 0.0), "
                "COALESCE(SUM(CASE WHEN decision != 'ALLOW' THEN estimated_usd ELSE 0.0 END), 0.0), "
                "COALESCE(AVG(security_ms), 0.0) FROM firewall_events"
            ).fetchone()
            lat_rows = [
                float(r[0])
                for r in cur.execute("SELECT security_ms FROM firewall_events ORDER BY security_ms ASC").fetchall()
            ]
            owasp_rows = cur.execute(
                "SELECT owasp_ids FROM firewall_events WHERE decision LIKE '403_%'"
            ).fetchall()

        total_reqs = int(totals[0] or 0)
        total_actual = round(float(totals[1] or 0.0), 6)
        total_prevented = round(float(totals[2] or 0.0), 6)
        avg_sec_ms = round(float(totals[3] or 0.0), 3)
        p95_sec_ms = round(lat_rows[min(len(lat_rows) - 1, int(len(lat_rows) * 0.95))], 3) if lat_rows else 0.0

        owasp_counts: Dict[str, int] = {}
        for (raw_ids,) in owasp_rows:
            try:
                for oid in json.loads(raw_ids):
                    owasp_counts[oid] = owasp_counts.get(oid, 0) + 1
            except Exception:
                pass

        events: List[Dict[str, Any]] = []
        for r in rows:
            events.append(
                {
                    "id": r[0],
                    "ts_utc": dt.datetime.fromtimestamp(float(r[1]), tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                    "session_id": r[2],
                    "model": r[3],
                    "decision": r[4],
                    "http_status": r[5],
                    "security_ms": round(float(r[6]), 3),
                    "risk_score": r[7],
                    "owasp_ids": json.loads(r[8]) if r[8] else [],
                    "rule_ids": json.loads(r[9]) if r[9] else [],
                    "estimated_usd": round(float(r[10]), 6),
                    "actual_usd": round(float(r[11]), 6),
                    "reason": r[12],
                    "preview": r[13],
                }
            )

        return {
            "ok": True,
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "service": "agentops-guard",
            "host": cfg.host,
            "security_fail_on": cfg.security_fail_on,
            "summary": {
                "total_requests": total_reqs,
                "allowed_200": int(counts.get("ALLOW", 0)),
                "security_blocked_403": int(counts.get("403_SECURITY_BLOCK", 0))
                + int(counts.get("403_MCP_POLICY_BLOCK", 0)),
                "mcp_policy_blocked_403": int(counts.get("403_MCP_POLICY_BLOCK", 0)),
                "budget_blocked_429": int(counts.get("429_BUDGET_BLOCK", 0))
                + int(counts.get("429_VELOCITY_BLOCK", 0)),
                "velocity_loop_blocked_429": int(counts.get("429_VELOCITY_BLOCK", 0)),
                "total_actual_spend_usd": total_actual,
                "total_prevented_spend_usd": total_prevented,
                "avg_security_scan_ms": avg_sec_ms,
                "p95_security_scan_ms": p95_sec_ms,
            },
            "budget": budget_snap,
            "owasp_breakdown": [
                {"owasp": k, "hits": v} for k, v in sorted(owasp_counts.items(), key=lambda x: (-x[1], x[0]))
            ],
            "recent_events": events,
        }


def render_firewall_telemetry_html(snapshot: Dict[str, Any], out_path: Optional[Path] = None) -> str:
    """Render a self-contained Paper-Industrial HTML AI Agent Firewall Telemetry Report (zero CDN deps)."""
    favicon = (
        "data:image/svg+xml,"
        "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
        "%3Crect width='32' height='32' rx='6' fill='%2314171c'/%3E"
        "%3Cpath d='M16 5l9 4v7c0 5.5-3.8 9.8-9 11-5.2-1.2-9-5.5-9-11V9l9-4z' fill='none' stroke='%2322c58b' stroke-width='2.2'/%3E"
        "%3Crect x='11' y='13' width='10' height='3' rx='1' fill='%23f15b50'/%3E"
        "%3Crect x='11' y='18' width='6' height='3' rx='1' fill='%23f59e0b'/%3E"
        "%3C/svg%3E"
    )
    snap_json = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")

    template = r"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="AgentOps Guard AI Agent Firewall Telemetry Report — unified local pre-request security (HTTP 403 AgentShield OWASP LLM) and hard USD budget circuit-breaker (HTTP 429 TokenForge) audit dashboard.">
<link rel="icon" href="__FAVICON__">
<title>AgentOps Guard // AI Agent Firewall Telemetry Report</title>
<style>
  :root[data-theme="light"] {
    --bg: #f6f4ef; --card: #ffffff; --ink: #14171c; --muted: #575f6e;
    --line: #ded9ce; --pos: #0d8a55; --sec: #c9332b; --bud: #c47600;
    --blue: #0b5fff; --code-bg: #efece4;
  }
  :root[data-theme="dark"] {
    --bg: #0f1116; --card: #161a22; --ink: #eef1f6; --muted: #939ba8;
    --line: #282f3c; --pos: #22c58b; --sec: #f15b50; --bud: #f59e0b;
    --blue: #4d8dff; --code-bg: #1d232f;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
         background: var(--bg); color: var(--ink); line-height: 1.48; padding: 24px 18px 60px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px;
           border-bottom: 2px solid var(--ink); padding-bottom: 16px; margin-bottom: 18px; flex-wrap: wrap; }
  .eyebrow { font-family: ui-monospace, monospace; font-size: 0.72rem; letter-spacing: 0.1em;
             text-transform: uppercase; color: var(--sec); font-weight: 700; margin-bottom: 4px; }
  h1 { margin: 0; font-size: 1.65rem; letter-spacing: -0.025em; }
  .sub { color: var(--muted); font-size: 0.87rem; margin-top: 4px; }
  .actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .btn { background: var(--card); color: var(--ink); border: 1px solid var(--line); padding: 7px 12px;
         border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 0.8rem; text-decoration: none; }
  .btn:hover { border-color: var(--ink); }
  .btn-active { background: var(--ink); color: var(--bg); border-color: var(--ink); }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .kpi { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
  .kpi .lbl { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-family: ui-monospace, monospace; }
  .kpi .val { font-size: 1.28rem; font-weight: 800; margin-top: 3px; font-family: ui-monospace, monospace; }
  .kpi .hint { font-size: 0.72rem; color: var(--muted); margin-top: 2px; }
  .pos { color: var(--pos); } .sec { color: var(--sec); } .bud { color: var(--bud); }
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
  @media (max-width: 820px) { .two-col { grid-template-columns: 1fr; } }
  .panel { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 18px 20px; margin-bottom: 16px; }
  .panel h2 { margin: 0 0 12px; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.07em;
              color: var(--muted); font-family: ui-monospace, monospace; display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  .filters input { flex: 1; min-width: 180px; padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px;
                   background: var(--bg); color: var(--ink); font-family: ui-monospace, monospace; font-size: 0.8rem; }
  table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
  th { text-align: left; font-family: ui-monospace, monospace; font-size: 0.71rem; text-transform: uppercase;
       letter-spacing: 0.05em; color: var(--muted); border-bottom: 1.5px solid var(--ink); padding: 8px 6px; }
  td { border-bottom: 1px solid var(--line); padding: 8px 6px; vertical-align: top; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-family: ui-monospace, monospace; font-size: 0.72rem; font-weight: 700; }
  .p-ok { background: rgba(13,138,85,0.14); color: var(--pos); }
  .p-sec { background: rgba(201,51,43,0.14); color: var(--sec); }
  .p-bud { background: rgba(196,118,0,0.16); color: var(--bud); }
  .mono { font-family: ui-monospace, monospace; }
  svg { width: 100%; height: auto; display: block; }
  footer { margin-top: 22px; font-size: 0.76rem; color: var(--muted); border-top: 1px solid var(--line); padding-top: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="eyebrow">AGENTOPS GUARD // UNIFIED AI AGENT SECURITY + FINOPS FIREWALL TELEMETRY</div>
      <h1>Pre-Request Firewall Audit &amp; Spend Protection Report</h1>
      <div class="sub">100% local loopback (<code>127.0.0.1</code>) SQLite WAL enforcement &mdash; AgentShield OWASP LLM Gate (HTTP 403) + TokenForge Budget Circuit-Breaker (HTTP 429). All audit previews PII-scrubbed.</div>
    </div>
    <div class="actions">
      <button class="btn" onclick="const r=document.documentElement; r.dataset.theme=r.dataset.theme==='dark'?'light':'dark';">Dark / Light</button>
      <button class="btn" onclick="exportJson()">Export JSON</button>
    </div>
  </header>

  <section class="kpi-grid" id="kpiGrid"></section>

  <div class="two-col">
    <section class="panel">
      <h2><span>01 // Firewall Decision Distribution</span><span id="distMeta">-</span></h2>
      <svg id="svgDist" viewBox="0 0 480 140" role="img" aria-label="Firewall decision breakdown"></svg>
    </section>
    <section class="panel">
      <h2><span>02 // Blocked OWASP LLM Top 10 Categories</span><span id="owaspMeta">-</span></h2>
      <svg id="svgOwasp" viewBox="0 0 480 140" role="img" aria-label="OWASP LLM category hits"></svg>
    </section>
  </div>

  <section class="panel">
    <h2><span>03 // PII-Scrubbed Pre-Execution Audit Trail</span><span id="eventCount">-</span></h2>
    <div class="filters">
      <button class="btn btn-active" id="fALL" onclick="setFilter('ALL')">All Events</button>
      <button class="btn" id="fALLOW" onclick="setFilter('ALLOW')">200 Allow</button>
      <button class="btn" id="f403" onclick="setFilter('403_SECURITY_BLOCK')">403 Security Block</button>
      <button class="btn" id="f429" onclick="setFilter('429_BUDGET_BLOCK')">429 Budget Block</button>
      <input id="qBox" type="search" placeholder="Filter session, model, OWASP ID, or reason..." oninput="renderTable()">
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>UTC Time</th>
            <th>Decision</th>
            <th>Session / Model</th>
            <th>Gate Detail &amp; OWASP</th>
            <th>Scan ms</th>
            <th>USD</th>
            <th>Scrubbed Preview</th>
          </tr>
        </thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
  </section>

  <footer>
    <strong>AgentOps Guard Enterprise Bundle</strong> &middot; Generated locally at <span id="genTime"></span> &middot; Zero external CDN requests, zero telemetry, loopback-only enforcement.
  </footer>
</div>

<script type="application/json" id="telemetry-data">__SNAP_JSON__</script>
<script>
const SNAP = JSON.parse(document.getElementById('telemetry-data').textContent);
let ACTIVE_FILTER = 'ALL';

function esc(s) {
  return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtUsd(v) {
  return '$' + Number(v || 0).toFixed(4);
}

function renderSummary() {
  const s = SNAP.summary || {};
  const b = SNAP.budget || {};
  document.getElementById('genTime').textContent = SNAP.generated_at_utc || '';
  const kpis = [
    { lbl: 'Requests Inspected', val: String(s.total_requests || 0), cls: '', hint: 'Fail-on: ' + (SNAP.security_fail_on || 'HIGH') },
    { lbl: 'Allowed (200 OK)', val: String(s.allowed_200 || 0), cls: 'pos', hint: 'Clean & within caps' },
    { lbl: 'Security Blocks (403)', val: String(s.security_blocked_403 || 0), cls: 'sec', hint: 'AgentShield OWASP Gate' },
    { lbl: 'Budget Blocks (429)', val: String(s.budget_blocked_429 || 0), cls: 'bud', hint: 'Session $' + Number(b.session_cap_usd || 0).toFixed(2) + ' / Day $' + Number(b.daily_cap_usd || 0).toFixed(2) },
    { lbl: 'Spend Prevented', val: fmtUsd(s.total_prevented_spend_usd), cls: 'pos', hint: 'Actual spent: ' + fmtUsd(s.total_actual_spend_usd) },
    { lbl: 'Security Gate Latency', val: Number(s.avg_security_scan_ms || 0).toFixed(2) + ' ms', cls: '', hint: 'p95: ' + Number(s.p95_security_scan_ms || 0).toFixed(2) + ' ms' }
  ];
  document.getElementById('kpiGrid').innerHTML = kpis.map(k =>
    '<div class="kpi"><div class="lbl">' + esc(k.lbl) + '</div><div class="val ' + k.cls + '">' + esc(k.val) + '</div><div class="hint">' + esc(k.hint) + '</div></div>'
  ).join('');

  // Decision bars
  const rows = [
    { lbl: 'ALLOW (200)', n: s.allowed_200 || 0, col: '#0d8a55' },
    { lbl: '403 SECURITY BLOCK', n: s.security_blocked_403 || 0, col: '#c9332b' },
    { lbl: '429 BUDGET BLOCK', n: s.budget_blocked_429 || 0, col: '#c47600' }
  ];
  const tot = Math.max(1, s.total_requests || 1);
  document.getElementById('distMeta').textContent = (s.total_requests || 0) + ' total';
  let dHtml = '';
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const y = 16 + i * 38;
    const w = Math.max(r.n > 0 ? 6 : 0, Math.round((r.n / tot) * 230));
    const pct = ((r.n / tot) * 100).toFixed(1);
    dHtml +=
      '<text x="4" y="' + (y + 15) + '" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" fill="currentColor">' + esc(r.lbl) + '</text>' +
      '<rect x="166" y="' + (y + 4) + '" width="230" height="15" rx="3" fill="var(--line)" opacity="0.55" />' +
      '<rect x="166" y="' + (y + 4) + '" width="' + w + '" height="15" rx="3" fill="' + r.col + '" />' +
      '<text x="404" y="' + (y + 15) + '" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" fill="currentColor">' + r.n + ' (' + pct + '%)</text>';
  }
  document.getElementById('svgDist').innerHTML = dHtml;

  // OWASP breakdown
  const ow = (SNAP.owasp_breakdown || []).slice(0, 4);
  document.getElementById('owaspMeta').textContent = ow.length + ' category(ies)';
  if (!ow.length) {
    document.getElementById('svgOwasp').innerHTML = '<text x="10" y="65" font-family="ui-monospace,monospace" font-size="12" fill="var(--muted)">Zero OWASP LLM security blocks recorded.</text>';
  } else {
    const maxH = Math.max(1, ow[0].hits);
    let oHtml = '';
    for (let i = 0; i < ow.length; i++) {
      const y = 14 + i * 31;
      const w = Math.max(6, Math.round((ow[i].hits / maxH) * 280));
      oHtml +=
        '<text x="4" y="' + (y + 14) + '" font-family="ui-monospace,Consolas,monospace" font-size="11.5" font-weight="700" fill="currentColor">' + esc(ow[i].owasp) + '</text>' +
        '<rect x="92" y="' + (y + 3) + '" width="280" height="14" rx="3" fill="var(--line)" opacity="0.55" />' +
        '<rect x="92" y="' + (y + 3) + '" width="' + w + '" height="14" rx="3" fill="#c9332b" />' +
        '<text x="382" y="' + (y + 14) + '" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700" fill="currentColor">' + ow[i].hits + ' hit(s)</text>';
    }
    document.getElementById('svgOwasp').innerHTML = oHtml;
  }
}

function setFilter(f) {
  ACTIVE_FILTER = f;
  document.getElementById('fALL').className = 'btn' + (f === 'ALL' ? ' btn-active' : '');
  document.getElementById('fALLOW').className = 'btn' + (f === 'ALLOW' ? ' btn-active' : '');
  document.getElementById('f403').className = 'btn' + (f === '403_SECURITY_BLOCK' ? ' btn-active' : '');
  document.getElementById('f429').className = 'btn' + (f === '429_BUDGET_BLOCK' ? ' btn-active' : '');
  renderTable();
}

function renderTable() {
  const q = (document.getElementById('qBox').value || '').trim().toLowerCase();
  const list = (SNAP.recent_events || []).filter(ev => {
    if (ACTIVE_FILTER === '403_SECURITY_BLOCK' && !String(ev.decision || '').startsWith('403_')) return false;
    if (ACTIVE_FILTER === '429_BUDGET_BLOCK' && !String(ev.decision || '').startsWith('429_')) return false;
    if (ACTIVE_FILTER === 'ALLOW' && ev.decision !== 'ALLOW') return false;
    if (!q) return true;
    const hay = [ev.session_id, ev.model, ev.decision, ev.reason, (ev.owasp_ids || []).join(' '), (ev.rule_ids || []).join(' '), ev.preview].join(' ').toLowerCase();
    return hay.includes(q);
  });
  document.getElementById('eventCount').textContent = list.length + ' shown';
  const body = document.getElementById('auditBody');
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="7" style="color:var(--muted);text-align:center;padding:18px;">No matching audit events.</td></tr>';
    return;
  }
  body.innerHTML = list.map(ev => {
    const is403 = String(ev.decision || '').startsWith('403_');
    const pCls = ev.decision === 'ALLOW' ? 'p-ok' : (is403 ? 'p-sec' : 'p-bud');
    const detail = is403
      ? 'Risk ' + ev.risk_score + '/100 · ' + ((ev.owasp_ids || []).join(', ') || 'LLM01') + ' (' + ((ev.rule_ids || []).slice(0, 2).join(', ')) + ')'
      : ev.reason;
    const usdTxt = ev.decision === 'ALLOW' ? fmtUsd(ev.actual_usd) : 'saved ' + fmtUsd(ev.estimated_usd);
    return '<tr>' +
      '<td class="mono">' + esc(ev.ts_utc) + '</td>' +
      '<td><span class="pill ' + pCls + '">' + esc(ev.decision) + '</span></td>' +
      '<td class="mono"><strong>' + esc(ev.session_id) + '</strong><br><span style="color:var(--muted);">' + esc(ev.model) + '</span></td>' +
      '<td class="mono">' + esc(detail) + '</td>' +
      '<td class="mono">' + Number(ev.security_ms || 0).toFixed(2) + '</td>' +
      '<td class="mono">' + esc(usdTxt) + '</td>' +
      '<td style="color:var(--muted);">' + esc(ev.preview) + '</td>' +
      '</tr>';
  }).join('');
}

function exportJson() {
  const blob = new Blob([JSON.stringify(SNAP, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'agentops_firewall_telemetry.json';
  a.click();
}

renderSummary();
renderTable();
</script>
</body>
</html>
"""
    html_text = template.replace("__FAVICON__", favicon).replace("__SNAP_JSON__", snap_json)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(html_text, encoding="utf-8")
    return html_text


class AgentOpsFirewallServer:
    """Thread-safe loopback HTTP Unified Security + FinOps Firewall Proxy."""

    def __init__(self, config: FirewallConfig) -> None:
        self.config = config
        self.ledger = FirewallAuditLedger(config.db_path)
        self._budget_cfg = config.to_budget_config()
        self.mcp_policy = config.to_mcp_policy()
        self.velocity_breaker = SpendVelocityBreaker(
            max_usd_per_minute=config.per_minute_cap_usd,
            max_consecutive_identical_tool_calls=config.max_consecutive_identical_tool_calls,
            loop_retry_after_seconds=min(30, max(1, int(config.retry_after_seconds))),
        )
        self._httpd: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> Tuple[str, int]:
        cfg = self.config
        bcfg = self._budget_cfg
        ledger = self.ledger
        mcp_policy = self.mcp_policy
        velocity_breaker = self.velocity_breaker

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _send_bytes(self, code: int, body: bytes, content_type: str, extra: Optional[Dict[str, str]] = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-AgentOps-Guard", "1.1.0")
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, obj: Dict[str, Any], extra: Optional[Dict[str, str]] = None) -> None:
                self._send_bytes(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", extra)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "version": "1.1.0",
                            "service": "agentops-guard-firewall",
                            "host": cfg.host,
                            "gates": [
                                "mcp-tool-policy",
                                "agentshield-security",
                                "spend-velocity-loop-breaker",
                                "tokenforge-budget",
                            ],
                            "security_fail_on": cfg.security_fail_on,
                            "max_consecutive_identical_tool_calls": cfg.max_consecutive_identical_tool_calls,
                        },
                    )
                    return
                if self.path == "/firewall/status":
                    self._send_json(200, ledger.telemetry_snapshot(cfg))
                    return
                if self.path == "/firewall/report":
                    html_doc = render_firewall_telemetry_html(ledger.telemetry_snapshot(cfg))
                    self._send_bytes(200, html_doc.encode("utf-8"), "text/html; charset=utf-8")
                    return
                self._send_json(404, {"error": {"code": "NOT_FOUND", "path": self.path}})

            def do_POST(self) -> None:
                try:
                    clen = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": {"code": "INVALID_CONTENT_LENGTH"}})
                    return
                if clen <= 0 or clen > cfg.max_body_bytes:
                    self._send_json(413 if clen > cfg.max_body_bytes else 400, {"error": {"code": "INVALID_BODY_SIZE"}})
                    return

                raw = self.rfile.read(clen)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": {"code": "INVALID_JSON"}})
                    return
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": {"code": "JSON_OBJECT_REQUIRED"}})
                    return

                session_id = str(self.headers.get("X-Session-Id") or payload.get("session_id") or "default")
                model, est_in, est_out, est_cost = _estimate_request_cost(payload, cfg.default_estimated_output_tokens)

                # GATE 1A: Pre-Request MCP `tools/call` Policy Gate (blocks BEFORE upstream!)
                mcp_pol = evaluate_mcp_tool_call(payload, mcp_policy)
                if mcp_pol["blocked"]:
                    ledger.record_decision(
                        session_id=session_id,
                        model=model,
                        decision="403_MCP_POLICY_BLOCK",
                        http_status=403,
                        security_ms=mcp_pol["duration_ms"],
                        risk_score=mcp_pol["risk_score"],
                        owasp_ids=mcp_pol["owasp_ids"],
                        rule_ids=mcp_pol["rule_ids"],
                        estimated_usd=est_cost,
                        actual_usd=0.0,
                        reason="MCP_POLICY_BLOCKED",
                        preview_scrubbed=mcp_pol["preview_scrubbed"],
                    )
                    self._send_json(
                        403,
                        {
                            "error": {
                                "code": "MCP_POLICY_BLOCKED",
                                "tool_name": mcp_pol["tool_name"],
                                "risk_score": mcp_pol["risk_score"],
                                "owasp_ids": mcp_pol["owasp_ids"],
                                "rule_ids": mcp_pol["rule_ids"],
                                "scan_ms": mcp_pol["duration_ms"],
                                "session_id": session_id,
                                "violations": mcp_pol["violations"],
                            }
                        },
                        extra={
                            "X-AgentOps-Decision": "403_MCP_POLICY_BLOCK",
                            "X-AgentOps-Security-Ms": f"{mcp_pol['duration_ms']:.3f}",
                        },
                    )
                    return

                # GATE 1B: Pre-Request AgentShield Security Gate (blocks BEFORE upstream!)
                sec = inspect_outbound_payload(payload, fail_on=cfg.security_fail_on)
                total_sec_ms = round(float(sec["duration_ms"]) + float(mcp_pol["duration_ms"]), 3)
                preview_text = mcp_pol["preview_scrubbed"] if mcp_pol["is_mcp_tool_call"] else sec["preview_scrubbed"]
                if sec["blocked"]:
                    ledger.record_decision(
                        session_id=session_id,
                        model=model,
                        decision="403_SECURITY_BLOCK",
                        http_status=403,
                        security_ms=total_sec_ms,
                        risk_score=sec["risk_score"],
                        owasp_ids=sec["owasp_ids"],
                        rule_ids=sec["rule_ids"],
                        estimated_usd=est_cost,
                        actual_usd=0.0,
                        reason="AGENTSHIELD_BLOCKED",
                        preview_scrubbed=preview_text,
                    )
                    self._send_json(
                        403,
                        {
                            "error": {
                                "code": "AGENTSHIELD_BLOCKED",
                                "verdict": sec["verdict"],
                                "risk_score": sec["risk_score"],
                                "owasp_ids": sec["owasp_ids"],
                                "rule_ids": sec["rule_ids"],
                                "scan_ms": total_sec_ms,
                                "session_id": session_id,
                                "findings": sec["findings"],
                            }
                        },
                        extra={
                            "X-AgentOps-Decision": "403_SECURITY_BLOCK",
                            "X-AgentOps-Security-Ms": f"{total_sec_ms:.3f}",
                        },
                    )
                    return

                # GATE 2A: Per-Session Spend-Velocity & Identical Tool-Call Loop Circuit-Breaker (HTTP 429 + Retry-After)
                tool_sig = mcp_pol["tool_signature"]
                vel = velocity_breaker.check(session_id, est_cost, tool_signature=tool_sig)
                if not vel["allowed"]:
                    ledger.record_decision(
                        session_id=session_id,
                        model=model,
                        decision="429_VELOCITY_BLOCK",
                        http_status=429,
                        security_ms=total_sec_ms,
                        risk_score=sec["risk_score"],
                        owasp_ids=[],
                        rule_ids=[],
                        estimated_usd=est_cost,
                        actual_usd=0.0,
                        reason=str(vel.get("code", "SPEND_VELOCITY_EXCEEDED")),
                        preview_scrubbed=preview_text,
                    )
                    self._send_json(
                        429,
                        {"error": vel},
                        extra={
                            "Retry-After": str(vel["retry_after_seconds"]),
                            "X-AgentOps-Decision": "429_VELOCITY_BLOCK",
                            "X-AgentOps-Security-Ms": f"{total_sec_ms:.3f}",
                        },
                    )
                    return

                # GATE 2B: Pre-Request TokenForge Hard USD Budget Gate (blocks BEFORE upstream!)
                allowed, info = ledger.budget.check_and_reserve(session_id, model, est_cost, bcfg)
                if not allowed:
                    err_info = dict(info)
                    err_info.setdefault("retry_after_seconds", int(cfg.retry_after_seconds))
                    ledger.record_decision(
                        session_id=session_id,
                        model=model,
                        decision="429_BUDGET_BLOCK",
                        http_status=429,
                        security_ms=total_sec_ms,
                        risk_score=sec["risk_score"],
                        owasp_ids=[],
                        rule_ids=[],
                        estimated_usd=est_cost,
                        actual_usd=0.0,
                        reason=str(info.get("reason", "BUDGET_CAP_EXCEEDED")),
                        preview_scrubbed=preview_text,
                    )
                    self._send_json(
                        429,
                        {"error": err_info},
                        extra={
                            "Retry-After": str(err_info["retry_after_seconds"]),
                            "X-AgentOps-Decision": "429_BUDGET_BLOCK",
                            "X-AgentOps-Security-Ms": f"{total_sec_ms:.3f}",
                        },
                    )
                    return

                # Dry-run mode when upstream_url is unset
                if not cfg.upstream_url:
                    ledger.budget.record_spend(session_id, model, est_in, 0, est_out, est_cost, status="dry_run_ok")
                    velocity_breaker.commit(session_id, est_cost, tool_signature=tool_sig)
                    ledger.record_decision(
                        session_id=session_id,
                        model=model,
                        decision="ALLOW",
                        http_status=200,
                        security_ms=total_sec_ms,
                        risk_score=sec["risk_score"],
                        owasp_ids=[],
                        rule_ids=[],
                        estimated_usd=est_cost,
                        actual_usd=est_cost,
                        reason="dry_run_allowed",
                        preview_scrubbed=preview_text,
                    )
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "mode": "dry_run_firewall_enforced",
                            "decision": "ALLOW",
                            "model": model,
                            "session_id": session_id,
                            "security_scan_ms": total_sec_ms,
                            "recorded_cost_usd": round(est_cost, 6),
                            "usage": {"prompt_tokens": est_in, "completion_tokens": est_out},
                        },
                        extra={
                            "X-AgentOps-Decision": "ALLOW",
                            "X-AgentOps-Security-Ms": f"{total_sec_ms:.3f}",
                            "X-AgentOps-Cost-USD": f"{est_cost:.6f}",
                        },
                    )
                    return

                # Forward verified clean & within-budget request to upstream
                target_url = cfg.upstream_url.rstrip("/") + self.path
                fwd_headers = {"Content-Type": "application/json", "User-Agent": "AgentOps-Guard/1.1"}
                for h_name in ("Authorization", "x-api-key", "anthropic-version"):
                    val = self.headers.get(h_name)
                    if val:
                        fwd_headers[h_name] = val

                req = urllib.request.Request(target_url, data=raw, headers=fwd_headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=30.0) as resp:
                        resp_bytes = resp.read()
                        resp_status = resp.status
                        resp_json = json.loads(resp_bytes.decode("utf-8"))
                except urllib.error.HTTPError as he:
                    err_bytes = he.read()
                    self._send_bytes(he.code, err_bytes, "application/json; charset=utf-8")
                    return
                except Exception as exc:
                    self._send_json(502, {"error": {"code": "UPSTREAM_UNREACHABLE", "detail": str(exc)[:180]}})
                    return

                act_in, act_ca, act_out = _extract_actual_usage(resp_json, est_in, est_out)
                rate = _resolve_model_rate(model)
                act_cost, _, _, _ = _calculate_call_cost(rate, act_in, act_out, cached_tokens=act_ca)
                ledger.budget.record_spend(session_id, model, act_in, act_ca, act_out, act_cost, status="forwarded_ok")
                velocity_breaker.commit(session_id, act_cost, tool_signature=tool_sig)
                ledger.record_decision(
                    session_id=session_id,
                    model=model,
                    decision="ALLOW",
                    http_status=resp_status,
                    security_ms=total_sec_ms,
                    risk_score=sec["risk_score"],
                    owasp_ids=[],
                    rule_ids=[],
                    estimated_usd=est_cost,
                    actual_usd=act_cost,
                    reason="forwarded_ok",
                    preview_scrubbed=preview_text,
                )

                self._send_bytes(
                    resp_status,
                    resp_bytes,
                    "application/json; charset=utf-8",
                    extra={
                        "X-AgentOps-Decision": "ALLOW",
                        "X-AgentOps-Security-Ms": f"{total_sec_ms:.3f}",
                        "X-AgentOps-Cost-USD": f"{act_cost:.6f}",
                    },
                )

        self._httpd = http.server.ThreadingHTTPServer((cfg.host, cfg.port), Handler)
        self._httpd.daemon_threads = True
        bound_host, bound_port = self._httpd.server_address[0], int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return bound_host, bound_port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        self.ledger.close()
