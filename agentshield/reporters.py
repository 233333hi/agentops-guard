"""AgentShield Security Report Exporters.

Supports:
- SARIF 2.1.0 JSON (GitHub Code Scanning native format with driver rules,
  locations, severity levels, security-severity scores, and partialFingerprints).
- Clean structured JSON.
- Rich terminal summary + findings table (with zero-dep plain-text fallback).
- Self-contained Interactive HTML Security Audit Report (light/dark toggle,
  inline SVG severity donut & category bars, OWASP LLM Top 10 coverage heatmap,
  filterable & searchable findings table with remediation snippets).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import io
import json
import math
from typing import Any, Dict, List, Tuple

from .rules import (
    OWASP_LLM_CATALOG,
    RULES,
    SEVERITY_TO_SARIF_LEVEL,
    SEVERITY_TO_SECURITY_SCORE,
    Finding,
)
from .scanner import ScanResult

TOOL_NAME = "AgentShield"
TOOL_VERSION = "1.0.0"
TOOL_INFO_URI = "https://github.com/agentshield-sec/agentshield-pro"


# ---------------------------------------------------------------------------
# 1. SARIF 2.1.0 Exporter
# ---------------------------------------------------------------------------

def _normalize_sarif_uri(path_str: str) -> str:
    uri = path_str.replace("\\", "/").strip()
    if uri.startswith("./"):
        uri = uri[2:]
    return uri or "<text>"


def _fingerprint(f: Finding) -> str:
    raw = f"{f.rule_id}|{_normalize_sarif_uri(f.file_path)}|{f.line}|{f.snippet[:80]}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def to_sarif(result: ScanResult, *, include_all_rules: bool = False) -> Dict[str, Any]:
    """Convert a ScanResult into a spec-compliant SARIF 2.1.0 dictionary."""
    rule_index_map: Dict[str, int] = {}
    driver_rules: List[Dict[str, Any]] = []

    def _register_rule(
        rule_id: str,
        name: str,
        owasp_llm: str,
        cwe: str,
        severity: str,
        category: str,
        description: str,
        remediation: str,
    ) -> int:
        if rule_id in rule_index_map:
            return rule_index_map[rule_id]
        idx = len(driver_rules)
        rule_index_map[rule_id] = idx
        level = SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")
        sec_score = SEVERITY_TO_SECURITY_SCORE.get(severity, "5.0")
        driver_rules.append(
            {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": name},
                "fullDescription": {"text": description},
                "help": {
                    "text": remediation,
                    "markdown": f"**Remediation:** {remediation}\n\n- **OWASP LLM:** `{owasp_llm}`\n- **CWE:** `{cwe}`\n- **Category:** `{category}`",
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "ai-agent", owasp_llm, cwe, category],
                    "precision": "high",
                    "security-severity": sec_score,
                },
            }
        )
        return idx

    if include_all_rules:
        for r in RULES:
            _register_rule(
                r.id, r.name, r.owasp_llm, r.cwe, r.severity, r.category, r.description, r.remediation
            )

    sarif_results: List[Dict[str, Any]] = []
    for f in result.findings:
        r_idx = _register_rule(
            f.rule_id, f.name, f.owasp_llm, f.cwe, f.severity, f.category, f.description, f.remediation
        )
        level = SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning")
        start_line = max(1, int(f.line))
        start_col = max(1, int(f.column))
        end_col = max(start_col + 1, int(f.end_column))

        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": r_idx,
                "level": level,
                "message": {
                    "text": f"[{f.severity}] {f.name} ({f.owasp_llm}/{f.cwe}): {f.description} Evidence: {f.snippet}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": _normalize_sarif_uri(f.file_path),
                            },
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_col,
                                "endColumn": end_col,
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": _fingerprint(f),
                },
                "properties": {
                    "severity": f.severity,
                    "owasp_llm": f.owasp_llm,
                    "cwe": f.cwe,
                    "category": f.category,
                    "detector": f.detector,
                    "weight": f.weight,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "semanticVersion": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": driver_rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "target": result.target,
                            "verdict": result.verdict,
                            "risk_score": result.risk_score,
                            "files_scanned": result.files_scanned,
                            "duration_ms": round(result.duration_ms, 3),
                        },
                    }
                ],
                "results": sarif_results,
            }
        ],
    }


def render_sarif(result: ScanResult, *, include_all_rules: bool = False) -> str:
    """Serialize ScanResult as formatted SARIF 2.1.0 JSON string."""
    return json.dumps(to_sarif(result, include_all_rules=include_all_rules), indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 2. Clean JSON Exporter
# ---------------------------------------------------------------------------

def render_json(result: ScanResult) -> str:
    """Serialize ScanResult as indented UTF-8 JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# 3. Rich Terminal Table Exporter (with zero-dep fallback)
# ---------------------------------------------------------------------------

def render_terminal(result: ScanResult, *, force_plain: bool = False) -> str:
    """Render a high-signal terminal audit summary and findings table."""
    by_sev = result.summary.get("by_severity", {})
    if not force_plain:
        try:
            from rich.console import Console
            from rich.panel import Panel
            from rich.table import Table

            buf = io.StringIO()
            console = Console(file=buf, width=110, force_terminal=False, color_system=None)

            verdict_label = result.verdict
            header_text = (
                f"Target: {result.target}\n"
                f"Verdict: {verdict_label}  |  Risk Score: {result.risk_score}/100  |  "
                f"Files: {result.files_scanned}  |  Latency: {result.duration_ms:.2f} ms\n"
                f"Findings: {len(result.findings)}  "
                f"(CRITICAL={by_sev.get('CRITICAL', 0)}, HIGH={by_sev.get('HIGH', 0)}, "
                f"MEDIUM={by_sev.get('MEDIUM', 0)}, LOW={by_sev.get('LOW', 0)})"
            )
            console.print(Panel(header_text, title="AgentShield Security Audit", expand=False))

            if result.findings:
                table = Table(show_header=True, header_style="bold")
                table.add_column("Severity", width=10)
                table.add_column("Rule ID", width=18)
                table.add_column("OWASP", width=7)
                table.add_column("Location", width=26)
                table.add_column("Finding & Evidence")
                for f in result.findings[:100]:
                    loc = f"{f.file_path}:{f.line}"
                    detail = f"{f.name}\n  {f.snippet[:90]}"
                    table.add_row(f.severity, f.rule_id, f.owasp_llm, loc[:26], detail)
                console.print(table)
            else:
                console.print("No security findings detected.")
            return buf.getvalue()
        except Exception:
            pass

    lines = [
        "=" * 78,
        f"AgentShield Security Audit | Verdict: {result.verdict} | Risk: {result.risk_score}/100",
        f"Target: {result.target} | Files: {result.files_scanned} | Latency: {result.duration_ms:.2f} ms",
        (
            f"Findings: {len(result.findings)} "
            f"(CRITICAL={by_sev.get('CRITICAL', 0)}, HIGH={by_sev.get('HIGH', 0)}, "
            f"MEDIUM={by_sev.get('MEDIUM', 0)}, LOW={by_sev.get('LOW', 0)})"
        ),
        "-" * 78,
    ]
    if not result.findings:
        lines.append("No security findings detected.")
    else:
        for f in result.findings[:100]:
            lines.append(
                f"[{f.severity:<8}] {f.rule_id:<22} {f.owasp_llm} ({f.cwe}) {f.file_path}:{f.line}"
            )
            lines.append(f"           {f.name} -> {f.snippet[:95]}")
    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 4. Self-Contained Interactive HTML Security Audit Report
# ---------------------------------------------------------------------------

def _build_svg_donut(by_sev: Dict[str, int]) -> str:
    """Build an inline SVG severity donut chart."""
    order: List[Tuple[str, str]] = [
        ("CRITICAL", "#ef4444"),
        ("HIGH", "#f97316"),
        ("MEDIUM", "#eab308"),
        ("LOW", "#3b82f6"),
    ]
    total = sum(by_sev.get(k, 0) for k, _ in order)
    radius = 58
    circumference = 2.0 * math.pi * radius

    segments: List[str] = []
    if total == 0:
        segments.append(
            f'<circle cx="80" cy="80" r="{radius}" fill="none" stroke="#10b981" '
            f'stroke-width="18" stroke-dasharray="{circumference:.2f} 0" />'
        )
    else:
        offset = 0.0
        for sev, color in order:
            count = by_sev.get(sev, 0)
            if count <= 0:
                continue
            frac = count / total
            dash = frac * circumference
            gap = circumference - dash
            segments.append(
                f'<circle cx="80" cy="80" r="{radius}" fill="none" stroke="{color}" '
                f'stroke-width="18" stroke-dasharray="{dash:.2f} {gap:.2f}" '
                f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 80 80)">'
                f'<title>{sev}: {count}</title></circle>'
            )
            offset += dash

    center_label = "CLEAN" if total == 0 else str(total)
    center_sub = "0 issues" if total == 0 else ("finding" if total == 1 else "findings")
    return (
        '<svg viewBox="0 0 160 160" class="donut-svg" role="img" aria-label="Severity breakdown">'
        '<circle cx="80" cy="80" r="58" fill="none" stroke="var(--border)" stroke-width="18" opacity="0.35" />'
        + "".join(segments)
        + f'<text x="80" y="76" text-anchor="middle" class="donut-num">{html.escape(center_label)}</text>'
        + f'<text x="80" y="96" text-anchor="middle" class="donut-sub">{html.escape(center_sub)}</text>'
        + "</svg>"
    )


def render_html(result: ScanResult) -> str:
    """Render a self-contained interactive HTML5 security audit report."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    by_sev = result.summary.get("by_severity", {})
    by_owasp = result.summary.get("by_owasp", {})
    by_cat = result.summary.get("by_category", {})

    # Count rules per OWASP LLM category for the coverage heatmap
    rules_per_owasp: Dict[str, int] = {k: 0 for k in OWASP_LLM_CATALOG}
    for r in RULES:
        rules_per_owasp[r.owasp_llm] = rules_per_owasp.get(r.owasp_llm, 0) + 1

    donut_svg = _build_svg_donut(by_sev)

    # Category horizontal bar rows
    max_cat = max(by_cat.values(), default=1)
    cat_bars_html: List[str] = []
    if by_cat:
        for cat, cnt in sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0]))[:8]:
            pct = max(6, int((cnt / max_cat) * 100))
            cat_bars_html.append(
                f'<div class="bar-row">'
                f'<span class="bar-label">{html.escape(cat)}</span>'
                f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
                f'<span class="bar-val">{cnt}</span>'
                f"</div>"
            )
    else:
        cat_bars_html.append('<div class="empty-note">All categories clean &mdash; zero risks detected.</div>')

    # OWASP LLM Top 10 Heatmap cards
    owasp_cards_html: List[str] = []
    for code, meta in OWASP_LLM_CATALOG.items():
        hits = by_owasp.get(code, 0)
        rcount = rules_per_owasp.get(code, 0)
        heat_cls = "heat-crit" if hits >= 3 else ("heat-warn" if hits > 0 else "heat-clean")
        owasp_cards_html.append(
            f'<button type="button" class="owasp-card {heat_cls}" data-owasp-filter="{html.escape(code)}" '
            f'title="{html.escape(meta["description"])}">'
            f'<div class="owasp-top"><span class="owasp-code">{html.escape(code)}</span>'
            f'<span class="owasp-hits">{hits} hit{"s" if hits != 1 else ""}</span></div>'
            f'<div class="owasp-name">{html.escape(meta["name"])}</div>'
            f'<div class="owasp-meta">{rcount} core rule{"s" if rcount != 1 else ""} active</div>'
            f"</button>"
        )

    # Findings table rows (all untrusted text strictly HTML-escaped!)
    rows_html: List[str] = []
    for idx, f in enumerate(result.findings, start=1):
        sev_cls = f"sev-{f.severity.lower()}"
        search_blob = html.escape(
            f"{f.rule_id} {f.name} {f.owasp_llm} {f.cwe} {f.category} {f.file_path} {f.snippet} {f.detector}".lower(),
            quote=True,
        )
        rows_html.append(
            f'<tr class="finding-row" data-severity="{html.escape(f.severity)}" '
            f'data-owasp="{html.escape(f.owasp_llm)}" data-search="{search_blob}">'
            f'<td><span class="badge {sev_cls}">{html.escape(f.severity)}</span></td>'
            f'<td><code class="rule-code">{html.escape(f.rule_id)}</code><div class="sub-tag">{html.escape(f.owasp_llm)} &middot; {html.escape(f.cwe)}</div></td>'
            f'<td><div class="finding-title">{html.escape(f.name)}</div>'
            f'<div class="finding-desc">{html.escape(f.description)}</div>'
            f'<pre class="evidence-box">{html.escape(f.snippet)}</pre>'
            f'<div class="remed-box"><strong>Remediation:</strong> {html.escape(f.remediation)}</div></td>'
            f'<td><code class="loc-code">{html.escape(f.file_path)}:{f.line}</code>'
            f'<div class="sub-tag">{html.escape(f.detector)}</div></td>'
            f"</tr>"
        )

    if not rows_html:
        rows_html.append(
            '<tr id="empty-state-row"><td colspan="4" class="empty-table">'
            "No security findings detected. Target passed AgentShield OWASP LLM Top 10 &amp; MCP audit."
            "</td></tr>"
        )

    verdict_cls = (
        "verdict-block"
        if result.verdict == "BLOCK"
        else ("verdict-warn" if result.verdict == "WARN" else "verdict-pass")
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AgentShield Security Audit Report &mdash; {html.escape(result.target)}</title>
<style>
:root {{
  --bg: #0b1020;
  --surface: #12192e;
  --surface-2: #18223d;
  --border: #263354;
  --text: #e6edf7;
  --muted: #93a4c3;
  --accent: #38bdf8;
  --crit: #ef4444;
  --high: #f97316;
  --med: #eab308;
  --low: #3b82f6;
  --ok: #10b981;
  --code-bg: #0a0f1c;
}}
[data-theme="light"] {{
  --bg: #f4f7fb;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --border: #dbe3ef;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
  --code-bg: #f1f5f9;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}}
.container {{ max-width: 1280px; margin: 0 auto; padding: 24px 20px 64px; }}
header {{
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 24px;
}}
.brand {{ display: flex; align-items: center; gap: 12px; }}
.logo {{
  width: 40px; height: 40px; border-radius: 10px;
  background: linear-gradient(135deg, #0284c7, #6366f1);
  display: grid; place-items: center; color: #fff; font-weight: 800; font-size: 18px;
}}
h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.02em; }}
.subtitle {{ color: var(--muted); font-size: 13px; }}
.header-actions {{ display: flex; gap: 10px; align-items: center; }}
.theme-btn {{
  background: var(--surface); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer;
}}
.theme-btn:hover {{ border-color: var(--accent); }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 14px; margin-bottom: 24px;
}}
.kpi {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
}}
.kpi-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
.kpi-val {{ font-size: 26px; font-weight: 800; margin-top: 6px; }}
.verdict-pass {{ color: var(--ok); }}
.verdict-warn {{ color: var(--med); }}
.verdict-block {{ color: var(--crit); }}
.charts-grid {{
  display: grid; grid-template-columns: 320px 1fr; gap: 16px; margin-bottom: 24px;
}}
@media (max-width: 820px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
.card {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px;
}}
.card h2 {{ margin: 0 0 14px; font-size: 15px; letter-spacing: -0.01em; }}
.donut-wrap {{ display: flex; align-items: center; gap: 16px; }}
.donut-svg {{ width: 150px; height: 150px; flex-shrink: 0; }}
.donut-num {{ fill: var(--text); font-size: 24px; font-weight: 800; }}
.donut-sub {{ fill: var(--muted); font-size: 11px; }}
.legend {{ display: flex; flex-direction: column; gap: 8px; font-size: 13px; width: 100%; }}
.legend-row {{ display: flex; justify-content: space-between; align-items: center; }}
.dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; margin-right: 8px; }}
.bar-row {{ display: grid; grid-template-columns: 150px 1fr 36px; align-items: center; gap: 10px; margin-bottom: 10px; font-size: 13px; }}
.bar-label {{ color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.bar-track {{ height: 10px; background: var(--surface-2); border-radius: 999px; overflow: hidden; border: 1px solid var(--border); }}
.bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); border-radius: 999px; }}
.bar-val {{ text-align: right; font-weight: 700; }}
.owasp-grid {{
  display: grid; grid-template-columns: repeat(auto-fill, minmax(215px, 1fr));
  gap: 10px; margin-bottom: 24px;
}}
.owasp-card {{
  text-align: left; background: var(--surface); border: 1px solid var(--border);
  border-radius: 10px; padding: 12px; color: var(--text); cursor: pointer; transition: transform .1s, border-color .15s;
}}
.owasp-card:hover {{ transform: translateY(-1px); border-color: var(--accent); }}
.owasp-card.active {{ outline: 2px solid var(--accent); }}
.heat-clean {{ border-left: 4px solid var(--ok); }}
.heat-warn {{ border-left: 4px solid var(--high); }}
.heat-crit {{ border-left: 4px solid var(--crit); }}
.owasp-top {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; }}
.owasp-code {{ font-weight: 800; font-size: 13px; }}
.owasp-hits {{ font-size: 12px; font-weight: 700; color: var(--muted); }}
.owasp-name {{ font-size: 13px; font-weight: 600; }}
.owasp-meta {{ font-size: 11px; color: var(--muted); margin-top: 4px; }}
.toolbar {{
  display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;
  margin-bottom: 14px;
}}
.chips {{ display: flex; flex-wrap: wrap; gap: 6px; }}
.chip {{
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 999px; padding: 5px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
}}
.chip.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
.search-input {{
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 7px 12px; font-size: 13px; min-width: 240px;
}}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 12px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); background: var(--surface-2); }}
.badge {{
  display: inline-block; padding: 3px 9px; border-radius: 999px;
  font-size: 11px; font-weight: 800; letter-spacing: 0.04em;
}}
.sev-critical {{ background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.4); }}
.sev-high {{ background: rgba(249,115,22,.18); color: #fb923c; border: 1px solid rgba(249,115,22,.4); }}
.sev-medium {{ background: rgba(234,179,8,.18); color: #facc15; border: 1px solid rgba(234,179,8,.4); }}
.sev-low {{ background: rgba(59,130,246,.18); color: #60a5fa; border: 1px solid rgba(59,130,246,.4); }}
[data-theme="light"] .sev-critical {{ color: #b91c1c; }}
[data-theme="light"] .sev-high {{ color: #c2410c; }}
[data-theme="light"] .sev-medium {{ color: #a16207; }}
[data-theme="light"] .sev-low {{ color: #1d4ed8; }}
.rule-code, .loc-code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px; font-weight: 700;
}}
.sub-tag {{ font-size: 11px; color: var(--muted); margin-top: 4px; }}
.finding-title {{ font-weight: 700; font-size: 14px; margin-bottom: 3px; }}
.finding-desc {{ color: var(--muted); font-size: 12.5px; margin-bottom: 8px; }}
.evidence-box {{
  background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 10px; margin: 0 0 8px; font-size: 12px; white-space: pre-wrap; word-break: break-all;
}}
.remed-box {{
  background: rgba(16,185,129,.08); border-left: 3px solid var(--ok);
  padding: 7px 10px; border-radius: 4px; font-size: 12px;
}}
.empty-table, .empty-note {{ text-align: center; padding: 28px; color: var(--muted); }}
footer {{ margin-top: 28px; text-align: center; font-size: 12px; color: var(--muted); }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="logo">AS</div>
      <div>
        <h1>AgentShield Security Audit Report</h1>
        <div class="subtitle">Target: <code>{html.escape(result.target)}</code> &middot; Generated {html.escape(generated_at)} &middot; Engine v{html.escape(TOOL_VERSION)}</div>
      </div>
    </div>
    <div class="header-actions">
      <button type="button" class="theme-btn" id="theme-toggle">Toggle Light / Dark</button>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Verdict (fail-on {html.escape(result.fail_on)})</div><div class="kpi-val {verdict_cls}">{html.escape(result.verdict)}</div></div>
    <div class="kpi"><div class="kpi-label">Risk Score</div><div class="kpi-val">{result.risk_score}<span style="font-size:15px;color:var(--muted)">/100</span></div></div>
    <div class="kpi"><div class="kpi-label">Total Findings</div><div class="kpi-val">{len(result.findings)}</div></div>
    <div class="kpi"><div class="kpi-label">Scan Latency</div><div class="kpi-val">{result.duration_ms:.2f}<span style="font-size:15px;color:var(--muted)"> ms</span></div></div>
    <div class="kpi"><div class="kpi-label">Files Scanned</div><div class="kpi-val">{result.files_scanned}</div></div>
    <div class="kpi"><div class="kpi-label">Rules Evaluated</div><div class="kpi-val">{result.rules_evaluated}+</div></div>
  </section>

  <section class="charts-grid">
    <div class="card">
      <h2>Severity Distribution</h2>
      <div class="donut-wrap">
        {donut_svg}
        <div class="legend">
          <div class="legend-row"><span><i class="dot" style="background:#ef4444"></i>CRITICAL</span><strong>{by_sev.get("CRITICAL", 0)}</strong></div>
          <div class="legend-row"><span><i class="dot" style="background:#f97316"></i>HIGH</span><strong>{by_sev.get("HIGH", 0)}</strong></div>
          <div class="legend-row"><span><i class="dot" style="background:#eab308"></i>MEDIUM</span><strong>{by_sev.get("MEDIUM", 0)}</strong></div>
          <div class="legend-row"><span><i class="dot" style="background:#3b82f6"></i>LOW</span><strong>{by_sev.get("LOW", 0)}</strong></div>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>Findings by Attack Category</h2>
      {"".join(cat_bars_html)}
    </div>
  </section>

  <section class="card" style="margin-bottom:24px;">
    <h2>OWASP Top 10 for LLM Applications (10/10 Coverage Heatmap &mdash; Click to Filter)</h2>
    <div class="owasp-grid">
      {"".join(owasp_cards_html)}
    </div>
  </section>

  <section class="card">
    <div class="toolbar">
      <div class="chips" id="sev-chips">
        <button type="button" class="chip active" data-sev="ALL">ALL ({len(result.findings)})</button>
        <button type="button" class="chip" data-sev="CRITICAL">CRITICAL ({by_sev.get("CRITICAL", 0)})</button>
        <button type="button" class="chip" data-sev="HIGH">HIGH ({by_sev.get("HIGH", 0)})</button>
        <button type="button" class="chip" data-sev="MEDIUM">MEDIUM ({by_sev.get("MEDIUM", 0)})</button>
        <button type="button" class="chip" data-sev="LOW">LOW ({by_sev.get("LOW", 0)})</button>
        <button type="button" class="chip" id="clear-owasp" style="display:none;">Clear OWASP Filter &times;</button>
      </div>
      <input type="search" id="search-box" class="search-input" placeholder="Filter by rule, CWE, file, snippet..." />
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th style="width:105px;">Severity</th><th style="width:185px;">Rule / Standard</th><th>Finding, Evidence &amp; Remediation</th><th style="width:200px;">Location</th></tr>
        </thead>
        <tbody id="findings-body">
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <footer>AgentShield MCP &amp; CI Security Suite v{html.escape(TOOL_VERSION)} &middot; Zero-Dependency Offline Security Engine</footer>
</div>
<script>
(function() {{
  const root = document.documentElement;
  const toggleBtn = document.getElementById("theme-toggle");
  try {{
    const saved = localStorage.getItem("agentshield_theme");
    if (saved === "light" || saved === "dark") root.setAttribute("data-theme", saved);
  }} catch (e) {{}}
  toggleBtn.addEventListener("click", function() {{
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try {{ localStorage.setItem("agentshield_theme", next); }} catch (e) {{}}
  }});

  let activeSev = "ALL";
  let activeOwasp = "";
  const searchBox = document.getElementById("search-box");
  const clearOwaspBtn = document.getElementById("clear-owasp");
  const rows = Array.from(document.querySelectorAll("tr.finding-row"));
  const sevBtns = Array.from(document.querySelectorAll("#sev-chips .chip[data-sev]"));
  const owaspCards = Array.from(document.querySelectorAll(".owasp-card"));

  function applyFilters() {{
    const q = (searchBox.value || "").trim().toLowerCase();
    rows.forEach(function(row) {{
      const sevOk = activeSev === "ALL" || row.dataset.severity === activeSev;
      const owaspOk = !activeOwasp || row.dataset.owasp === activeOwasp;
      const qOk = !q || (row.dataset.search || "").indexOf(q) !== -1;
      row.style.display = (sevOk && owaspOk && qOk) ? "" : "none";
    }});
    clearOwaspBtn.style.display = activeOwasp ? "" : "none";
  }}

  sevBtns.forEach(function(btn) {{
    btn.addEventListener("click", function() {{
      activeSev = btn.dataset.sev;
      sevBtns.forEach(function(b) {{ b.classList.toggle("active", b === btn); }});
      applyFilters();
    }});
  }});

  owaspCards.forEach(function(card) {{
    card.addEventListener("click", function() {{
      const code = card.dataset.owaspFilter;
      activeOwasp = (activeOwasp === code) ? "" : code;
      owaspCards.forEach(function(c) {{ c.classList.toggle("active", c.dataset.owaspFilter === activeOwasp); }});
      applyFilters();
    }});
  }});

  clearOwaspBtn.addEventListener("click", function() {{
    activeOwasp = "";
    owaspCards.forEach(function(c) {{ c.classList.remove("active"); }});
    applyFilters();
  }});

  searchBox.addEventListener("input", applyFilters);
}})();
</script>
</body>
</html>
"""
