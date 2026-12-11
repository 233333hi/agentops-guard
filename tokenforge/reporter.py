"""Terminal & Self-Contained Paper-Industrial Interactive HTML FinOps Tearsheet Reporter."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Optional

from .analyzer import FinOpsReport


def format_terminal_report(report: FinOpsReport) -> str:
    d = report.to_dict()
    lines = [
        "=" * 76,
        f"  TOKENFORGE PRO FINOPS AUDIT  |  {d['events_analyzed']:,} events in {d['elapsed_ms']:.2f} ms ({d['throughput_events_per_sec']:,.0f} ev/s)",
        "=" * 76,
        f"  Total Spend USD          : ${d['total_spend_usd']:>11,.4f}",
        f"  Recoverable Savings USD  : ${d['total_recoverable_savings_usd']:>11,.4f}  ({d['recoverable_savings_pct']:.1f}% of spend)",
        f"    - Prompt Cache Waste   : ${d['cache_miss_waste_usd']:>11,.4f}  (Current cache hit rate: {d['overall_cache_hit_rate_pct']:.1f}%)",
        f"    - Runaway Loop Spikes  : ${d['loop_spike_waste_usd']:>11,.4f}  ({len(d['loop_offenders'])} loop offender(s))",
        f"    - Tool Context Bloat   : ${d['tool_bloat_waste_usd']:>11,.4f}  ({len(d['bloat_offenders'])} bloat offender(s))",
        "-" * 76,
        f"  {'MODEL':<24} {'CALLS':>7} {'INPUT TOK':>12} {'CACHE%':>8} {'SPEND USD':>12}",
        "-" * 76,
    ]
    for row in d["by_model"][:8]:
        lines.append(
            f"  {row['model']:<24} {row['calls']:>7d} {row['input_tokens']:>12,d} "
            f"{row['cache_hit_pct']:>7.1f}% ${row['spend_usd']:>11,.4f}"
        )
    if d["recommendations"]:
        lines.append("-" * 76)
        lines.append("  TOP OPTIMIZATION ACTIONS:")
        for rec in d["recommendations"][:4]:
            lines.append(f"  [{rec['priority']}] Save ~${rec['estimated_savings_usd']:,.4f}: {rec['action']}")
    lines.append("=" * 76)
    return "\n".join(lines)


def render_finops_html(report: FinOpsReport, out_path: Optional[Path] = None) -> str:
    """Render a self-contained zero-CDN paper-industrial HTML FinOps tearsheet."""
    d = report.to_dict()
    favicon = (
        "data:image/svg+xml,"
        "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
        "%3Crect width='32' height='32' rx='6' fill='%2314171c'/%3E"
        "%3Cpath d='M9 22V10h14M9 16h10' fill='none' stroke='%23f59e0b' stroke-width='2.6' stroke-linecap='round'/%3E"
        "%3C/svg%3E"
    )

    # SVG horizontal bar chart for per-model spend
    max_m_spend = max((r["spend_usd"] for r in d["by_model"]), default=1.0) or 1.0
    bar_svg = []
    y = 24
    for row in d["by_model"][:8]:
        w = max(4.0, (row["spend_usd"] / max_m_spend) * 420.0)
        bar_svg.append(
            f'<text x="8" y="{y}" font-size="12" font-family="ui-monospace,monospace" fill="var(--ink)">{html.escape(row["model"])}</text>'
            f'<rect x="210" y="{y - 12}" width="420" height="14" rx="3" fill="var(--line)"/>'
            f'<rect x="210" y="{y - 12}" width="{w:.1f}" height="14" rx="3" fill="var(--accent)"/>'
            f'<text x="642" y="{y}" font-size="11.5" font-family="ui-monospace,monospace" fill="var(--ink)">${row["spend_usd"]:.4f} ({row["cache_hit_pct"]:.1f}% cache)</text>'
        )
        y += 30
    svg_h = max(60, y + 8)

    model_rows = "".join(
        f"<tr><td><strong>{html.escape(r['model'])}</strong></td><td>{r['calls']:,}</td>"
        f"<td>{r['input_tokens']:,}</td><td>{r['cached_tokens']:,}</td><td>{r['output_tokens']:,}</td>"
        f"<td>{r['cache_hit_pct']:.1f}%</td><td>${r['spend_usd']:.4f}</td><td class='neg'>${r['cache_waste_usd']:.4f}</td></tr>"
        for r in d["by_model"]
    )

    loop_rows = "".join(
        f"<tr><td>{html.escape(r['session_id'])}</td><td><code>{html.escape(r['signature'])}</code></td>"
        f"<td>{html.escape(r['model'])}</td><td>{r['redundant_calls']}</td><td class='neg'>${r['wasted_usd']:.4f}</td></tr>"
        for r in d["loop_offenders"]
    ) or '<tr><td colspan="5">Zero runaway tool/retry loops detected.</td></tr>'

    bloat_rows = "".join(
        f"<tr><td><code>{html.escape(r['tool_name'])}</code></td><td>{r['bloat_events']}</td>"
        f"<td>{r['total_output_chars']:,}</td><td class='neg'>${r['estimated_waste_usd']:.4f}</td></tr>"
        for r in d["bloat_offenders"]
    ) or '<tr><td colspan="4">Zero oversized tool-output bloat events detected.</td></tr>'

    rec_cards = "".join(
        f"<div class='rec'><div class='rtop'><span class='badge'>{html.escape(r['priority'])}</span> "
        f"<strong>{html.escape(r['category'])}</strong> &middot; <span class='pos'>Save ~${r['estimated_savings_usd']:.4f}</span></div>"
        f"<p>{html.escape(r['action'])}</p></div>"
        for r in d["recommendations"]
    ) or "<p>Cost hygiene looks optimal.</p>"

    payload_json = json.dumps(d, indent=2).replace("</", "<\\/")

    doc = f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="TokenForge Pro AI Agent FinOps Tearsheet — per-model token spend, prompt-cache waste, runaway loop detection, and quantified USD savings.">
<link rel="icon" href="{favicon}">
<title>TokenForge Pro // AI Agent FinOps Tearsheet</title>
<style>
  :root[data-theme="light"] {{
    --bg: #f6f4ef; --card: #ffffff; --ink: #14171c; --muted: #575f6e;
    --line: #ded9ce; --accent: #c47600; --pos: #0d8a55; --neg: #c9332b;
  }}
  :root[data-theme="dark"] {{
    --bg: #0f1116; --card: #161a22; --ink: #eef1f6; --muted: #939ba8;
    --line: #282f3c; --accent: #f59e0b; --pos: #22c58b; --neg: #f15b50;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
         background: var(--bg); color: var(--ink); line-height: 1.48; padding: 26px 20px 60px; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 14px;
           border-bottom: 2px solid var(--ink); padding-bottom: 16px; margin-bottom: 20px; flex-wrap: wrap; }}
  .eyebrow {{ font-family: ui-monospace, monospace; font-size: 0.72rem; letter-spacing: 0.1em;
             text-transform: uppercase; color: var(--accent); font-weight: 700; margin-bottom: 4px; }}
  h1 {{ margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }}
  .meta {{ font-family: ui-monospace, monospace; font-size: 0.8rem; color: var(--muted); margin-top: 4px; }}
  .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
  button {{ background: var(--card); color: var(--ink); border: 1px solid var(--line); padding: 8px 13px;
           border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 0.82rem; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 11px; margin-bottom: 18px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 13px 15px; }}
  .kpi .lbl {{ font-size: 0.69rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-family: ui-monospace, monospace; }}
  .kpi .val {{ font-size: 1.32rem; font-weight: 700; margin-top: 4px; font-family: ui-monospace, monospace; }}
  .pos {{ color: var(--pos); }} .neg {{ color: var(--neg); }}
  .panel {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 18px 20px; margin-bottom: 18px; overflow-x: auto; }}
  .panel h2 {{ margin: 0 0 12px; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.07em;
              color: var(--muted); font-family: ui-monospace, monospace; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; font-family: ui-monospace, monospace; }}
  th, td {{ text-align: left; padding: 8px 9px; border-bottom: 1px solid var(--line); }}
  th {{ color: var(--muted); font-size: 0.72rem; text-transform: uppercase; }}
  .rec {{ border-left: 4px solid var(--accent); background: var(--bg); padding: 10px 14px; border-radius: 0 6px 6px 0; margin-bottom: 10px; }}
  .rec .rtop {{ font-family: ui-monospace, monospace; font-size: 0.82rem; margin-bottom: 4px; }}
  .rec p {{ margin: 0; font-size: 0.85rem; }}
  .badge {{ background: var(--ink); color: var(--bg); padding: 2px 7px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; }}
  svg {{ width: 100%; height: auto; display: block; }}
  footer {{ margin-top: 22px; font-size: 0.76rem; color: var(--muted); border-top: 1px solid var(--line); padding-top: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="eyebrow">TOKENFORGE PRO v1.0.0 // AI AGENT FINOPS &amp; BUDGET CIRCUIT-BREAKER</div>
      <h1>LLM Trajectory Cost, Cache-Miss &amp; Loop Waste Audit</h1>
      <div class="meta">{d['events_analyzed']:,} events &middot; {d['elapsed_ms']:.2f} ms ({d['throughput_events_per_sec']:,.0f} events/sec) &middot; {html.escape(d['generated_at_utc'])}</div>
    </div>
    <div class="actions">
      <button onclick="const r=document.documentElement; r.dataset.theme=r.dataset.theme==='dark'?'light':'dark';">Dark / Light</button>
      <button onclick="exportJson()">Export JSON</button>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="lbl">Total Spend</div><div class="val">${d['total_spend_usd']:,.4f}</div></div>
    <div class="kpi"><div class="lbl">Recoverable Savings</div><div class="val pos">${d['total_recoverable_savings_usd']:,.4f}</div></div>
    <div class="kpi"><div class="lbl">Savings Opportunity</div><div class="val pos">{d['recoverable_savings_pct']:.1f}%</div></div>
    <div class="kpi"><div class="lbl">Cache Hit Rate</div><div class="val">{d['overall_cache_hit_rate_pct']:.1f}%</div></div>
    <div class="kpi"><div class="lbl">Cache-Miss Waste</div><div class="val neg">${d['cache_miss_waste_usd']:,.4f}</div></div>
    <div class="kpi"><div class="lbl">Loop Spike Waste</div><div class="val neg">${d['loop_spike_waste_usd']:,.4f}</div></div>
  </section>

  <section class="panel">
    <h2>01 // Spend Distribution by Model</h2>
    <svg viewBox="0 0 860 {svg_h}" role="img" aria-label="Per-model spend chart">{''.join(bar_svg)}</svg>
  </section>

  <section class="panel">
    <h2>02 // Quantified FinOps Optimization Actions</h2>
    {rec_cards}
  </section>

  <section class="panel">
    <h2>03 // Model Cost &amp; Cache Breakdown</h2>
    <table>
      <thead><tr><th>Model</th><th>Calls</th><th>Input Tok</th><th>Cached Tok</th><th>Output Tok</th><th>Cache%</th><th>Spend</th><th>Cache Waste</th></tr></thead>
      <tbody>{model_rows}</tbody>
    </table>
  </section>

  <section class="panel">
    <h2>04 // Runaway Retry / Loop Offenders</h2>
    <table>
      <thead><tr><th>Session</th><th>Tool / Retry Signature</th><th>Model</th><th>Extra Repeats</th><th>Wasted USD</th></tr></thead>
      <tbody>{loop_rows}</tbody>
    </table>
  </section>

  <section class="panel">
    <h2>05 // Oversized Tool-Output Context Bloat Offenders</h2>
    <table>
      <thead><tr><th>Tool</th><th>Bloat Events</th><th>Total Output Chars</th><th>Est. Waste USD</th></tr></thead>
      <tbody>{bloat_rows}</tbody>
    </table>
  </section>

  <footer>
    <strong>TokenForge Pro v1.0.0</strong> &mdash; 100% local pure-Python FinOps analysis. Zero external telemetry or log uploads.
  </footer>
</div>

<script type="application/json" id="finops-data">{payload_json}</script>
<script>
function exportJson() {{
  const txt = document.getElementById('finops-data').textContent;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([txt], {{type: 'application/json'}}));
  a.download = 'tokenforge-finops-report.json';
  a.click();
}}
</script>
</body>
</html>
"""
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(doc, encoding="utf-8")
    return doc
