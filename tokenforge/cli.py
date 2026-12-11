"""TokenForge Pro CLI — FinOps log analyzer, loopback budget proxy, benchmark & license check."""

from __future__ import annotations

import argparse
import json
import signal
import time
from pathlib import Path
from typing import List, Optional

from .analyzer import analyze_events, analyze_jsonl_file, generate_synthetic_trajectory
from .budget_proxy import BudgetConfig, BudgetProxyServer
from .license_verifier import verify_license_key
from .pricing import MODEL_PRICING, load_custom_pricing
from .reporter import format_terminal_report, render_finops_html


def _cmd_pricing(_args: argparse.Namespace) -> int:
    print(f"{'MODEL':<24} {'PROVIDER':<11} {'IN $/1M':>9} {'CACHE $/1M':>11} {'OUT $/1M':>9} {'DISC%':>7}")
    print("-" * 76)
    for k in sorted(MODEL_PRICING):
        r = MODEL_PRICING[k]
        print(
            f"{r.model:<24} {r.provider:<11} {r.input_per_1m:>9.4f} {r.cached_input_per_1m:>11.4f} "
            f"{r.output_per_1m:>9.4f} {r.cache_discount_pct:>6.1f}%"
        )
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    reg = load_custom_pricing(Path(args.pricing_json)) if args.pricing_json else None
    if args.demo:
        events = generate_synthetic_trajectory(n_events=args.demo_events, seed=42)
        rep = analyze_events(events, pricing_registry=reg)
    else:
        rep = analyze_jsonl_file(Path(args.input), pricing_registry=reg)

    if args.html:
        render_finops_html(rep, Path(args.html))
    if args.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(format_terminal_report(rep))
        if args.html:
            print(f"HTML FinOps tearsheet written to: {args.html}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    events = generate_synthetic_trajectory(n_events=args.events, seed=42)
    # Warm up once
    _ = analyze_events(events[:200])
    rep = analyze_events(events)
    out = {
        "ok": True,
        "events_analyzed": rep.events_analyzed,
        "elapsed_ms": round(rep.elapsed_ms, 3),
        "throughput_events_per_sec": round(rep.throughput_events_per_sec, 1),
        "total_spend_usd": round(rep.total_spend_usd, 4),
        "recoverable_savings_usd": round(rep.total_recoverable_savings_usd, 4),
        "recoverable_savings_pct": round(rep.recoverable_savings_pct, 2),
    }
    print(json.dumps(out, indent=2))
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    cfg = BudgetConfig(
        host=args.host,
        port=args.port,
        upstream_url=args.upstream,
        session_cap_usd=args.session_cap,
        daily_cap_usd=args.daily_cap,
        per_minute_cap_usd=args.minute_cap,
        db_path=Path(args.db) if args.db else None,
    )
    srv = BudgetProxyServer(cfg)
    host, port = srv.start()
    print(json.dumps({"ok": True, "listening": f"http://{host}:{port}", "session_cap_usd": cfg.session_cap_usd, "daily_cap_usd": cfg.daily_cap_usd, "per_minute_cap_usd": cfg.per_minute_cap_usd}))
    try:
        if args.run_seconds > 0:
            time.sleep(args.run_seconds)
        else:
            stop_ev = False

            def _sig(_s, _f):
                nonlocal stop_ev
                stop_ev = True

            signal.signal(signal.SIGINT, _sig)
            while not stop_ev:
                time.sleep(0.25)
    finally:
        srv.stop()
    return 0


def _cmd_verify_license(args: argparse.Namespace) -> int:
    st = verify_license_key(
        args.key,
        ed25519_public_key_b64=args.pubkey or None,
        hmac_secret=args.hmac_key or None,
    )
    print(json.dumps(st.to_dict(), indent=2))
    return 0 if st.valid else 1


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="tokenforge", description="TokenForge Pro — AI Agent FinOps & Hard Budget Proxy")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("pricing", help="Display built-in LLM model & prompt-cache pricing registry").set_defaults(func=_cmd_pricing)

    p_an = sub.add_parser("analyze", help="Analyze OpenAI/Anthropic/Gemini/MCP JSONL logs for cost & waste")
    p_an.add_argument("--input", default="", help="Path to JSONL or JSON log file")
    p_an.add_argument("--demo", action="store_true", help="Run on realistic synthetic trajectory")
    p_an.add_argument("--demo-events", type=int, default=5000)
    p_an.add_argument("--pricing-json", default="", help="Optional custom model pricing JSON overlay")
    p_an.add_argument("--html", default="", help="Optional HTML FinOps tearsheet output path")
    p_an.add_argument("--json", action="store_true")
    p_an.set_defaults(func=_cmd_analyze)

    p_bm = sub.add_parser("benchmark", help="Run high-throughput FinOps analyzer benchmark")
    p_bm.add_argument("--events", type=int, default=20000)
    p_bm.set_defaults(func=_cmd_benchmark)

    p_px = sub.add_parser("proxy", help="Start local loopback (127.0.0.1) Hard Budget Circuit-Breaker Proxy")
    p_px.add_argument("--host", default="127.0.0.1")
    p_px.add_argument("--port", type=int, default=8415)
    p_px.add_argument("--upstream", default="", help="Upstream API base URL (empty = dry-run budget enforcement)")
    p_px.add_argument("--session-cap", type=float, default=2.0)
    p_px.add_argument("--daily-cap", type=float, default=10.0)
    p_px.add_argument("--minute-cap", type=float, default=1.0)
    p_px.add_argument("--db", default="", help="Optional SQLite WAL ledger file path")
    p_px.add_argument("--run-seconds", type=float, default=0.0, help="Bounded runtime seconds (0 = until Ctrl+C)")
    p_px.set_defaults(func=_cmd_proxy)

    p_lic = sub.add_parser("verify-license", help="Verify an offline TFORGE- license key")
    p_lic.add_argument("--key", required=True)
    p_lic.add_argument("--pubkey", default="")
    p_lic.add_argument("--hmac-key", default="")
    p_lic.set_defaults(func=_cmd_verify_license)

    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
