"""Local Loopback (`127.0.0.1`) HTTP Hard Budget Circuit-Breaker Proxy with SQLite WAL Ledger.

Intercepts LLM API calls BEFORE they reach upstream providers and enforces:
  1. Hard Per-Session USD Cap (`session_cap_usd`)
  2. Hard Daily UTC USD Cap (`daily_cap_usd`)
  3. Hard Per-Minute Velocity USD Cap (`per_minute_cap_usd`)

Returns clean HTTP `429 Too Many Requests` JSON with `code: "BUDGET_CAP_EXCEEDED"`
before a runaway agent loop can incur a real upstream API bill. Refuses non-loopback
binds (`0.0.0.0`) by default and cleans up sockets & SQLite handles cleanly on shutdown.
"""

from __future__ import annotations

import datetime as dt
import http.server
import json
import math
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .pricing import calculate_call_cost, resolve_model_rate


@dataclass
class BudgetConfig:
    host: str = "127.0.0.1"
    port: int = 8415
    upstream_url: str = ""  # Base upstream URL (e.g., http://127.0.0.1:9001 or https://api.openai.com)
    session_cap_usd: float = 2.00
    daily_cap_usd: float = 10.00
    per_minute_cap_usd: float = 1.00
    default_estimated_output_tokens: int = 512
    db_path: Optional[Path] = None
    max_body_bytes: int = 4_000_000

    def __post_init__(self) -> None:
        if self.host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refused non-loopback bind host '{self.host}'. Budget proxy binds loopback-only.")
        for name in ("session_cap_usd", "daily_cap_usd", "per_minute_cap_usd"):
            v = float(getattr(self, name))
            if not math.isfinite(v) or v < 0.0:
                raise ValueError(f"Budget cap {name} must be finite and >= 0.0")


class BudgetLedger:
    """Thread-safe atomic SQLite WAL spend & circuit-breaker ledger."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._db_str = str(db_path) if db_path is not None else ":memory:"
        if db_path is not None:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_str, check_same_thread=False, timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS spend_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                day_utc TEXT NOT NULL,
                session_id TEXT NOT NULL,
                model TEXT NOT NULL,
                input_tokens INTEGER NOT NULL,
                cached_tokens INTEGER NOT NULL,
                output_tokens INTEGER NOT NULL,
                cost_usd REAL NOT NULL,
                status TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_spend_session ON spend_events(session_id);
            CREATE INDEX IF NOT EXISTS idx_spend_day ON spend_events(day_utc);
            CREATE INDEX IF NOT EXISTS idx_spend_ts ON spend_events(ts);

            CREATE TABLE IF NOT EXISTS blocked_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                day_utc TEXT NOT NULL,
                session_id TEXT NOT NULL,
                model TEXT NOT NULL,
                reason TEXT NOT NULL,
                estimated_usd REAL NOT NULL,
                spent_usd REAL NOT NULL,
                cap_usd REAL NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _day_utc(self, now: float) -> str:
        return dt.datetime.fromtimestamp(now, tz=dt.timezone.utc).strftime("%Y-%m-%d")

    def check_and_reserve(
        self,
        session_id: str,
        model: str,
        estimated_usd: float,
        cfg: BudgetConfig,
        now: Optional[float] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Atomically verify all 3 caps BEFORE upstream execution."""
        t = now if now is not None else time.time()
        day = self._day_utc(t)
        est = max(0.0, float(estimated_usd))
        with self._lock:
            cur = self._conn.cursor()
            sess_spent = float(
                cur.execute(
                    "SELECT COALESCE(SUM(cost_usd), 0.0) FROM spend_events WHERE session_id = ?",
                    (session_id,),
                ).fetchone()[0]
            )
            day_spent = float(
                cur.execute(
                    "SELECT COALESCE(SUM(cost_usd), 0.0) FROM spend_events WHERE day_utc = ?",
                    (day,),
                ).fetchone()[0]
            )
            min_spent = float(
                cur.execute(
                    "SELECT COALESCE(SUM(cost_usd), 0.0) FROM spend_events WHERE ts >= ?",
                    (t - 60.0,),
                ).fetchone()[0]
            )

            checks = [
                ("session_cap_exceeded", sess_spent, cfg.session_cap_usd),
                ("daily_cap_exceeded", day_spent, cfg.daily_cap_usd),
                ("per_minute_velocity_cap_exceeded", min_spent, cfg.per_minute_cap_usd),
            ]
            for reason, spent, cap in checks:
                if (spent + est) > cap + 1e-12:
                    cur.execute(
                        "INSERT INTO blocked_events(ts, day_utc, session_id, model, reason, estimated_usd, spent_usd, cap_usd) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (t, day, session_id, model, reason, est, spent, cap),
                    )
                    self._conn.commit()
                    return False, {
                        "code": "BUDGET_CAP_EXCEEDED",
                        "reason": reason,
                        "session_id": session_id,
                        "model": model,
                        "spent_usd": round(spent, 6),
                        "cap_usd": round(cap, 6),
                        "estimated_request_usd": round(est, 6),
                    }

            return True, {
                "session_spent_usd": round(sess_spent, 6),
                "daily_spent_usd": round(day_spent, 6),
                "minute_spent_usd": round(min_spent, 6),
            }

    def record_spend(
        self,
        session_id: str,
        model: str,
        input_tokens: int,
        cached_tokens: int,
        output_tokens: int,
        cost_usd: float,
        status: str = "ok",
        now: Optional[float] = None,
    ) -> None:
        t = now if now is not None else time.time()
        day = self._day_utc(t)
        with self._lock:
            self._conn.execute(
                "INSERT INTO spend_events(ts, day_utc, session_id, model, input_tokens, cached_tokens, output_tokens, cost_usd, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (t, day, session_id, model, int(input_tokens), int(cached_tokens), int(output_tokens), float(cost_usd), status),
            )
            self._conn.commit()

    def status_snapshot(self, cfg: BudgetConfig, now: Optional[float] = None) -> Dict[str, Any]:
        t = now if now is not None else time.time()
        day = self._day_utc(t)
        with self._lock:
            cur = self._conn.cursor()
            total_calls, total_usd = cur.execute("SELECT COUNT(*), COALESCE(SUM(cost_usd), 0.0) FROM spend_events").fetchone()
            day_usd = float(cur.execute("SELECT COALESCE(SUM(cost_usd), 0.0) FROM spend_events WHERE day_utc = ?", (day,)).fetchone()[0])
            min_usd = float(cur.execute("SELECT COALESCE(SUM(cost_usd), 0.0) FROM spend_events WHERE ts >= ?", (t - 60.0,)).fetchone()[0])
            blocked = int(cur.execute("SELECT COUNT(*) FROM blocked_events").fetchone()[0])
            sessions = cur.execute(
                "SELECT session_id, COUNT(*), COALESCE(SUM(cost_usd), 0.0) FROM spend_events GROUP BY session_id ORDER BY 3 DESC LIMIT 10"
            ).fetchall()
        return {
            "ok": True,
            "day_utc": day,
            "total_allowed_calls": int(total_calls),
            "total_blocked_calls": blocked,
            "total_spend_usd": round(float(total_usd), 6),
            "daily_spend_usd": round(day_usd, 6),
            "daily_cap_usd": cfg.daily_cap_usd,
            "minute_spend_usd": round(min_usd, 6),
            "per_minute_cap_usd": cfg.per_minute_cap_usd,
            "session_cap_usd": cfg.session_cap_usd,
            "top_sessions": [{"session_id": s[0], "calls": s[1], "spend_usd": round(float(s[2]), 6)} for s in sessions],
        }


def estimate_request_cost(payload: Dict[str, Any], default_out: int = 512) -> Tuple[str, int, int, float]:
    """Estimate pre-flight worst-case request cost from OpenAI/Anthropic/Gemini JSON body."""
    model = str(payload.get("model") or "gpt-4.1")
    rate = resolve_model_rate(model)

    # Approximate input tokens from serialized messages/contents (~4 chars/token)
    if "estimated_input_tokens" in payload:
        est_in = max(1, int(payload["estimated_input_tokens"]))
    else:
        raw_chars = len(json.dumps(payload.get("messages") or payload.get("contents") or payload.get("prompt") or "", ensure_ascii=False))
        est_in = max(16, raw_chars // 4)

    est_out = int(payload.get("max_tokens") or payload.get("max_completion_tokens") or default_out)
    est_out = max(1, min(est_out, 32768))
    cost, _, _, _ = calculate_call_cost(rate, est_in, est_out, cached_tokens=0)
    return model, est_in, est_out, cost


def _extract_actual_usage(resp_body: Dict[str, Any], fallback_in: int, fallback_out: int) -> Tuple[int, int, int]:
    usage = resp_body.get("usage")
    if isinstance(usage, dict):
        if "input_tokens" in usage:
            in_t = int(usage.get("input_tokens") or 0)
            ca_t = int(usage.get("cache_read_input_tokens") or 0)
            cw_t = int(usage.get("cache_creation_input_tokens") or 0)
            out_t = int(usage.get("output_tokens") or 0)
            return in_t + ca_t + cw_t, ca_t, out_t
        in_t = int(usage.get("prompt_tokens") or fallback_in)
        out_t = int(usage.get("completion_tokens") or fallback_out)
        ptd = usage.get("prompt_tokens_details") or {}
        ca_t = int(ptd.get("cached_tokens") or 0) if isinstance(ptd, dict) else 0
        return in_t, ca_t, out_t
    um = resp_body.get("usageMetadata")
    if isinstance(um, dict):
        return (
            int(um.get("promptTokenCount") or fallback_in),
            int(um.get("cachedContentTokenCount") or 0),
            int(um.get("candidatesTokenCount") or fallback_out),
        )
    return fallback_in, 0, fallback_out


class BudgetProxyServer:
    """Thread-safe loopback HTTP Budget Circuit-Breaker Proxy with graceful shutdown."""

    def __init__(self, config: BudgetConfig) -> None:
        self.config = config
        self.ledger = BudgetLedger(config.db_path)
        self._httpd: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> Tuple[str, int]:
        cfg = self.config
        ledger = self.ledger

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-TokenForge-Proxy", "1.0.0")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._send_json(200, {"ok": True, "service": "tokenforge-budget-proxy", "host": cfg.host})
                    return
                if self.path == "/budget/status":
                    self._send_json(200, ledger.status_snapshot(cfg))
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
                model, est_in, est_out, est_cost = estimate_request_cost(payload, cfg.default_estimated_output_tokens)

                allowed, info = ledger.check_and_reserve(session_id, model, est_cost, cfg)
                if not allowed:
                    self._send_json(429, {"error": info})
                    return

                # Forward to configured upstream OR dry-run local echo if upstream_url is empty
                if not cfg.upstream_url:
                    ledger.record_spend(session_id, model, est_in, 0, est_out, est_cost, status="dry_run_ok")
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "mode": "dry_run_budget_enforced",
                            "model": model,
                            "session_id": session_id,
                            "recorded_cost_usd": round(est_cost, 6),
                            "usage": {"prompt_tokens": est_in, "completion_tokens": est_out},
                        },
                    )
                    return

                target_url = cfg.upstream_url.rstrip("/") + self.path
                fwd_headers = {"Content-Type": "application/json", "User-Agent": "TokenForge-BudgetProxy/1.0"}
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
                    self.send_response(he.code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)
                    return
                except Exception as exc:
                    self._send_json(502, {"error": {"code": "UPSTREAM_UNREACHABLE", "detail": str(exc)[:180]}})
                    return

                act_in, act_ca, act_out = _extract_actual_usage(resp_json, est_in, est_out)
                rate = resolve_model_rate(model)
                act_cost, _, _, _ = calculate_call_cost(rate, act_in, act_out, cached_tokens=act_ca)
                ledger.record_spend(session_id, model, act_in, act_ca, act_out, act_cost, status="forwarded_ok")

                self.send_response(resp_status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.send_header("X-TokenForge-Cost-USD", f"{act_cost:.6f}")
                self.end_headers()
                self.wfile.write(resp_bytes)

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
