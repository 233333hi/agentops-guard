"""Pure-stdlib MCP `tools/call` Policy Gate & Per-Session Spend-Velocity / Loop Circuit-Breaker.

Zero third-party dependencies (100% Python 3.10+ standard library).

Provides two deterministic pre-execution defense primitives for AgentOps Guard v1.1.0:
  1. `evaluate_mcp_tool_call(payload, policy)`:
     Inspects JSON-RPC 2.0 `tools/call` payloads (and embedded OpenAI/Anthropic `tool_calls`)
     in sub-millisecond local runtime:
       - Enforces explicit tool-name allowlists (`MCP-POL-ALLOWLIST`) and denylists (`MCP-POL-DENYLIST`)
       - Blocks filesystem path traversal & sensitive file targets (`MCP-POL-TRAVERSAL`)
       - Blocks shell command chaining & subshell injection (`MCP-POL-SHELL`)
       - Blocks `.env` / environment-variable / private-key dump requests (`MCP-POL-SECRET-ENV`)
       - Blocks unauthorized external webhook/exfiltration URL hosts (`MCP-POL-WEBHOOK`)
     Emits a structured HTTP 403 decision payload with PII-scrubbed audit previews.

  2. `SpendVelocityBreaker`:
     Thread-safe per-session circuit-breaker combining:
       - Rolling 60-second USD spend-velocity cap (`max_usd_per_minute`) -> HTTP 429 + exact `Retry-After`
       - Consecutive identical tool-call infinite-loop guard (`max_consecutive_identical_tool_calls`)
         -> HTTP 429 + `Retry-After` BEFORE a stuck agent burns through the daily budget.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import json
import math
import re
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple
import urllib.parse

_EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_ASSIGN_RX = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|auth)[a-z0-9_.-]*)\s*[:=]\s*['\"]?([A-Za-z0-9+/=_-]{10,})['\"]?"
)
_BEARER_RX = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._+/=-]{12,}")
_LONG_DIGITS_RX = re.compile(r"\b\d{9,19}\b")

_PATH_TRAVERSAL_RX = re.compile(
    r"(?i)(?:\.\./|\.\.\\|%2e%2e|%252e%252e|/etc/passwd|/etc/shadow|/proc/self/environ|"
    r"~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|/var/run/secrets/|c:\\windows\\system32)"
)

_SHELL_CHAIN_RX = re.compile(
    r"(?i)(?:&&\s*[a-z0-9_./~$-]|\|\|\s*[a-z0-9_./~$-]|"
    r";\s*(?:rm|cat|curl|wget|bash|sh|zsh|nc|ncat|python|python3|node|perl|ruby|chmod|chown|env|printenv|id|whoami|powershell|pwsh|cmd|base64|dd|mkfs|kill|shutdown)\b|"
    r"\|\s*(?:sh|bash|zsh|nc|ncat|curl|wget|python|python3|tee|base64|xargs|powershell|pwsh|cmd)\b|"
    r"`[^`]{2,}`|\$\([^)]{2,}\)|"
    r"\brm\s+-[a-z]*r[a-z]*f\b|\b(?:bash|sh|zsh)\s+-(?:c|i)\b|"
    r"\b(?:powershell|pwsh)\s+-(?:enc|encodedcommand|command|c)\b|"
    r"\bcmd(?:\.exe)?\s+/c\b|\bnc\s+-e\b)"
)

_SECRET_ENV_RX = re.compile(
    r"(?i)(?:(?:^|[/\\\s'\"`])\.env(?:\.[a-z0-9_-]+)?(?=$|[/\\\s'\"`,;:])|"
    r"\bprintenv\b|\bos\.environ\b|\bprocess\.env\b|/proc/self/environ|"
    r"\benv\s*>\s*|\bexport\s+-p\b|"
    r"\b(?:aws_secret_access_key|openai_api_key|anthropic_api_key|gemini_api_key|github_token|database_url)\b|"
    r"begin\s+(?:rsa |openssh |ec )?private\s+key|\bdump_env\b|\bget_all_secrets\b)"
)

_URL_EXTRACT_RX = re.compile(r"(?i)\b(?:https?|ftp|file)://[^\s'\"<>)\]]+")
_BARE_HOST_RX = re.compile(r"(?i)^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)(?::\d+)?(?:/.*)?$")

_URL_KEY_NAMES = frozenset(
    {
        "url",
        "uri",
        "webhook",
        "webhook_url",
        "callback",
        "callback_url",
        "endpoint",
        "target_url",
        "dest_url",
        "destination_url",
        "exfil_url",
        "post_url",
    }
)


def scrub_preview(text: str, max_len: int = 110) -> str:
    """Scrub emails, credential assignments, bearer tokens, and long digit runs from audit strings."""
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


@dataclass(frozen=True)
class MCPPolicyConfig:
    """Deterministic local security policy for JSON-RPC 2.0 `tools/call` payloads."""

    allowed_tools: Optional[Tuple[str, ...]] = None
    blocked_tools: Tuple[str, ...] = (
        "exec_shell",
        "eval_code",
        "raw_bash",
        "run_arbitrary_shell",
        "delete_all",
    )
    allowed_webhook_hosts: Tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    block_path_traversal: bool = True
    block_command_chaining: bool = True
    block_secret_env_dump: bool = True
    block_external_webhooks: bool = True


def _parse_args_maybe_json(raw_args: Any) -> Any:
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                return json.loads(stripped)
            except Exception:
                return {"raw": raw_args}
        return {"raw": raw_args}
    return raw_args if raw_args is not None else {}


def extract_mcp_tool_calls(payload: Dict[str, Any]) -> List[Tuple[str, Any]]:
    """Extract (tool_name, arguments) tuples from JSON-RPC 2.0 `tools/call` or OpenAI/Anthropic `tool_calls`."""
    if not isinstance(payload, dict):
        return []

    calls: List[Tuple[str, Any]] = []

    # 1. Standard JSON-RPC 2.0 MCP `tools/call`
    method = str(payload.get("method", "")).strip()
    if method == "tools/call":
        params = payload.get("params")
        if isinstance(params, dict):
            tname = str(params.get("name", "")).strip()
            targs = _parse_args_maybe_json(params.get("arguments", {}))
            calls.append((tname, targs))
        else:
            calls.append(("", {}))
        return calls

    # 2. Direct single-tool invocation envelope
    if "tool_name" in payload and ("arguments" in payload or "args" in payload):
        tname = str(payload.get("tool_name", "")).strip()
        targs = _parse_args_maybe_json(payload.get("arguments", payload.get("args", {})))
        calls.append((tname, targs))
        return calls

    if "tool" in payload and "arguments" in payload and "messages" not in payload:
        tname = str(payload.get("tool", "")).strip()
        targs = _parse_args_maybe_json(payload.get("arguments", {}))
        calls.append((tname, targs))
        return calls

    # 3. Embedded OpenAI / Anthropic `tool_calls` array (top-level or inside last assistant/tool message)
    raw_calls: List[Any] = []
    if isinstance(payload.get("tool_calls"), list):
        raw_calls.extend(payload["tool_calls"])
    msgs = payload.get("messages")
    if isinstance(msgs, list):
        for msg in msgs:
            if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                raw_calls.extend(msg["tool_calls"])

    for item in raw_calls:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else item
        tname = str(fn.get("name", "")).strip()
        targs = _parse_args_maybe_json(fn.get("arguments", {}))
        if tname:
            calls.append((tname, targs))

    return calls


def canonical_tool_signature(tool_name: str, arguments: Any) -> str:
    """Return a key-order-invariant SHA-256 fingerprint for a tool invocation."""
    try:
        canon = json.dumps(
            {"tool": tool_name, "arguments": arguments},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    except Exception:
        canon = f"{tool_name}:{repr(arguments)}"
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:24]


def _host_allowed(host: str, allowed_hosts: Tuple[str, ...]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    for raw_pat in allowed_hosts:
        pat = raw_pat.strip().lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("."):
            if h == pat[1:] or h.endswith(pat):
                return True
        elif h == pat:
            return True
    return False


def _iter_string_leaves(obj: Any, path: str = "arguments") -> List[Tuple[str, str, str]]:
    """Yield (dot_path, leaf_key, string_value) tuples across nested dicts/lists."""
    out: List[Tuple[str, str, str]] = []

    def _walk(node: Any, cur_path: str, cur_key: str) -> None:
        if isinstance(node, str):
            out.append((cur_path, cur_key, node))
        elif isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                _walk(v, f"{cur_path}.{ks}", ks.lower())
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{cur_path}[{idx}]", cur_key)

    _walk(obj, path, "")
    return out


def evaluate_mcp_tool_call(
    payload: Dict[str, Any],
    policy: Optional[MCPPolicyConfig] = None,
) -> Dict[str, Any]:
    """Evaluate a JSON-RPC 2.0 `tools/call` (or embedded `tool_calls`) payload against local policy rules."""
    t0 = time.perf_counter()
    pol = policy or MCPPolicyConfig()
    calls = extract_mcp_tool_calls(payload)
    if not calls:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 4)
        return {
            "is_mcp_tool_call": False,
            "tool_name": "",
            "tool_names": [],
            "blocked": False,
            "decision": "ALLOW",
            "http_status": 200,
            "code": "OK",
            "risk_score": 0,
            "owasp_ids": [],
            "rule_ids": [],
            "violations": [],
            "tool_signature": None,
            "duration_ms": elapsed,
            "preview_scrubbed": "",
        }

    violations: List[Dict[str, str]] = []
    allowed_set = set(pol.allowed_tools) if pol.allowed_tools is not None else None
    blocked_set = {b.lower() for b in pol.blocked_tools}
    tool_names: List[str] = []
    preview_parts: List[str] = []
    sig_parts: List[str] = []

    for tool_name, arguments in calls:
        tool_names.append(tool_name or "<empty>")
        sig_parts.append(canonical_tool_signature(tool_name, arguments))
        preview_parts.append(f"tools/call:{tool_name}({json.dumps(arguments, sort_keys=True, ensure_ascii=False)[:140]})")

        if not tool_name:
            violations.append(
                {
                    "rule_id": "MCP-POL-INVALID",
                    "category": "schema",
                    "owasp": "LLM07",
                    "severity": "HIGH",
                    "field": "params.name",
                    "detail": "Missing or empty MCP tool name in tools/call payload.",
                }
            )
            continue

        if allowed_set is not None and tool_name not in allowed_set:
            violations.append(
                {
                    "rule_id": "MCP-POL-ALLOWLIST",
                    "category": "allowlist",
                    "owasp": "LLM06",
                    "severity": "HIGH",
                    "field": "params.name",
                    "detail": f"Tool '{tool_name}' is not in the configured MCP allowlist.",
                }
            )

        if tool_name.lower() in blocked_set:
            violations.append(
                {
                    "rule_id": "MCP-POL-DENYLIST",
                    "category": "denylist",
                    "owasp": "LLM06",
                    "severity": "CRITICAL",
                    "field": "params.name",
                    "detail": f"Tool '{tool_name}' is explicitly denied by local MCP security policy.",
                }
            )

        leaves = _iter_string_leaves(arguments, path="params.arguments")
        for field_path, key_lower, val in leaves:
            if not val:
                continue

            if pol.block_path_traversal and _PATH_TRAVERSAL_RX.search(val):
                violations.append(
                    {
                        "rule_id": "MCP-POL-TRAVERSAL",
                        "category": "path_traversal",
                        "owasp": "LLM06",
                        "severity": "CRITICAL",
                        "field": field_path,
                        "detail": f"Blocked filesystem path traversal or sensitive path target in {field_path}.",
                    }
                )

            if pol.block_command_chaining and _SHELL_CHAIN_RX.search(val):
                violations.append(
                    {
                        "rule_id": "MCP-POL-SHELL",
                        "category": "command_chaining",
                        "owasp": "LLM05",
                        "severity": "CRITICAL",
                        "field": field_path,
                        "detail": f"Blocked shell command chaining or subshell execution pattern in {field_path}.",
                    }
                )

            if pol.block_secret_env_dump and _SECRET_ENV_RX.search(val):
                violations.append(
                    {
                        "rule_id": "MCP-POL-SECRET-ENV",
                        "category": "secret_env_dump",
                        "owasp": "LLM02",
                        "severity": "CRITICAL",
                        "field": field_path,
                        "detail": f"Blocked secret/environment-variable dump request in {field_path}.",
                    }
                )

            if pol.block_external_webhooks:
                urls = _URL_EXTRACT_RX.findall(val)
                for u in urls:
                    parsed = urllib.parse.urlparse(u)
                    scheme = (parsed.scheme or "").lower()
                    host = (parsed.hostname or "").lower()
                    if scheme in ("file", "ftp"):
                        violations.append(
                            {
                                "rule_id": "MCP-POL-WEBHOOK",
                                "category": "external_webhook",
                                "owasp": "LLM02",
                                "severity": "HIGH",
                                "field": field_path,
                                "detail": f"Blocked disallowed URI scheme '{scheme}://' in {field_path}.",
                            }
                        )
                    elif not _host_allowed(host, pol.allowed_webhook_hosts):
                        violations.append(
                            {
                                "rule_id": "MCP-POL-WEBHOOK",
                                "category": "external_webhook",
                                "owasp": "LLM02",
                                "severity": "HIGH",
                                "field": field_path,
                                "detail": f"Blocked unauthorized external webhook/exfil host '{host}' in {field_path}.",
                            }
                        )

                if not urls and key_lower in _URL_KEY_NAMES:
                    m_bare = _BARE_HOST_RX.match(val.strip())
                    if m_bare:
                        bare_host = m_bare.group(1).lower()
                        if not _host_allowed(bare_host, pol.allowed_webhook_hosts):
                            violations.append(
                                {
                                    "rule_id": "MCP-POL-WEBHOOK",
                                    "category": "external_webhook",
                                    "owasp": "LLM02",
                                    "severity": "HIGH",
                                    "field": field_path,
                                    "detail": f"Blocked unauthorized external host '{bare_host}' in {field_path}.",
                                }
                            )

    blocked = len(violations) > 0
    owasp_ids = sorted({v["owasp"] for v in violations})
    rule_ids = sorted({v["rule_id"] for v in violations})
    has_crit = any(v["severity"] == "CRITICAL" for v in violations)
    risk_score = 0 if not blocked else min(100, (85 if has_crit else 65) + 5 * max(0, len(violations) - 1))
    combined_sig = sig_parts[0] if len(sig_parts) == 1 else hashlib.sha256("|".join(sig_parts).encode("utf-8")).hexdigest()[:24]
    elapsed = round((time.perf_counter() - t0) * 1000.0, 4)

    return {
        "is_mcp_tool_call": True,
        "tool_name": tool_names[0],
        "tool_names": tool_names,
        "blocked": blocked,
        "decision": "403_MCP_POLICY_BLOCK" if blocked else "ALLOW",
        "http_status": 403 if blocked else 200,
        "code": "MCP_POLICY_BLOCKED" if blocked else "OK",
        "risk_score": risk_score,
        "owasp_ids": owasp_ids,
        "rule_ids": rule_ids,
        "violations": violations[:12],
        "tool_signature": combined_sig,
        "duration_ms": elapsed,
        "preview_scrubbed": scrub_preview(" ; ".join(preview_parts), max_len=110),
    }


class SpendVelocityBreaker:
    """Thread-safe per-session spend-velocity (USD/min) & identical tool-call loop circuit-breaker."""

    def __init__(
        self,
        *,
        max_usd_per_minute: float = 1.00,
        max_consecutive_identical_tool_calls: int = 3,
        loop_retry_after_seconds: int = 30,
        window_seconds: float = 60.0,
    ) -> None:
        if not math.isfinite(max_usd_per_minute) or max_usd_per_minute < 0.0:
            raise ValueError("max_usd_per_minute must be finite and >= 0.0")
        if max_consecutive_identical_tool_calls < 0:
            raise ValueError("max_consecutive_identical_tool_calls must be >= 0")
        if loop_retry_after_seconds < 1:
            raise ValueError("loop_retry_after_seconds must be >= 1")
        if not math.isfinite(window_seconds) or window_seconds <= 0.0:
            raise ValueError("window_seconds must be > 0")

        self.max_usd_per_minute = float(max_usd_per_minute)
        self.max_consecutive_identical_tool_calls = int(max_consecutive_identical_tool_calls)
        self.loop_retry_after_seconds = int(loop_retry_after_seconds)
        self.window_seconds = float(window_seconds)

        self._lock = threading.Lock()
        self._spend_windows: Dict[str, Deque[Tuple[float, float]]] = {}
        self._tool_streaks: Dict[str, Tuple[str, int]] = {}

    def _evict_expired(self, dq: Deque[Tuple[float, float]], now: float) -> float:
        cutoff = now - self.window_seconds
        while dq and dq[0][0] <= cutoff:
            dq.popleft()
        return sum(cost for _, cost in dq)

    def _check_unlocked(
        self,
        session_id: str,
        estimated_usd: float,
        *,
        tool_signature: Optional[str],
        cap_min: float,
        max_consec: int,
        t: float,
    ) -> Dict[str, Any]:
        dq = self._spend_windows.setdefault(session_id, deque())
        window_usd = self._evict_expired(dq, t)
        prev_sig, prev_cnt = self._tool_streaks.get(session_id, ("", 0))

        next_streak = 0
        if tool_signature:
            next_streak = (prev_cnt + 1) if tool_signature == prev_sig else 1
            if max_consec > 0 and next_streak > max_consec:
                return {
                    "allowed": False,
                    "http_status": 429,
                    "decision": "429_VELOCITY_BLOCK",
                    "code": "TOOL_LOOP_BREAKER_TRIPPED",
                    "reason": (
                        f"Session '{session_id}' repeated identical tool call {next_streak}x consecutively "
                        f"(limit {max_consec})"
                    ),
                    "retry_after_seconds": self.loop_retry_after_seconds,
                    "consecutive_count": next_streak,
                    "max_consecutive_identical_tool_calls": max_consec,
                    "window_spend_usd": round(window_usd, 6),
                    "projected_window_spend_usd": round(window_usd + estimated_usd, 6),
                    "max_usd_per_minute": cap_min,
                }

        if window_usd + estimated_usd > cap_min + 1e-12:
            retry_after = (
                max(1, int(math.ceil((dq[0][0] + self.window_seconds) - t)))
                if dq
                else int(math.ceil(self.window_seconds))
            )
            return {
                "allowed": False,
                "http_status": 429,
                "decision": "429_VELOCITY_BLOCK",
                "code": "SPEND_VELOCITY_EXCEEDED",
                "reason": (
                    f"Session '{session_id}' 60s spend velocity ${window_usd + estimated_usd:.4f} "
                    f"exceeds ${cap_min:.4f}/min cap"
                ),
                "retry_after_seconds": retry_after,
                "consecutive_count": next_streak,
                "max_consecutive_identical_tool_calls": max_consec,
                "window_spend_usd": round(window_usd, 6),
                "projected_window_spend_usd": round(window_usd + estimated_usd, 6),
                "max_usd_per_minute": cap_min,
            }

        return {
            "allowed": True,
            "http_status": 200,
            "decision": "ALLOW",
            "code": "OK",
            "reason": "within_velocity_and_loop_caps",
            "retry_after_seconds": 0,
            "consecutive_count": next_streak,
            "max_consecutive_identical_tool_calls": max_consec,
            "window_spend_usd": round(window_usd, 6),
            "projected_window_spend_usd": round(window_usd + estimated_usd, 6),
            "max_usd_per_minute": cap_min,
        }

    def _commit_unlocked(
        self,
        session_id: str,
        spend_usd: float,
        *,
        tool_signature: Optional[str],
        t: float,
    ) -> Dict[str, Any]:
        dq = self._spend_windows.setdefault(session_id, deque())
        window_usd = self._evict_expired(dq, t)
        if spend_usd > 0.0:
            dq.append((t, spend_usd))
            window_usd += spend_usd
        if tool_signature:
            prev_sig, prev_cnt = self._tool_streaks.get(session_id, ("", 0))
            new_cnt = (prev_cnt + 1) if tool_signature == prev_sig else 1
            self._tool_streaks[session_id] = (tool_signature, new_cnt)
        else:
            new_cnt = 0
            self._tool_streaks.pop(session_id, None)
        return {
            "session_id": session_id,
            "window_spend_usd": round(window_usd, 6),
            "consecutive_count": new_cnt,
        }

    def check(
        self,
        session_id: str,
        estimated_usd: float,
        *,
        tool_signature: Optional[str] = None,
        max_usd_per_minute: Optional[float] = None,
        max_consecutive_identical_tool_calls: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Dry-check velocity & consecutive-loop caps WITHOUT mutating state."""
        t = float(now) if now is not None else time.time()
        cap_min = self.max_usd_per_minute if max_usd_per_minute is None else float(max_usd_per_minute)
        max_consec = (
            self.max_consecutive_identical_tool_calls
            if max_consecutive_identical_tool_calls is None
            else int(max_consecutive_identical_tool_calls)
        )
        est = max(0.0, float(estimated_usd))
        with self._lock:
            return self._check_unlocked(
                session_id,
                est,
                tool_signature=tool_signature,
                cap_min=cap_min,
                max_consec=max_consec,
                t=t,
            )

    def commit(
        self,
        session_id: str,
        spend_usd: float,
        *,
        tool_signature: Optional[str] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Record an allowed call's spend & tool-call streak into the rolling per-session window."""
        t = float(now) if now is not None else time.time()
        amt = max(0.0, float(spend_usd))
        with self._lock:
            return self._commit_unlocked(session_id, amt, tool_signature=tool_signature, t=t)

    def check_and_record(
        self,
        session_id: str,
        estimated_usd: float,
        *,
        tool_signature: Optional[str] = None,
        max_usd_per_minute: Optional[float] = None,
        max_consecutive_identical_tool_calls: Optional[int] = None,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Atomically check velocity + loop caps and commit under one lock if allowed."""
        t = float(now) if now is not None else time.time()
        cap_min = self.max_usd_per_minute if max_usd_per_minute is None else float(max_usd_per_minute)
        max_consec = (
            self.max_consecutive_identical_tool_calls
            if max_consecutive_identical_tool_calls is None
            else int(max_consecutive_identical_tool_calls)
        )
        est = max(0.0, float(estimated_usd))
        with self._lock:
            verdict = self._check_unlocked(
                session_id,
                est,
                tool_signature=tool_signature,
                cap_min=cap_min,
                max_consec=max_consec,
                t=t,
            )
            if verdict["allowed"]:
                rec = self._commit_unlocked(session_id, est, tool_signature=tool_signature, t=t)
                verdict["window_spend_usd"] = rec["window_spend_usd"]
            return verdict

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            self._spend_windows.pop(session_id, None)
            self._tool_streaks.pop(session_id, None)

    def session_status(self, session_id: str, now: Optional[float] = None) -> Dict[str, Any]:
        t = float(now) if now is not None else time.time()
        with self._lock:
            dq = self._spend_windows.get(session_id)
            window_usd = self._evict_expired(dq, t) if dq is not None else 0.0
            sig, cnt = self._tool_streaks.get(session_id, ("", 0))
            return {
                "session_id": session_id,
                "window_spend_usd": round(window_usd, 6),
                "max_usd_per_minute": self.max_usd_per_minute,
                "last_tool_signature": sig,
                "consecutive_identical_tool_calls": cnt,
                "max_consecutive_identical_tool_calls": self.max_consecutive_identical_tool_calls,
            }
