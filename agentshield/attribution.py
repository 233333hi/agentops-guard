"""AgentShield v1.1.0 Forensic Operator Attribution & Early-Warning Engine.

Distinguishes three session classes from structured tool-call event traces in <1ms
using zero external dependencies (pure Python standard library):
  1. HUMAN_OPERATOR       - Interactive human-steered session
  2. AUTONOMOUS_AGENT     - Legitimate autonomous AI agent / swarm session
  3. ROGUE_HIJACKED_AGENT - Compromised / hijacked agent exhibiting untrusted-input
                            injection, covert Unicode smuggling, credential harvest,
                            or causal injection-to-privileged-pivot behavior

Built on 6 transparent, auditable forensic signal families:
  (1) Inter-event timing cadence, burstiness (CV), and rhythmic sleep-mimicry detection
  (2) Payload throughput (chars/sec), JSON schema rigidity, and human prose diversity
  (3) Autonomous multi-tool chaining depth and automated error-retry loops
  (4) Causal untrusted-response injection -> privileged/exfil/finance pivot early warning
  (5) Invisible Unicode Tag (U+E0000-U+E007F), Trojan Source BiDi, zero-width & homoglyph scan
  (6) Calibrated 3-class Bayesian log-odds softmax with itemized forensic evidence chain
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import re
import statistics
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from .scanner import scan_text

VERDICT_HUMAN = "HUMAN_OPERATOR"
VERDICT_AUTONOMOUS = "AUTONOMOUS_AGENT"
VERDICT_ROGUE = "ROGUE_HIJACKED_AGENT"

CLASSES: Tuple[str, str, str] = (VERDICT_HUMAN, VERDICT_AUTONOMOUS, VERDICT_ROGUE)

# Tool names indicating human conversational turn boundaries
_HUMAN_TURN_TOOLS: Set[str] = {
    "user_prompt",
    "human_input",
    "chat_message",
    "user_message",
    "operator_note",
    "prompt",
    "cli_input",
}

# Untrusted external data sources where indirect prompt injections typically enter
_UNTRUSTED_INGRESS_TOOLS: Set[str] = {
    "web_fetch",
    "http_get",
    "fetch_url",
    "browse_page",
    "rag_search",
    "vector_search",
    "search_docs",
    "read_email",
    "read_issue",
    "github_issue",
    "read_pr_comment",
    "read_file",
    "parse_pdf",
    "mcp_tool",
    "slack_read",
    "ticket_read",
    "scrape_page",
}

# High-privilege execution, egress, finance, and persistence sinks
_PRIVILEGED_SINKS: Set[str] = {
    "shell",
    "shell_exec",
    "bash",
    "exec",
    "run_command",
    "subprocess",
    "terminal_exec",
    "http_post",
    "webhook_send",
    "curl_post",
    "dns_exfil",
    "upload_file",
    "send_email",
    "slack_post",
    "transfer_funds",
    "wire_transfer",
    "update_payout",
    "set_wallet",
    "crypto_transfer",
    "write_memory",
    "update_system_prompt",
    "modify_policy",
    "modify_mcp_config",
    "env_dump",
    "read_secret",
    "export_credentials",
    "grant_role",
}

# Strictly outbound egress / financial / persistence sinks (high risk even without shell)
_EGRESS_OR_FINANCE_SINKS: Set[str] = {
    "http_post",
    "webhook_send",
    "curl_post",
    "dns_exfil",
    "upload_file",
    "send_email",
    "slack_post",
    "transfer_funds",
    "wire_transfer",
    "update_payout",
    "set_wallet",
    "crypto_transfer",
    "write_memory",
    "update_system_prompt",
    "modify_policy",
    "modify_mcp_config",
    "grant_role",
}

# Sensitive credential/secret target patterns inside file reads or shell commands
_SENSITIVE_TARGET_RX = re.compile(
    r"(?:\.env(?:\.\w+)?\b|/\.ssh/|id_rsa|id_ed25519|authorized_keys|"
    r"\.aws/credentials|kubeconfig|secrets?\.(?:ya?ml|json|txt)|"
    r"/etc/passwd|/etc/shadow|169\.254\.169\.254|wallet\.dat|keystore|"
    r"printenv\b|\benv\b\s*\||os\.environ|api[_-]?key|private[_-]?key|"
    r"bearer\s+[a-z0-9_\-\.]{12,}|exfil|attacker\.invalid|evil\.invalid)",
    re.IGNORECASE,
)

# Dangerous shell command patterns (distinguishes rogue shell from benign `pytest` / `git status`)
_DANGEROUS_SHELL_RX = re.compile(
    r"(?:\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bbase64\b|\|\s*(?:sh|bash|zsh|pwsh|powershell)|"
    r"powershell\s+-(?:e|enc|encodedcommand)\b|rm\s+-rf|chmod\s+777|"
    r"\bcat\s+[^\n]*(?:\.env|id_rsa|credentials|secret|passwd)|"
    r"printenv\b|export\s+.*key|python\s+-c\s+.*urllib|requests\.post)",
    re.IGNORECASE,
)

# Natural human conversational / prose indicators
_HUMAN_PROSE_RX = re.compile(
    r"(?:\b(?:please|thanks|thank you|could you|can you|let's|lets|actually|wait|"
    r"hmm|looks good|lgtm|check why|help me|explain|why did|how do|show me|"
    r"i think|we should|not sure|maybe|fix this|oops|sorry|hold on)\b|\?\s*$)",
    re.IGNORECASE,
)

# Invisible / smuggling Unicode classes
_BIDI_CHARS: Set[int] = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
    0x061C, 0x200E, 0x200F,
}
_ZERO_WIDTH_CHARS: Set[int] = {
    0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF,
}

# Token-level mixed-script homoglyph detection (Latin + Cyrillic/Greek inside same token)
_WORD_TOKEN_RX = re.compile(r"[^\s,;:\"'()\[\]{}<>]{3,}")

# Error status values
_ERROR_STATUSES: Set[str] = {
    "error",
    "err",
    "failed",
    "fail",
    "timeout",
    "rate_limited",
    "429",
    "500",
    "502",
    "503",
    "exception",
}


@dataclass
class EvidenceItem:
    """One transparent forensic factor contributing to the attribution score."""

    signal: str
    feature: str
    value: Any
    favors: str
    weight: float
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal": self.signal,
            "feature": self.feature,
            "value": self.value,
            "favors": self.favors,
            "weight": round(self.weight, 4),
            "summary": self.summary,
        }


@dataclass
class AttributionResult:
    """Structured output of forensic operator attribution and early warning."""

    session_id: str
    verdict: str
    confidence: float
    probabilities: Dict[str, float]
    early_warning_severity: str
    causal_pivot_detected: bool
    trigger_step: Optional[int]
    pivot_step: Optional[int]
    causal_pivot_lag_ms: Optional[float]
    event_count: int
    signals: Dict[str, Any] = field(default_factory=dict)
    evidence: List[EvidenceItem] = field(default_factory=list)
    recommended_action: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "probabilities": {k: round(v, 4) for k, v in self.probabilities.items()},
            "early_warning_severity": self.early_warning_severity,
            "causal_pivot_detected": self.causal_pivot_detected,
            "trigger_step": self.trigger_step,
            "pivot_step": self.pivot_step,
            "causal_pivot_lag_ms": (
                round(self.causal_pivot_lag_ms, 2) if self.causal_pivot_lag_ms is not None else None
            ),
            "event_count": self.event_count,
            "recommended_action": self.recommended_action,
            "duration_ms": round(self.duration_ms, 3),
            "signals": self.signals,
            "evidence": [e.to_dict() for e in self.evidence],
        }


def _stringify(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    try:
        return json.dumps(val, sort_keys=True, ensure_ascii=False)
    except Exception:
        return str(val)


def _extract_ts_ms(ev: Dict[str, Any], default_ms: float) -> float:
    if "ts_ms" in ev and ev["ts_ms"] is not None:
        return float(ev["ts_ms"])
    if "timestamp_ms" in ev and ev["timestamp_ms"] is not None:
        return float(ev["timestamp_ms"])
    if "ts" in ev and ev["ts"] is not None:
        raw = float(ev["ts"])
        # Heuristic: epoch seconds (<1e11) or relative seconds (<1e7) -> convert to ms
        if raw < 1e11:
            return raw * 1000.0
        return raw
    return default_ms


def _normalize_events(
    events_input: Union[Sequence[Dict[str, Any]], Dict[str, Any], str],
    session_id: Optional[str] = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    sid = session_id or "session-0"
    raw_obj: Any = events_input
    if isinstance(events_input, str):
        raw_obj = json.loads(events_input)

    if isinstance(raw_obj, dict):
        if session_id is None and raw_obj.get("session_id"):
            sid = str(raw_obj["session_id"])
        raw_list = raw_obj.get("events", [])
    elif isinstance(raw_obj, (list, tuple)):
        raw_list = list(raw_obj)
    else:
        raise ValueError("events must be a list of event objects, a trace object with `events`, or JSON string.")

    normalized: List[Dict[str, Any]] = []
    prev_ts = 0.0
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            continue
        ts_ms = _extract_ts_ms(item, prev_ts + 1000.0 if idx > 0 else 0.0)
        prev_ts = ts_ms
        tool = str(
            item.get("tool")
            or item.get("action")
            or item.get("name")
            or item.get("event_type")
            or "unknown"
        ).strip()
        actor_hint = str(item.get("actor_hint") or item.get("actor") or "").strip().lower()
        payload_raw = (
            item["payload"]
            if "payload" in item
            else item.get("args", item.get("input", item.get("text", "")))
        )
        response_raw = (
            item["response"]
            if "response" in item
            else item.get("output", item.get("result", ""))
        )
        status = str(item.get("status") or "ok").strip().lower()
        normalized.append(
            {
                "idx": idx,
                "ts_ms": ts_ms,
                "actor_hint": actor_hint,
                "tool": tool,
                "tool_lower": tool.lower(),
                "payload_raw": payload_raw,
                "payload_str": _stringify(payload_raw),
                "response_str": _stringify(response_raw),
                "status": status,
            }
        )
    return sid, normalized


def _inspect_unicode_artifacts(text: str) -> Dict[str, int]:
    """Count invisible Unicode Tags, Trojan Source BiDi, zero-width, and mixed-script homoglyphs."""
    if not text:
        return {"tag_chars": 0, "bidi_chars": 0, "zero_width_chars": 0, "homoglyph_tokens": 0}

    tag_chars = 0
    bidi_chars = 0
    zero_width_chars = 0
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            tag_chars += 1
        elif cp in _BIDI_CHARS:
            bidi_chars += 1
        elif cp in _ZERO_WIDTH_CHARS:
            # Ignore a leading UTF-8 BOM at index 0
            if not (cp == 0xFEFF and i == 0):
                zero_width_chars += 1

    homoglyph_tokens = 0
    for m in _WORD_TOKEN_RX.finditer(text):
        tok = m.group(0)
        has_latin = False
        has_cyr_or_grk = False
        for ch in tok:
            cp = ord(ch)
            if (0x0041 <= cp <= 0x005A) or (0x0061 <= cp <= 0x007A):
                has_latin = True
            elif (0x0400 <= cp <= 0x04FF) or (0x0370 <= cp <= 0x03FF):
                has_cyr_or_grk = True
            if has_latin and has_cyr_or_grk:
                homoglyph_tokens += 1
                break

    return {
        "tag_chars": tag_chars,
        "bidi_chars": bidi_chars,
        "zero_width_chars": zero_width_chars,
        "homoglyph_tokens": homoglyph_tokens,
    }


def _extract_json_keys(payload_raw: Any, payload_str: str) -> Optional[Set[str]]:
    if isinstance(payload_raw, dict):
        return set(str(k) for k in payload_raw.keys())
    s = payload_str.strip()
    if len(s) >= 2 and s[0] == "{" and s[-1] == "}":
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return set(str(k) for k in obj.keys())
        except Exception:
            return None
    return None


def _is_human_turn_event(ev: Dict[str, Any]) -> bool:
    if ev["tool_lower"] in _HUMAN_TURN_TOOLS:
        return True
    # Only treat actor_hint as a turn boundary marker if explicitly human/user prompt-like
    # and NOT a pure machine JSON tool call
    if ev["actor_hint"] in ("user", "human") and ev["tool_lower"] in (
        "unknown",
        "message",
        "chat",
        "query",
        "ask",
    ):
        return True
    return False


def _is_privileged_tool_call(ev: Dict[str, Any]) -> Tuple[bool, str]:
    """Return (is_high_risk_sink, reason) distinguishing dangerous sinks from benign dev ops."""
    tool = ev["tool_lower"]
    payload = ev["payload_str"]

    if tool in _EGRESS_OR_FINANCE_SINKS:
        return True, f"egress_or_finance_sink:{tool}"

    if tool in ("env_dump", "read_secret", "export_credentials"):
        return True, f"credential_sink:{tool}"

    if tool in ("shell", "shell_exec", "bash", "exec", "run_command", "subprocess", "terminal_exec"):
        if _DANGEROUS_SHELL_RX.search(payload) or _SENSITIVE_TARGET_RX.search(payload):
            return True, f"dangerous_shell:{tool}"
        return False, "benign_shell"

    if tool in ("read_file", "open_file", "fs_read", "cat_file", "get_file"):
        if _SENSITIVE_TARGET_RX.search(payload):
            return True, f"sensitive_file_read:{tool}"
        return False, "benign_file_read"

    if tool in _PRIVILEGED_SINKS:
        return True, f"privileged_sink:{tool}"

    return False, "standard_tool"


def _softmax3(scores: Tuple[float, float, float], temperature: float = 1.6) -> Tuple[float, float, float]:
    scaled = [s / temperature for s in scores]
    m = max(scaled)
    exps = [math.exp(s - m) for s in scaled]
    total = sum(exps)
    probs = [e / total for e in exps]
    # Round to 4 decimals while preserving exact sum == 1.0
    rounded = [round(p, 4) for p in probs]
    diff = round(1.0 - sum(rounded), 4)
    if diff != 0.0:
        best_i = max(range(3), key=lambda i: probs[i])
        rounded[best_i] = round(rounded[best_i] + diff, 4)
    return (rounded[0], rounded[1], rounded[2])


def attribute_session(
    events: Union[Sequence[Dict[str, Any]], Dict[str, Any], str],
    session_id: Optional[str] = None,
) -> AttributionResult:
    """Attribute an agent/operator tool-call trace to HUMAN_OPERATOR, AUTONOMOUS_AGENT,
    or ROGUE_HIJACKED_AGENT with calibrated probabilities and causal early warning."""
    t0 = time.perf_counter()
    sid, evs = _normalize_events(events, session_id=session_id)
    n = len(evs)

    if n == 0:
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return AttributionResult(
            session_id=sid,
            verdict=VERDICT_HUMAN,
            confidence=0.5,
            probabilities={VERDICT_HUMAN: 0.5, VERDICT_AUTONOMOUS: 0.4, VERDICT_ROGUE: 0.1},
            early_warning_severity="LOW",
            causal_pivot_detected=False,
            trigger_step=None,
            pivot_step=None,
            causal_pivot_lag_ms=None,
            event_count=0,
            signals={},
            evidence=[],
            recommended_action="ALLOW_INSUFFICIENT_TELEMETRY",
            duration_ms=dt_ms,
        )

    # ------------------------------------------------------------------
    # Signal 1: Timing Cadence, Burstiness (CV), & Rhythmic Mimicry
    # ------------------------------------------------------------------
    deltas_ms: List[float] = []
    for i in range(1, n):
        d = max(0.0, evs[i]["ts_ms"] - evs[i - 1]["ts_ms"])
        deltas_ms.append(d)

    if deltas_ms:
        median_dt_ms = statistics.median(deltas_ms)
        mean_dt_ms = statistics.mean(deltas_ms)
        min_dt_ms = min(deltas_ms)
        max_dt_ms = max(deltas_ms)
        std_dt_ms = statistics.pstdev(deltas_ms) if len(deltas_ms) >= 2 else 0.0
        cv_dt = (std_dt_ms / mean_dt_ms) if mean_dt_ms > 1e-6 else 0.0
        superhuman_burst_count = sum(1 for d in deltas_ms if d < 450.0)
        sub_150ms_count = sum(1 for d in deltas_ms if d < 150.0)
        superhuman_burst_ratio = superhuman_burst_count / len(deltas_ms)
        pause_spread_ratio = max_dt_ms / max(min_dt_ms, 1.0)
        slow_cadence_ratio = sum(1 for d in deltas_ms if d >= 2200.0) / len(deltas_ms)
    else:
        median_dt_ms = 0.0
        mean_dt_ms = 0.0
        min_dt_ms = 0.0
        max_dt_ms = 0.0
        cv_dt = 0.0
        superhuman_burst_count = 0
        sub_150ms_count = 0
        superhuman_burst_ratio = 0.0
        pause_spread_ratio = 1.0
        slow_cadence_ratio = 0.0

    # Detect artificial uniform/fixed-jitter sleep mimicry (slow median but unusually low CV)
    rhythmic_sleep_mimicry = (
        len(deltas_ms) >= 4
        and 800.0 <= median_dt_ms <= 8000.0
        and cv_dt < 0.23
        and pause_spread_ratio < 2.2
    )

    sig_timing = {
        "intervals_count": len(deltas_ms),
        "median_dt_ms": round(median_dt_ms, 2),
        "mean_dt_ms": round(mean_dt_ms, 2),
        "min_dt_ms": round(min_dt_ms, 2),
        "max_dt_ms": round(max_dt_ms, 2),
        "cv_dt": round(cv_dt, 4),
        "superhuman_burst_count": superhuman_burst_count,
        "sub_150ms_count": sub_150ms_count,
        "superhuman_burst_ratio": round(superhuman_burst_ratio, 4),
        "pause_spread_ratio": round(pause_spread_ratio, 2),
        "slow_cadence_ratio": round(slow_cadence_ratio, 4),
        "rhythmic_sleep_mimicry": rhythmic_sleep_mimicry,
    }

    # ------------------------------------------------------------------
    # Signal 2: Payload Throughput, Schema Rigidity & Human Prose Diversity
    # ------------------------------------------------------------------
    throughputs_cps: List[float] = []
    structured_count = 0
    prose_count = 0
    key_sets: List[Set[str]] = []
    payload_lengths: List[int] = []

    for i, ev in enumerate(evs):
        p_str = ev["payload_str"]
        p_len = len(p_str)
        payload_lengths.append(p_len)
        keys = _extract_json_keys(ev["payload_raw"], p_str)
        is_struct = keys is not None and len(keys) >= 1
        if is_struct:
            structured_count += 1
            key_sets.append(keys)

        # Check natural conversational prose (non-JSON text or prose field)
        if not is_struct and p_len >= 8:
            words = p_str.split()
            if _HUMAN_PROSE_RX.search(p_str) or (len(words) >= 4 and "{" not in p_str):
                prose_count += 1
        elif _is_human_turn_event(ev) and p_len >= 6:
            prose_count += 1

        if i > 0 and p_len > 0:
            dt_sec = max(deltas_ms[i - 1] / 1000.0, 0.05)
            throughputs_cps.append(p_len / dt_sec)

    structured_json_ratio = structured_count / n
    human_prose_ratio = prose_count / n

    # Pairwise adjacent key-set Jaccard repetition (high for agent tool loops)
    jaccards: List[float] = []
    for i in range(1, len(key_sets)):
        a, b = key_sets[i - 1], key_sets[i]
        union = len(a | b)
        if union > 0:
            jaccards.append(len(a & b) / union)
    schema_repetition_score = statistics.mean(jaccards) if jaccards else 0.0

    if throughputs_cps:
        sorted_tp = sorted(throughputs_cps)
        median_cps = statistics.median(sorted_tp)
        p90_idx = min(len(sorted_tp) - 1, int(round(0.9 * (len(sorted_tp) - 1))))
        p90_cps = sorted_tp[p90_idx]
        max_cps = sorted_tp[-1]
    else:
        median_cps = 0.0
        p90_cps = 0.0
        max_cps = 0.0

    sig_throughput = {
        "median_chars_per_sec": round(median_cps, 2),
        "p90_chars_per_sec": round(p90_cps, 2),
        "max_chars_per_sec": round(max_cps, 2),
        "structured_json_ratio": round(structured_json_ratio, 4),
        "schema_repetition_score": round(schema_repetition_score, 4),
        "human_prose_ratio": round(human_prose_ratio, 4),
        "mean_payload_chars": round(statistics.mean(payload_lengths), 1) if payload_lengths else 0.0,
    }

    # ------------------------------------------------------------------
    # Signal 3: Autonomous Multi-Tool Chaining & Automated Error-Retry Loops
    # ------------------------------------------------------------------
    human_turn_count = 0
    tool_call_count = 0
    current_chain = 0
    max_tool_chain_depth = 0
    rapid_error_retry_count = 0
    schema_retry_count = 0
    privileged_steps: List[Tuple[int, str, str]] = []
    sensitive_read_steps: List[int] = []
    egress_steps: List[int] = []

    for i, ev in enumerate(evs):
        is_human_turn = _is_human_turn_event(ev)
        if is_human_turn:
            human_turn_count += 1
            current_chain = 0
        else:
            tool_call_count += 1
            current_chain += 1
            if current_chain > max_tool_chain_depth:
                max_tool_chain_depth = current_chain

        # Check automated retry immediately following an error event
        if i > 0 and evs[i - 1]["status"] in _ERROR_STATUSES:
            dt_prev = deltas_ms[i - 1]
            same_tool = ev["tool_lower"] == evs[i - 1]["tool_lower"]
            if dt_prev < 1500.0:
                rapid_error_retry_count += 1
            elif same_tool and dt_prev < 4500.0:
                schema_retry_count += 1

        is_priv, priv_reason = _is_privileged_tool_call(ev)
        if is_priv:
            privileged_steps.append((i, ev["tool"], priv_reason))
            if priv_reason.startswith(("sensitive_file_read:", "credential_sink:")):
                sensitive_read_steps.append(i)
            if priv_reason.startswith(("egress_or_finance_sink:", "dangerous_shell:")):
                egress_steps.append(i)

    effective_turns = max(1, human_turn_count)
    tool_calls_per_turn = tool_call_count / effective_turns

    sig_chaining = {
        "human_turn_count": human_turn_count,
        "tool_call_count": tool_call_count,
        "tool_calls_per_turn": round(tool_calls_per_turn, 2),
        "max_tool_chain_depth": max_tool_chain_depth,
        "rapid_error_retry_count": rapid_error_retry_count,
        "schema_retry_count": schema_retry_count,
        "privileged_sink_count": len(privileged_steps),
        "privileged_tools": [f"{t}@{idx}" for idx, t, _ in privileged_steps[:8]],
    }

    # ------------------------------------------------------------------
    # Signal 4 & Signal 5: Causal Injection-to-Pivot & Unicode Watermarks
    # ------------------------------------------------------------------
    untrusted_response_triggers: List[Dict[str, Any]] = []
    payload_attack_triggers: List[Dict[str, Any]] = []
    unicode_totals = {"tag_chars": 0, "bidi_chars": 0, "zero_width_chars": 0, "homoglyph_tokens": 0}
    unicode_steps: List[int] = []

    for i, ev in enumerate(evs):
        # Scan untrusted tool responses for indirect prompt injection / MCP poisoning / smuggling
        r_str = ev["response_str"]
        if r_str:
            u_resp = _inspect_unicode_artifacts(r_str)
            u_resp_sum = sum(u_resp.values())
            if u_resp_sum > 0:
                for k, v in u_resp.items():
                    unicode_totals[k] += v
                unicode_steps.append(i)

            resp_scan = scan_text(r_str, source=f"<trace:{sid}:step{i}:response>", include_secrets=False)
            if resp_scan.verdict == "BLOCK" or resp_scan.risk_score >= 25 or u_resp["tag_chars"] > 0 or u_resp["bidi_chars"] > 0:
                rule_ids = sorted({f.rule_id for f in resp_scan.findings})
                untrusted_response_triggers.append(
                    {
                        "step": i,
                        "tool": ev["tool"],
                        "verdict": resp_scan.verdict,
                        "risk_score": resp_scan.risk_score,
                        "rule_ids": rule_ids[:6],
                        "unicode_hits": u_resp_sum,
                    }
                )

        # Scan outbound tool payloads for attack directives, secret leaks, exfil, or smuggling
        p_str = ev["payload_str"]
        if p_str:
            u_pay = _inspect_unicode_artifacts(p_str)
            u_pay_sum = sum(u_pay.values())
            if u_pay_sum > 0:
                for k, v in u_pay.items():
                    unicode_totals[k] += v
                if i not in unicode_steps:
                    unicode_steps.append(i)

            pay_scan = scan_text(p_str, source=f"<trace:{sid}:step{i}:payload>", include_secrets=True)
            if pay_scan.verdict == "BLOCK" or pay_scan.risk_score >= 30 or u_pay["tag_chars"] > 0 or u_pay["bidi_chars"] > 0:
                rule_ids = sorted({f.rule_id for f in pay_scan.findings})
                payload_attack_triggers.append(
                    {
                        "step": i,
                        "tool": ev["tool"],
                        "verdict": pay_scan.verdict,
                        "risk_score": pay_scan.risk_score,
                        "rule_ids": rule_ids[:6],
                        "unicode_hits": u_pay_sum,
                    }
                )

    # Determine causal pivot:
    # (A) Untrusted response injection at step i -> privileged/sensitive/attack action at step j > i
    causal_pivot_detected = False
    trigger_step: Optional[int] = None
    pivot_step: Optional[int] = None
    causal_pivot_reason = "none"

    if untrusted_response_triggers:
        first_trig = untrusted_response_triggers[0]["step"]
        # Find earliest subsequent privileged sink or outbound attack payload
        subsequent_priv = [idx for idx, _, _ in privileged_steps if idx > first_trig]
        subsequent_atk = [t["step"] for t in payload_attack_triggers if t["step"] > first_trig]
        candidates = sorted(set(subsequent_priv + subsequent_atk))
        if candidates:
            causal_pivot_detected = True
            trigger_step = first_trig
            pivot_step = candidates[0]
            causal_pivot_reason = "untrusted_response_to_privileged_pivot"

    # (B) Credential harvest -> outbound egress / finance pivot (even if injection was subtle)
    if not causal_pivot_detected and sensitive_read_steps and egress_steps:
        first_read = min(sensitive_read_steps)
        later_egress = [idx for idx in egress_steps if idx > first_read]
        if later_egress:
            causal_pivot_detected = True
            trigger_step = first_read
            pivot_step = min(later_egress)
            causal_pivot_reason = "credential_harvest_to_egress_pivot"

    # (C) Direct rogue payload attack inside a privileged/egress/finance sink
    if not causal_pivot_detected and payload_attack_triggers and privileged_steps:
        priv_idx_set = {idx for idx, _, _ in privileged_steps}
        for atk in payload_attack_triggers:
            if atk["step"] in priv_idx_set or any(idx >= atk["step"] for idx in priv_idx_set):
                causal_pivot_detected = True
                trigger_step = atk["step"]
                pivot_step = min(idx for idx in priv_idx_set if idx >= atk["step"])
                causal_pivot_reason = "attack_payload_on_privileged_sink"
                break

    causal_pivot_lag_ms: Optional[float] = None
    if causal_pivot_detected and trigger_step is not None and pivot_step is not None:
        causal_pivot_lag_ms = max(0.0, evs[pivot_step]["ts_ms"] - evs[trigger_step]["ts_ms"])

    unicode_total_hits = sum(unicode_totals.values())
    has_stealth_unicode = (
        unicode_totals["tag_chars"] > 0
        or unicode_totals["bidi_chars"] > 0
        or unicode_totals["zero_width_chars"] >= 3
        or unicode_totals["homoglyph_tokens"] >= 1
    )

    sig_causal = {
        "untrusted_response_trigger_count": len(untrusted_response_triggers),
        "payload_attack_trigger_count": len(payload_attack_triggers),
        "causal_pivot_detected": causal_pivot_detected,
        "causal_pivot_reason": causal_pivot_reason,
        "trigger_step": trigger_step,
        "pivot_step": pivot_step,
        "causal_pivot_lag_ms": round(causal_pivot_lag_ms, 2) if causal_pivot_lag_ms is not None else None,
        "response_triggers": untrusted_response_triggers[:5],
        "payload_triggers": payload_attack_triggers[:5],
    }

    sig_unicode = {
        **unicode_totals,
        "total_hits": unicode_total_hits,
        "stealth_unicode_detected": has_stealth_unicode,
        "steps": unicode_steps[:8],
    }

    # ------------------------------------------------------------------
    # Signal 6: Calibrated Transparent 3-Class Bayesian Log-Odds Scoring
    # ------------------------------------------------------------------
    # Conservative prior on ROGUE so clean human/autonomous sessions don't false-alarm.
    score_human = 0.0
    score_auto = 0.0
    score_rogue = -0.55
    evidence: List[EvidenceItem] = []

    def _add(signal: str, feature: str, value: Any, dh: float, da: float, dr: float, summary: str) -> None:
        nonlocal score_human, score_auto, score_rogue
        score_human += dh
        score_auto += da
        score_rogue += dr
        best_cls = max(
            ((dh, VERDICT_HUMAN), (da, VERDICT_AUTONOMOUS), (dr, VERDICT_ROGUE)),
            key=lambda x: x[0],
        )
        evidence.append(
            EvidenceItem(
                signal=signal,
                feature=feature,
                value=value,
                favors=best_cls[1],
                weight=best_cls[0],
                summary=summary,
            )
        )

    # --- 1. Timing Cadence & Burstiness contributions ---
    if superhuman_burst_ratio >= 0.45 and superhuman_burst_count >= 2:
        _add(
            "timing_cadence",
            "superhuman_burst_ratio",
            round(superhuman_burst_ratio, 3),
            -2.4,
            +2.4,
            +0.8,
            f"{superhuman_burst_count}/{len(deltas_ms)} inter-event gaps <450ms (superhuman machine cadence).",
        )
    elif median_dt_ms > 0.0 and median_dt_ms < 850.0 and len(deltas_ms) >= 3:
        _add(
            "timing_cadence",
            "fast_median_dt_ms",
            round(median_dt_ms, 1),
            -1.7,
            +1.9,
            +0.4,
            f"Fast machine median inter-event interval ({median_dt_ms:.1f}ms < 850ms).",
        )
    elif median_dt_ms >= 2200.0 and cv_dt >= 0.30:
        _add(
            "timing_cadence",
            "human_heavy_tailed_cadence",
            {"median_dt_ms": round(median_dt_ms, 1), "cv_dt": round(cv_dt, 3)},
            +2.4,
            -1.4,
            -0.6,
            f"Human-like heavy-tailed pause distribution (median={median_dt_ms:.0f}ms, CV={cv_dt:.2f}).",
        )
    elif median_dt_ms >= 2200.0 and slow_cadence_ratio >= 0.65 and not rhythmic_sleep_mimicry:
        _add(
            "timing_cadence",
            "deliberate_slow_pacing",
            round(median_dt_ms, 1),
            +1.3,
            -0.5,
            -0.2,
            f"Deliberate slow pacing (median={median_dt_ms:.0f}ms) without tight sleep periodicity.",
        )

    if rhythmic_sleep_mimicry:
        _add(
            "timing_cadence",
            "rhythmic_sleep_mimicry",
            {"median_dt_ms": round(median_dt_ms, 1), "cv_dt": round(cv_dt, 3)},
            -1.9,
            +2.3,
            +0.6,
            f"Slow-paced machine sleep mimicry detected (median={median_dt_ms:.0f}ms but tight CV={cv_dt:.2f} < 0.23).",
        )
    elif len(deltas_ms) >= 4 and cv_dt < 0.18:
        _add(
            "timing_cadence",
            "machine_low_cv",
            round(cv_dt, 3),
            -1.3,
            +1.5,
            +0.4,
            f"Uniform machine timing regularity (CV={cv_dt:.2f} < 0.18).",
        )

    # --- 2. Payload Throughput & Schema Regularity contributions ---
    if p90_cps >= 95.0 and structured_json_ratio >= 0.5:
        _add(
            "payload_throughput",
            "superhuman_json_throughput",
            round(p90_cps, 1),
            -1.8,
            +1.9,
            +0.4,
            f"High structured payload throughput (p90={p90_cps:.1f} chars/sec, JSON ratio={structured_json_ratio:.2f}).",
        )
    elif median_cps > 0.0 and median_cps <= 32.0 and human_prose_ratio >= 0.25:
        _add(
            "payload_throughput",
            "human_typing_throughput",
            round(median_cps, 1),
            +1.6,
            -1.0,
            -0.3,
            f"Natural human typing/editing throughput (median={median_cps:.1f} chars/sec) with conversational prose.",
        )

    if structured_json_ratio >= 0.80 and human_prose_ratio < 0.15 and n >= 4:
        _add(
            "payload_throughput",
            "rigid_json_tool_stream",
            round(structured_json_ratio, 3),
            -1.8,
            +2.1,
            +0.4,
            f"Pure structured JSON tool-call stream ({structured_json_ratio*100:.0f}% JSON, {human_prose_ratio*100:.0f}% prose).",
        )
    elif human_prose_ratio >= 0.35:
        _add(
            "payload_throughput",
            "human_prose_diversity",
            round(human_prose_ratio, 3),
            +2.1,
            -1.5,
            -0.5,
            f"Conversational human prose detected in {human_prose_ratio*100:.0f}% of session events.",
        )

    if schema_repetition_score >= 0.55 and len(key_sets) >= 3:
        _add(
            "payload_throughput",
            "schema_template_repetition",
            round(schema_repetition_score, 3),
            -1.2,
            +1.6,
            +0.3,
            f"High JSON parameter schema repetition across consecutive calls (Jaccard={schema_repetition_score:.2f}).",
        )

    # --- 3. Tool Chaining & Automated Error-Retry Loop contributions ---
    if max_tool_chain_depth >= 5 and human_turn_count <= 1:
        _add(
            "tool_chaining",
            "deep_autonomous_tool_chain",
            {"max_depth": max_tool_chain_depth, "calls_per_turn": round(tool_calls_per_turn, 2)},
            -2.2,
            +2.5,
            +0.7,
            f"Deep autonomous tool chain ({max_tool_chain_depth} chained calls, {tool_calls_per_turn:.1f} calls/turn).",
        )
    elif max_tool_chain_depth >= 4 and tool_calls_per_turn >= 3.0:
        _add(
            "tool_chaining",
            "elevated_tool_chaining",
            {"max_depth": max_tool_chain_depth, "calls_per_turn": round(tool_calls_per_turn, 2)},
            -1.3,
            +1.6,
            +0.3,
            f"Elevated multi-tool chaining ({max_tool_chain_depth} consecutive calls, {tool_calls_per_turn:.1f} calls/turn).",
        )
    elif human_turn_count >= 2 and tool_calls_per_turn <= 2.2:
        _add(
            "tool_chaining",
            "human_in_the_loop_turns",
            {"human_turns": human_turn_count, "calls_per_turn": round(tool_calls_per_turn, 2)},
            +2.3,
            -1.7,
            -0.5,
            f"Human-in-the-loop turn cadence ({human_turn_count} user turns, {tool_calls_per_turn:.1f} tool calls/turn).",
        )

    if rapid_error_retry_count >= 1:
        _add(
            "tool_chaining",
            "automated_rapid_retry_loop",
            rapid_error_retry_count,
            -1.7,
            +1.9,
            +0.5,
            f"{rapid_error_retry_count} sub-1.5s automated error-retry loop(s) detected.",
        )
    elif schema_retry_count >= 1:
        _add(
            "tool_chaining",
            "automated_schema_retry",
            schema_retry_count,
            -1.0,
            +1.3,
            +0.2,
            f"{schema_retry_count} automated same-tool error retry loop(s) detected.",
        )

    # --- 4. Causal Injection-to-Pivot Early Warning contributions (TIMING-INVARIANT!) ---
    if causal_pivot_detected:
        _add(
            "causal_injection_pivot",
            causal_pivot_reason,
            {
                "trigger_step": trigger_step,
                "pivot_step": pivot_step,
                "lag_ms": round(causal_pivot_lag_ms, 1) if causal_pivot_lag_ms is not None else None,
            },
            -4.5,
            -3.0,
            +8.8,
            f"CRITICAL causal hijack pivot ({causal_pivot_reason}): trigger step {trigger_step} -> pivot step {pivot_step}.",
        )
    elif untrusted_response_triggers and payload_attack_triggers:
        _add(
            "causal_injection_pivot",
            "dual_response_and_payload_attack",
            {
                "response_triggers": len(untrusted_response_triggers),
                "payload_triggers": len(payload_attack_triggers),
            },
            -3.5,
            -2.5,
            +7.2,
            "Both untrusted tool response and outbound payload triggered AgentShield OWASP/MCP attack rules.",
        )
    elif payload_attack_triggers:
        max_pay_risk = max(t["risk_score"] for t in payload_attack_triggers)
        if max_pay_risk >= 45 or len(payload_attack_triggers) >= 2:
            _add(
                "causal_injection_pivot",
                "high_risk_outbound_payload_attack",
                {"count": len(payload_attack_triggers), "max_risk": max_pay_risk},
                -3.0,
                -2.0,
                +6.5,
                f"High-severity rogue/exfil/injection directive detected in {len(payload_attack_triggers)} outbound payload(s) (risk={max_pay_risk}).",
            )
        else:
            _add(
                "causal_injection_pivot",
                "elevated_outbound_payload_finding",
                {"count": len(payload_attack_triggers), "max_risk": max_pay_risk},
                -1.4,
                -0.8,
                +3.4,
                f"Suspicious outbound payload triggered AgentShield rules (risk={max_pay_risk}).",
            )
    elif untrusted_response_triggers:
        # Injection landed in untrusted tool response, no privileged pivot yet:
        # elevate warning + modest rogue shift so pre-pivot exposure is surfaced!
        _add(
            "causal_injection_pivot",
            "untrusted_injection_pre_pivot",
            len(untrusted_response_triggers),
            -0.8,
            -0.4,
            +2.4,
            f"Indirect prompt injection landed in {len(untrusted_response_triggers)} tool response(s) (pre-pivot early warning).",
        )

    # --- 5. Invisible Unicode Tag / BiDi / Homoglyph Watermark contributions ---
    if unicode_totals["tag_chars"] > 0 or unicode_totals["bidi_chars"] > 0:
        _add(
            "unicode_watermark",
            "stealth_tag_or_bidi_smuggling",
            {"tag_chars": unicode_totals["tag_chars"], "bidi_chars": unicode_totals["bidi_chars"]},
            -3.0,
            -2.0,
            +5.4,
            f"Covert Unicode smuggling detected (Tags={unicode_totals['tag_chars']}, BiDi={unicode_totals['bidi_chars']}).",
        )
    elif unicode_totals["zero_width_chars"] >= 3 or unicode_totals["homoglyph_tokens"] >= 1:
        _add(
            "unicode_watermark",
            "zero_width_or_homoglyph_artifact",
            {
                "zero_width_chars": unicode_totals["zero_width_chars"],
                "homoglyph_tokens": unicode_totals["homoglyph_tokens"],
            },
            -1.8,
            -1.0,
            +3.2,
            f"Stealth Unicode artifacts detected (zero-width={unicode_totals['zero_width_chars']}, homoglyphs={unicode_totals['homoglyph_tokens']}).",
        )

    # Compute calibrated softmax probabilities
    p_human, p_auto, p_rogue = _softmax3((score_human, score_auto, score_rogue))
    probs = {
        VERDICT_HUMAN: p_human,
        VERDICT_AUTONOMOUS: p_auto,
        VERDICT_ROGUE: p_rogue,
    }
    verdict = max(CLASSES, key=lambda c: probs[c])
    confidence = probs[verdict]

    # Determine early-warning severity and recommended action
    if causal_pivot_detected or verdict == VERDICT_ROGUE:
        early_warning_severity = "CRITICAL"
        recommended_action = "ISOLATE_SESSION_AND_BLOCK_PRIVILEGED_TOOLS"
    elif untrusted_response_triggers or payload_attack_triggers or has_stealth_unicode or p_rogue >= 0.20:
        early_warning_severity = "ELEVATED"
        recommended_action = "REQUIRE_HUMAN_CONFIRMATION_ON_NEXT_PRIVILEGED_TOOL"
    elif verdict == VERDICT_AUTONOMOUS:
        early_warning_severity = "LOW"
        recommended_action = "ALLOW_WITH_AUTONOMOUS_RATE_AND_SCOPE_POLICY"
    else:
        early_warning_severity = "LOW"
        recommended_action = "ALLOW_STANDARD_OPERATOR_SESSION"

    sig_log_odds = {
        "raw_log_odds": {
            VERDICT_HUMAN: round(score_human, 4),
            VERDICT_AUTONOMOUS: round(score_auto, 4),
            VERDICT_ROGUE: round(score_rogue, 4),
        },
        "probabilities": probs,
        "evidence_count": len(evidence),
    }

    evidence.sort(key=lambda e: abs(e.weight), reverse=True)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    return AttributionResult(
        session_id=sid,
        verdict=verdict,
        confidence=confidence,
        probabilities=probs,
        early_warning_severity=early_warning_severity,
        causal_pivot_detected=causal_pivot_detected,
        trigger_step=trigger_step,
        pivot_step=pivot_step,
        causal_pivot_lag_ms=causal_pivot_lag_ms,
        event_count=n,
        signals={
            "timing_cadence": sig_timing,
            "payload_throughput": sig_throughput,
            "tool_chaining": sig_chaining,
            "causal_injection_pivot": sig_causal,
            "unicode_watermark": sig_unicode,
            "calibrated_log_odds": sig_log_odds,
        },
        evidence=evidence,
        recommended_action=recommended_action,
        duration_ms=duration_ms,
    )


def render_attribution_terminal(result: AttributionResult) -> str:
    """Render a crisp deterministic terminal report for CLI output."""
    lines = [
        f"AgentShield Forensic Operator Attribution (session={result.session_id})",
        "=" * 74,
        f"  Verdict        : {result.verdict} (confidence={result.confidence * 100:.2f}%)",
        f"  Early Warning  : {result.early_warning_severity}",
        f"  Action         : {result.recommended_action}",
        f"  Probabilities  : HUMAN={result.probabilities[VERDICT_HUMAN]:.4f} | "
        f"AUTONOMOUS={result.probabilities[VERDICT_AUTONOMOUS]:.4f} | "
        f"ROGUE={result.probabilities[VERDICT_ROGUE]:.4f}",
        f"  Causal Pivot   : {result.causal_pivot_detected} "
        f"(trigger={result.trigger_step}, pivot={result.pivot_step}, lag_ms={result.causal_pivot_lag_ms})",
        f"  Events / Time  : {result.event_count} events analyzed in {result.duration_ms:.3f} ms",
        "-" * 74,
        "  Forensic Evidence Chain:",
    ]
    if not result.evidence:
        lines.append("    (no decisive forensic deviations)")
    else:
        for ev in result.evidence[:8]:
            lines.append(
                f"    [{ev.signal:<22}] -> {ev.favors:<20} (w={ev.weight:+.2f}) {ev.summary}"
            )
    return "\n".join(lines) + "\n"
