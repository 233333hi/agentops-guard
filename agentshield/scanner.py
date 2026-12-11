"""AgentShield Ultra-Fast Unified Security Scanner.

Targets <2ms p50 / <5ms p95 on typical prompts and source files using
zero external runtime dependencies (pure Python standard library).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .detectors import (
    detect_obfuscated_payloads,
    detect_secrets,
    detect_unicode_attacks,
    inspect_mcp_manifest,
    inspect_python_ast,
    inspect_supply_chain,
    mask_secret,
    offset_to_line_col,
)
from .rules import (
    OWASP_LLM_CATALOG,
    RULES,
    SEVERITY_ORDER,
    Finding,
    Rule,
)

DEFAULT_EXCLUDE_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".tox",
    ".eggs",
    "target",
    "vendor",
}

BINARY_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".whl", ".egg", ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe",
    ".bin", ".wasm", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4",
    ".wav", ".avi", ".mov", ".sqlite", ".db", ".parquet", ".pt", ".onnx",
    ".sarif",
}

SUPPLY_CHAIN_FILENAMES: Set[str] = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
}

_MAX_MATCHES_PER_RULE = 5


@dataclass
class ScanResult:
    """Structured security scan result."""

    target: str
    verdict: str
    exit_code: int
    risk_score: int
    fail_on: str
    files_scanned: int
    rules_evaluated: int
    duration_ms: float
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "risk_score": self.risk_score,
            "fail_on": self.fail_on,
            "files_scanned": self.files_scanned,
            "rules_evaluated": self.rules_evaluated,
            "duration_ms": round(self.duration_ms, 3),
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }


def _scan_rules_fast(
    text: str,
    file_path: str = "<text>",
    rules: Sequence[Rule] = RULES,
) -> List[Finding]:
    """Run all compiled rules with C-level substring hint pre-filtering."""
    if not text:
        return []
    text_lower = text.lower()
    findings: List[Finding] = []

    for rule in rules:
        if rule.hints and not any(h in text_lower for h in rule.hints):
            continue
        count = 0
        for m in rule.pattern.finditer(text):
            start, end = m.span()
            line, col = offset_to_line_col(text, start)
            raw_snippet = m.group(0).replace("\r", " ").replace("\n", " ")
            if rule.category == "secret_disclosure" and rule.id in {
                "AS-LLM02-003", "AS-LLM02-004", "AS-LLM02-005", "AS-LLM02-006",
                "AS-LLM02-007", "AS-LLM02-008", "AS-LLM02-009", "AS-LLM02-010",
                "AS-LLM02-012",
            }:
                snippet = f"Masked secret: {mask_secret(raw_snippet)}"
            else:
                snippet = raw_snippet[:140]

            findings.append(
                Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    owasp_llm=rule.owasp_llm,
                    cwe=rule.cwe,
                    severity=rule.severity,
                    weight=rule.weight,
                    category=rule.category,
                    description=rule.description,
                    remediation=rule.remediation,
                    file_path=file_path,
                    line=line,
                    column=col,
                    end_column=col + min(max(1, end - start), 64),
                    snippet=snippet,
                    detector="rule-engine",
                )
            )
            count += 1
            if count >= _MAX_MATCHES_PER_RULE:
                break

    return findings


def _deduplicate_findings(findings: List[Finding]) -> List[Finding]:
    """Deduplicate identical or overlapping secret findings and sort by severity."""
    seen_exact: Set[Tuple[str, str, int, int]] = set()
    secret_locs: Set[Tuple[str, int, int]] = set()
    deduped: List[Finding] = []

    # Sort rule-engine findings first so structural secret rules take canonical priority
    ordered = sorted(
        findings,
        key=lambda f: (
            0 if f.detector == "rule-engine" else 1,
            -SEVERITY_ORDER.get(f.severity, 0),
            f.file_path,
            f.line,
            f.column,
            f.rule_id,
        ),
    )

    for f in ordered:
        exact_key = (f.rule_id, f.file_path, f.line, f.column)
        if exact_key in seen_exact:
            continue
        # Avoid double-reporting the exact same credential span by both AS-LLM02-* and AS-SEC-*
        if f.category == "secret_disclosure":
            loc_key = (f.file_path, f.line, f.column)
            if f.detector == "secret-structural" and loc_key in secret_locs:
                continue
            secret_locs.add(loc_key)
        seen_exact.add(exact_key)
        deduped.append(f)

    deduped.sort(
        key=lambda f: (
            -SEVERITY_ORDER.get(f.severity, 0),
            -f.weight,
            f.file_path,
            f.line,
            f.column,
            f.rule_id,
        )
    )
    return deduped


def _build_summary(findings: List[Finding]) -> Dict[str, Any]:
    by_severity: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_owasp: Dict[str, int] = {k: 0 for k in OWASP_LLM_CATALOG}
    by_category: Dict[str, int] = {}
    by_detector: Dict[str, int] = {}

    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_owasp[f.owasp_llm] = by_owasp.get(f.owasp_llm, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1
        by_detector[f.detector] = by_detector.get(f.detector, 0) + 1

    return {
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_owasp": by_owasp,
        "by_category": by_category,
        "by_detector": by_detector,
        "owasp_categories_hit": sum(1 for v in by_owasp.values() if v > 0),
        "owasp_categories_covered": len(OWASP_LLM_CATALOG),
    }


def _finalize_result(
    target: str,
    findings: List[Finding],
    *,
    fail_on: str,
    files_scanned: int,
    rules_evaluated: int,
    start_ts: float,
) -> ScanResult:
    deduped = _deduplicate_findings(findings)
    duration_ms = (time.perf_counter() - start_ts) * 1000.0
    fail_level = fail_on.upper()
    threshold = SEVERITY_ORDER.get(fail_level, SEVERITY_ORDER["HIGH"])

    risk_score = min(100, sum(f.weight for f in deduped))
    max_sev_rank = max((SEVERITY_ORDER.get(f.severity, 0) for f in deduped), default=0)

    if fail_level != "NONE" and max_sev_rank >= threshold and threshold > 0:
        exit_code = 1
        verdict = "BLOCK"
    elif risk_score >= 40:
        exit_code = 0 if fail_level == "NONE" else (1 if max_sev_rank >= threshold else 0)
        verdict = "BLOCK" if max_sev_rank >= SEVERITY_ORDER["HIGH"] else "WARN"
    elif deduped:
        exit_code = 0
        verdict = "WARN"
    else:
        exit_code = 0
        verdict = "PASS"

    return ScanResult(
        target=target,
        verdict=verdict,
        exit_code=exit_code,
        risk_score=risk_score,
        fail_on=fail_level,
        files_scanned=files_scanned,
        rules_evaluated=rules_evaluated,
        duration_ms=duration_ms,
        findings=deduped,
        summary=_build_summary(deduped),
    )


def _rescan_text_inner(decoded_text: str, source_tag: str) -> List[Finding]:
    """Lightweight inner rescan used for decoded obfuscated / Unicode-tag / MCP fields."""
    hits = _scan_rules_fast(decoded_text, file_path=source_tag)
    hits.extend(detect_unicode_attacks(decoded_text, file_path=source_tag))
    return hits


def scan_text(
    text: str,
    *,
    source: str = "<text>",
    include_secrets: bool = True,
    include_unicode: bool = True,
    include_obfuscation: bool = True,
    include_ast: bool = False,
    fail_on: str = "HIGH",
) -> ScanResult:
    """Scan a prompt, message, or source snippet across all active rules and detectors."""
    t0 = time.perf_counter()
    findings: List[Finding] = []

    if text:
        findings.extend(_scan_rules_fast(text, file_path=source))
        if include_unicode:
            findings.extend(
                detect_unicode_attacks(text, file_path=source, rescan_fn=_rescan_text_inner)
            )
        if include_secrets:
            findings.extend(detect_secrets(text, file_path=source))
        if include_obfuscation:
            findings.extend(
                detect_obfuscated_payloads(text, file_path=source, rescan_fn=_rescan_text_inner)
            )
        if include_ast:
            findings.extend(inspect_python_ast(text, file_path=source))

    return _finalize_result(
        target=source,
        findings=findings,
        fail_on=fail_on,
        files_scanned=1,
        rules_evaluated=len(RULES),
        start_ts=t0,
    )


def _is_supply_chain_file(path: Path) -> bool:
    name = path.name.lower()
    if name in SUPPLY_CHAIN_FILENAMES:
        return True
    if name.startswith("requirements") and name.endswith(".txt"):
        return True
    return False


def _read_text_safe(path: Path, max_file_bytes: int) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size == 0 or size > max_file_bytes:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def _scan_single_file_findings(
    path: Path,
    *,
    display_path: str,
    audit_mcp: bool = True,
    audit_supply_chain_flag: bool = True,
    max_file_bytes: int = 2_000_000,
) -> Tuple[bool, List[Finding]]:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return False, []
    content = _read_text_safe(path, max_file_bytes=max_file_bytes)
    if content is None:
        return False, []

    findings: List[Finding] = []
    findings.extend(_scan_rules_fast(content, file_path=display_path))
    findings.extend(detect_unicode_attacks(content, file_path=display_path, rescan_fn=_rescan_text_inner))
    findings.extend(detect_secrets(content, file_path=display_path))
    findings.extend(detect_obfuscated_payloads(content, file_path=display_path, rescan_fn=_rescan_text_inner))

    if path.suffix.lower() == ".py":
        findings.extend(inspect_python_ast(content, file_path=display_path))

    if audit_mcp and path.suffix.lower() == ".json" and '"tools"' in content:
        findings.extend(inspect_mcp_manifest(content, file_path=display_path, rescan_fn=_rescan_text_inner))

    if audit_supply_chain_flag and _is_supply_chain_file(path):
        findings.extend(inspect_supply_chain(content, filename=path.name, file_path=display_path))

    return True, findings


def scan_file(
    path: Union[str, Path],
    *,
    fail_on: str = "HIGH",
    audit_mcp: bool = True,
    audit_supply_chain_flag: bool = True,
    max_file_bytes: int = 2_000_000,
) -> ScanResult:
    """Scan a single file with rules, Unicode, secrets, obfuscation, AST, MCP, and supply-chain checks."""
    t0 = time.perf_counter()
    p = Path(path)
    display = p.as_posix()
    scanned, findings = _scan_single_file_findings(
        p,
        display_path=display,
        audit_mcp=audit_mcp,
        audit_supply_chain_flag=audit_supply_chain_flag,
        max_file_bytes=max_file_bytes,
    )
    return _finalize_result(
        target=display,
        findings=findings,
        fail_on=fail_on,
        files_scanned=1 if scanned else 0,
        rules_evaluated=len(RULES),
        start_ts=t0,
    )


def scan_path(
    path: Union[str, Path],
    *,
    fail_on: str = "HIGH",
    exclude_dirs: Optional[Iterable[str]] = None,
    audit_mcp: bool = True,
    audit_supply_chain_flag: bool = True,
    max_file_bytes: int = 2_000_000,
) -> ScanResult:
    """Recursively scan a file or repository directory."""
    t0 = time.perf_counter()
    root = Path(path)
    if root.is_file():
        return scan_file(
            root,
            fail_on=fail_on,
            audit_mcp=audit_mcp,
            audit_supply_chain_flag=audit_supply_chain_flag,
            max_file_bytes=max_file_bytes,
        )

    excluded = set(DEFAULT_EXCLUDE_DIRS)
    if exclude_dirs:
        excluded.update(exclude_dirs)

    all_findings: List[Finding] = []
    files_scanned = 0

    if root.is_dir():
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = sorted(current.iterdir(), key=lambda x: x.name)
            except OSError:
                continue
            for entry in entries:
                if entry.is_dir():
                    if entry.name in excluded or entry.is_symlink():
                        continue
                    stack.append(entry)
                elif entry.is_file():
                    try:
                        rel = entry.relative_to(root).as_posix()
                    except ValueError:
                        rel = entry.as_posix()
                    scanned, file_findings = _scan_single_file_findings(
                        entry,
                        display_path=rel,
                        audit_mcp=audit_mcp,
                        audit_supply_chain_flag=audit_supply_chain_flag,
                        max_file_bytes=max_file_bytes,
                    )
                    if scanned:
                        files_scanned += 1
                        all_findings.extend(file_findings)

    return _finalize_result(
        target=root.as_posix(),
        findings=all_findings,
        fail_on=fail_on,
        files_scanned=files_scanned,
        rules_evaluated=len(RULES),
        start_ts=t0,
    )


def audit_mcp_manifest(
    manifest_or_path: Any,
    *,
    fail_on: str = "HIGH",
    source: Optional[str] = None,
) -> ScanResult:
    """Audit an MCP `tools/list` JSON manifest (path, JSON string, dict, or list)."""
    t0 = time.perf_counter()
    target_label = source or "<mcp-manifest>"
    manifest_data: Any = manifest_or_path

    if isinstance(manifest_or_path, Path):
        target_label = manifest_or_path.as_posix()
        manifest_data = manifest_or_path.read_text(encoding="utf-8")
    elif isinstance(manifest_or_path, str):
        stripped = manifest_or_path.strip()
        if stripped and not stripped.startswith(("{", "[")):
            candidate = Path(stripped)
            if candidate.is_file():
                target_label = candidate.as_posix()
                manifest_data = candidate.read_text(encoding="utf-8")

    findings = inspect_mcp_manifest(
        manifest_data,
        file_path=target_label,
        rescan_fn=_rescan_text_inner,
    )
    # Also inspect raw JSON text for secrets or unicode smuggling at the manifest level
    if isinstance(manifest_data, (dict, list)):
        raw_text = json.dumps(manifest_data, ensure_ascii=False)
    else:
        raw_text = str(manifest_data)
    findings.extend(detect_secrets(raw_text, file_path=target_label))
    findings.extend(detect_unicode_attacks(raw_text, file_path=target_label, rescan_fn=_rescan_text_inner))

    return _finalize_result(
        target=target_label,
        findings=findings,
        fail_on=fail_on,
        files_scanned=1,
        rules_evaluated=len(RULES),
        start_ts=t0,
    )


def audit_supply_chain(
    target: Union[str, Path],
    *,
    content: Optional[str] = None,
    filename: Optional[str] = None,
    fail_on: str = "HIGH",
) -> ScanResult:
    """Audit a dependency manifest file, directory of manifests, or raw manifest text."""
    t0 = time.perf_counter()
    findings: List[Finding] = []
    files_scanned = 0
    label = str(target)

    if content is not None:
        fname = filename or str(target) or "requirements.txt"
        label = fname
        findings.extend(inspect_supply_chain(content, filename=fname, file_path=fname))
        files_scanned = 1
    else:
        p = Path(target)
        if p.is_file():
            label = p.as_posix()
            raw = p.read_text(encoding="utf-8", errors="replace")
            findings.extend(inspect_supply_chain(raw, filename=p.name, file_path=label))
            files_scanned = 1
        elif p.is_dir():
            label = p.as_posix()
            for child in sorted(p.rglob("*")):
                if any(part in DEFAULT_EXCLUDE_DIRS for part in child.parts):
                    continue
                if child.is_file() and _is_supply_chain_file(child):
                    rel = child.relative_to(p).as_posix()
                    raw = child.read_text(encoding="utf-8", errors="replace")
                    findings.extend(inspect_supply_chain(raw, filename=child.name, file_path=rel))
                    files_scanned += 1
        elif isinstance(target, str):
            fname = filename or "requirements.txt"
            label = fname
            findings.extend(inspect_supply_chain(target, filename=fname, file_path=fname))
            files_scanned = 1

    return _finalize_result(
        target=label,
        findings=findings,
        fail_on=fail_on,
        files_scanned=files_scanned,
        rules_evaluated=len(RULES),
        start_ts=t0,
    )
