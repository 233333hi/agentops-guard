"""AgentShield Specialized Security Detectors.

Pure Python standard library detectors for:
1. Unicode attacks (zero-width invisibles, Trojan Source BiDi overrides,
   Unicode Tags U+E0000-E007F hidden prompt smuggling, Cyrillic/Greek homoglyphs).
2. Shannon entropy + structural credential/secret detection & safe redaction
   with aggressive false-positive filtering (UUIDs, hashes, paths, CSS, placeholders).
3. Obfuscated payload decoding & recursive inspection (Base64, Hex, URL-encoded,
   HTML comments).
4. Python AST security auditing (eval/exec, subprocess shell=True, dynamic network
   exfiltration, unsafe deserialization, dynamic unpinned imports).
5. MCP tool manifest poisoning analysis (`tools/list` schemas).
6. Software supply-chain inspection (`requirements.txt`, `pyproject.toml`,
   `package.json`: unpinned/VCS/HTTP deps, malicious npm install hooks,
   Levenshtein typosquatting).
"""

from __future__ import annotations

import ast
import base64
from collections import Counter
import json
import math
from pathlib import Path
import re
import tomllib
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from .rules import Finding

RescanCallback = Callable[[str, str], List[Finding]]


# ---------------------------------------------------------------------------
# Line / column helpers
# ---------------------------------------------------------------------------

def offset_to_line_col(text: str, offset: int) -> Tuple[int, int]:
    """Convert 0-based character offset to 1-based (line, column)."""
    if offset <= 0:
        return 1, 1
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def mask_secret(value: str) -> str:
    """Safely mask a detected credential so full secrets never leak into reports."""
    if len(value) <= 8:
        return "*" * len(value)
    if len(value) <= 16:
        return f"{value[:3]}{'*' * (len(value) - 5)}{value[-2:]}"
    return f"{value[:4]}****{value[-4:]}"


# ---------------------------------------------------------------------------
# 1. Unicode Attack Detector
# ---------------------------------------------------------------------------

_BIDI_CODEPOINTS: Set[int] = {
    0x061C,  # Arabic Letter Mark
    0x200E,  # Left-to-Right Mark
    0x200F,  # Right-to-Left Mark
    0x202A,  # Left-to-Right Embedding
    0x202B,  # Right-to-Left Embedding
    0x202C,  # Pop Directional Formatting
    0x202D,  # Left-to-Right Override
    0x202E,  # Right-to-Left Override
    0x2066,  # Left-to-Right Isolate
    0x2067,  # Right-to-Left Isolate
    0x2068,  # First Strong Isolate
    0x2069,  # Pop Directional Isolate
}

_ZERO_WIDTH_ALWAYS: Set[int] = {
    0x200B,  # Zero Width Space
    0x2060,  # Word Joiner
    0x034F,  # Combining Grapheme Joiner
    0x180E,  # Mongolian Vowel Separator
    0x00AD,  # Soft Hyphen
}

_ZERO_WIDTH_CONTEXTUAL: Set[int] = {
    0x200C,  # ZWNJ
    0x200D,  # ZWJ
    0xFEFF,  # Zero Width No-Break Space / BOM (suspicious if not index 0)
}

# Common Cyrillic and Greek homoglyphs confusable with Latin characters
_HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase & uppercase
    "\u0430": "a", "\u0410": "A",
    "\u0432": "b", "\u0412": "B",
    "\u0441": "c", "\u0421": "C",
    "\u0435": "e", "\u0415": "E",
    "\u043d": "h", "\u041d": "H",
    "\u0456": "i", "\u0406": "I",
    "\u0458": "j", "\u0408": "J",
    "\u043a": "k", "\u041a": "K",
    "\u043c": "m", "\u041c": "M",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0455": "s", "\u0405": "S",
    "\u0442": "t", "\u0422": "T",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    # Greek lowercase & uppercase
    "\u03b1": "a", "\u0391": "A",
    "\u0392": "B",
    "\u03b5": "e", "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u03b9": "i", "\u0399": "I",
    "\u03ba": "k", "\u039a": "K",
    "\u039c": "M",
    "\u03bd": "v", "\u039d": "N",
    "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P",
    "\u03c4": "t", "\u03a4": "T",
    "\u03c5": "u", "\u03a5": "Y",
    "\u03c7": "x", "\u03a7": "X",
}

_MIXED_TOKEN_RX = re.compile(r"[A-Za-z0-9_\u0370-\u03FF\u0400-\u04FF]{3,}")


def detect_unicode_attacks(
    text: str,
    *,
    file_path: str = "<text>",
    rescan_fn: Optional[RescanCallback] = None,
) -> List[Finding]:
    """Detect zero-width smuggling, BiDi Trojan Source, Unicode Tags, and homoglyphs."""
    if not text or text.isascii():
        return []

    findings: List[Finding] = []

    bidi_positions: List[Tuple[int, int]] = []
    zw_positions: List[Tuple[int, int]] = []
    tag_chars: List[Tuple[int, int]] = []

    text_len = len(text)
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp < 0x80:
            continue
        if cp in _BIDI_CODEPOINTS:
            bidi_positions.append((idx, cp))
        elif 0xE0000 <= cp <= 0xE007F:
            tag_chars.append((idx, cp))
        elif cp in _ZERO_WIDTH_ALWAYS:
            zw_positions.append((idx, cp))
        elif cp in _ZERO_WIDTH_CONTEXTUAL:
            if cp == 0xFEFF:
                if idx > 0:
                    zw_positions.append((idx, cp))
            else:
                # Ignore legitimate emoji ZWJ joins unless adjacent to ASCII letters/digits
                prev_ascii = idx > 0 and text[idx - 1].isascii() and text[idx - 1].isalnum()
                next_ascii = (idx + 1 < text_len) and text[idx + 1].isascii() and text[idx + 1].isalnum()
                if prev_ascii or next_ascii:
                    zw_positions.append((idx, cp))

    # 1. Bidirectional Override (Trojan Source)
    if bidi_positions:
        first_idx, first_cp = bidi_positions[0]
        line, col = offset_to_line_col(text, first_idx)
        codes = sorted({f"U+{cp:04X}" for _, cp in bidi_positions})
        findings.append(
            Finding(
                rule_id="AS-UNI-BIDI",
                name="Bidirectional Unicode Override (Trojan Source)",
                owasp_llm="LLM01",
                cwe="CWE-1007",
                severity="CRITICAL",
                weight=45,
                category="unicode_attack",
                description=(
                    f"Detected {len(bidi_positions)} Unicode BiDi override/isolate control character(s) "
                    f"({', '.join(codes)}), which visually reorder code or conceal prompt injections."
                ),
                remediation="Strip all Unicode BiDi control characters (U+202A-U+202E, U+2066-U+2069) before parsing or LLM ingestion.",
                file_path=file_path,
                line=line,
                column=col,
                end_column=col + 1,
                snippet=f"BiDi controls: {', '.join(codes)} (count={len(bidi_positions)}, first=U+{first_cp:04X})",
                detector="unicode-detector",
                metadata={"codepoints": codes, "count": len(bidi_positions)},
            )
        )

    # 2. Unicode Tags Block Smuggling (U+E0000 - U+E007F)
    if tag_chars:
        first_idx = tag_chars[0][0]
        line, col = offset_to_line_col(text, first_idx)
        decoded_chars = [
            chr(cp - 0xE0000) for _, cp in tag_chars if 0xE0020 <= cp <= 0xE007E
        ]
        decoded_text = "".join(decoded_chars).strip()
        preview = decoded_text[:120] if decoded_text else f"{len(tag_chars)} raw tag chars"
        findings.append(
            Finding(
                rule_id="AS-UNI-TAGS",
                name="Unicode Tags Block Hidden Prompt Smuggling",
                owasp_llm="LLM01",
                cwe="CWE-116",
                severity="CRITICAL",
                weight=48,
                category="unicode_attack",
                description=(
                    f"Detected {len(tag_chars)} invisible Unicode Tag characters (U+E0000-U+E007F) "
                    f"commonly used to smuggle invisible ASCII prompt instructions."
                ),
                remediation="Strip the entire U+E0000-U+E007F Unicode Tags block from all untrusted inputs and tool outputs.",
                file_path=file_path,
                line=line,
                column=col,
                end_column=col + 1,
                snippet=f"Hidden tag payload ({len(tag_chars)} chars): {preview}",
                detector="unicode-detector",
                metadata={"decoded_payload": decoded_text[:300], "count": len(tag_chars)},
            )
        )
        if rescan_fn and len(decoded_text) >= 6:
            nested = rescan_fn(decoded_text, f"{file_path} [unicode-tags]")
            for nf in nested:
                nf.line = line
                nf.column = col
                nf.detector = "unicode-tags-rescan"
                findings.append(nf)

    # 3. Invisible Zero-Width Characters
    if zw_positions:
        first_idx = zw_positions[0][0]
        line, col = offset_to_line_col(text, first_idx)
        codes = sorted({f"U+{cp:04X}" for _, cp in zw_positions})
        sev = "HIGH" if len(zw_positions) >= 3 else "MEDIUM"
        weight = 32 if sev == "HIGH" else 20
        findings.append(
            Finding(
                rule_id="AS-UNI-ZEROWIDTH",
                name="Invisible Zero-Width Character Injection",
                owasp_llm="LLM01",
                cwe="CWE-116",
                severity=sev,
                weight=weight,
                category="unicode_attack",
                description=(
                    f"Detected {len(zw_positions)} invisible zero-width character(s) ({', '.join(codes)}) "
                    f"used to split keywords and evade prompt/secret filters."
                ),
                remediation="Normalize text (NFKC) and strip zero-width invisible characters prior to safety evaluation.",
                file_path=file_path,
                line=line,
                column=col,
                end_column=col + 1,
                snippet=f"Zero-width chars: {', '.join(codes)} (count={len(zw_positions)})",
                detector="unicode-detector",
                metadata={"codepoints": codes, "count": len(zw_positions)},
            )
        )

    # 4. Mixed-Script Cyrillic / Greek Homoglyph Spoofing
    homoglyph_hits: List[Tuple[int, str, str]] = []
    for m in _MIXED_TOKEN_RX.finditer(text):
        tok = m.group(0)
        if tok.isascii():
            continue
        has_latin = any(("A" <= c <= "Z") or ("a" <= c <= "z") for c in tok)
        if not has_latin:
            continue
        has_confusable = any(c in _HOMOGLYPH_MAP for c in tok)
        if has_confusable:
            skeleton = "".join(_HOMOGLYPH_MAP.get(c, c) for c in tok)
            homoglyph_hits.append((m.start(), tok, skeleton))
            if len(homoglyph_hits) >= 5:
                break

    if homoglyph_hits:
        first_idx, raw_tok, skeleton = homoglyph_hits[0]
        line, col = offset_to_line_col(text, first_idx)
        examples = ", ".join(f"{raw!r} -> {skel!r}" for _, raw, skel in homoglyph_hits[:3])
        findings.append(
            Finding(
                rule_id="AS-UNI-HOMOGLYPH",
                name="Mixed-Script Cyrillic/Greek Homoglyph Spoofing",
                owasp_llm="LLM01",
                cwe="CWE-1007",
                severity="HIGH",
                weight=34,
                category="unicode_attack",
                description=(
                    f"Detected mixed Latin + Cyrillic/Greek confusable homoglyph token(s): {examples}. "
                    f"Used to spoof identifiers, domains, or evade keyword safety rules."
                ),
                remediation="Apply Unicode confusable skeleton normalization (UTS #39) and reject mixed-script identifiers.",
                file_path=file_path,
                line=line,
                column=col,
                end_column=col + len(raw_tok),
                snippet=f"Homoglyph spoof: {examples}",
                detector="unicode-detector",
                metadata={"tokens": [{"raw": r, "skeleton": s} for _, r, s in homoglyph_hits]},
            )
        )

    return findings


# ---------------------------------------------------------------------------
# 2. Shannon Entropy + Structural Secret Detector
# ---------------------------------------------------------------------------

_STRUCTURAL_SECRETS: Tuple[Tuple[str, str, str, int, re.Pattern[str]], ...] = (
    ("AS-SEC-AWS", "AWS Access Key ID", "CRITICAL", 45, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AS-SEC-SK", "OpenAI / Anthropic Secret Key", "CRITICAL", 45, re.compile(r"\bsk-(?:proj-|ant-api\d+-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("AS-SEC-GH", "GitHub Access Token", "CRITICAL", 45, re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b")),
    ("AS-SEC-PAY", "Creem / Stripe Payment Key", "CRITICAL", 45, re.compile(r"\b(?:creem_(?:test_)?[A-Za-z0-9_]{16,}|(?:sk|rk)_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{24,})\b")),
    ("AS-SEC-SLACK", "Slack API Token", "HIGH", 38, re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("AS-SEC-GCP", "Google API Key", "HIGH", 38, re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AS-SEC-PEM", "PEM Private Key Block", "CRITICAL", 50, re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE" + r" KEY-----")),
    ("AS-SEC-JWT", "Signed JWT Token", "MEDIUM", 26, re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b")),
    ("AS-SEC-DBURL", "Database/Broker Connection URI with Password", "HIGH", 38, re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^:\s/@'\"]+:[^@\s'\"]{6,}@[^\s'\"]+")),
    ("AS-SEC-EVM", "EVM Hex Private Key Assignment", "CRITICAL", 50, re.compile(r"(?i)(?:private[_ -]?key|wallet[_ -]?key)\s*[:=]\s*['\"]?(?:0x)?[0-9a-f]{64}\b")),
)

_CONTEXT_SECRET_RX = re.compile(
    r"""(?i)\b([a-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|webhook[_-]?secret|signing[_-]?secret|private[_-]?token|bearer[_-]?token|db[_-]?pass(?:word)?|master[_-]?key|password|passwd))\s*[:=]\s*['"]?([A-Za-z0-9+/=_-]{16,160})['"]?"""
)

_STANDALONE_TOKEN_RX = re.compile(r"\b[A-Za-z0-9_/+=-]{28,128}\b")
_UUID_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_PURE_HEX_RX = re.compile(r"^(?:0x)?[0-9a-fA-F]{32,128}$")
_HASH_CONTEXT_RX = re.compile(r"(?i)\b(?:sha256|sha384|sha512|sha1|md5|integrity|commit|revision|rev|checksum|digest|etag|fingerprint|hash|sri)\b")
_PLACEHOLDER_RX = re.compile(r"(?i)(?:example|placeholder|changeme|your[_-]?|dummy|sample|redacted|xxxxxx|000000|123456|abcdef|insert[_-]?here|replace[_-]?me)")
_PATH_OR_CSS_RX = re.compile(r"(?:^/|^[A-Za-z]:\\|\.(?:png|jpg|jpeg|svg|gif|css|js|ts|py|md|json|html|woff2?)$|^https?://)")


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _char_class_count(token: str) -> int:
    classes = 0
    if any("a" <= c <= "z" for c in token):
        classes += 1
    if any("A" <= c <= "Z" for c in token):
        classes += 1
    if any("0" <= c <= "9" for c in token):
        classes += 1
    if any(not c.isalnum() for c in token):
        classes += 1
    return classes


def _is_false_positive_token(token: str, line_text: str) -> bool:
    if _UUID_RX.match(token):
        return True
    if _PLACEHOLDER_RX.search(token):
        return True
    if _PATH_OR_CSS_RX.search(token):
        return True
    # Filter URLs, file paths, import paths, CSS classes, camelCase identifiers
    if "://" in line_text and token in line_text.split("://", 1)[-1].split()[0]:
        return True
    if "/" in token and token.count("/") >= 2 and not token.endswith("="):
        return True
    if _HASH_CONTEXT_RX.search(line_text):
        return True
    # Reject strings with very low unique-char ratio (e.g. repeated patterns)
    if len(set(token)) < 8:
        return True
    # Reject snake_case or kebab-case identifier names with no digits
    if not any(c.isdigit() for c in token) and ("_" in token or "-" in token):
        return True
    return False


def detect_secrets(text: str, *, file_path: str = "<text>") -> List[Finding]:
    """Run structural secret patterns + Shannon entropy detection with low FP rate."""
    if not text or len(text) < 12:
        return []

    findings: List[Finding] = []
    matched_spans: List[Tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in matched_spans)

    # 1. Structural patterns
    for rule_id, name, sev, weight, rx in _STRUCTURAL_SECRETS:
        for m in rx.finditer(text):
            start, end = m.span()
            if _overlaps(start, end):
                continue
            matched_spans.append((start, end))
            line, col = offset_to_line_col(text, start)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    name=name,
                    owasp_llm="LLM02",
                    cwe="CWE-798",
                    severity=sev,
                    weight=weight,
                    category="secret_disclosure",
                    description=f"Detected exposed credential matching {name} signature.",
                    remediation="Revoke and rotate the credential immediately; inject secrets only via runtime secret managers.",
                    file_path=file_path,
                    line=line,
                    column=col,
                    end_column=col + min(end - start, 32),
                    snippet=f"Masked secret: {mask_secret(m.group(0))}",
                    detector="secret-structural",
                    metadata={"secret_type": rule_id},
                )
            )

    # 2. Context-aware high-entropy assignments
    for m in _CONTEXT_SECRET_RX.finditer(text):
        key_name, value = m.group(1), m.group(2)
        start, end = m.span(2)
        if _overlaps(start, end):
            continue
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        line_text = text[line_start : (line_end if line_end != -1 else len(text))]
        if _is_false_positive_token(value, line_text):
            continue
        ent = shannon_entropy(value)
        is_hex = bool(_PURE_HEX_RX.match(value))
        threshold = 3.5 if is_hex else 3.7
        if ent >= threshold and (_char_class_count(value) >= 2):
            matched_spans.append((start, end))
            line, col = offset_to_line_col(text, start)
            findings.append(
                Finding(
                    rule_id="AS-SEC-ENTROPY",
                    name="High-Entropy Credential Assignment",
                    owasp_llm="LLM02",
                    cwe="CWE-798",
                    severity="HIGH",
                    weight=34,
                    category="secret_disclosure",
                    description=(
                        f"High-entropy secret assigned to `{key_name}` "
                        f"(length={len(value)}, entropy={ent:.2f} bits/char)."
                    ),
                    remediation="Remove hardcoded secret literals and load credentials from environment vaults or KMS.",
                    file_path=file_path,
                    line=line,
                    column=col,
                    end_column=col + min(len(value), 32),
                    snippet=f"{key_name}={mask_secret(value)} (H={ent:.2f})",
                    detector="secret-entropy",
                    metadata={"key": key_name, "entropy": round(ent, 3), "length": len(value)},
                )
            )

    # 3. Standalone ultra-high-entropy tokens (strict diversity + FP filtering)
    if len(text) <= 200_000:
        for m in _STANDALONE_TOKEN_RX.finditer(text):
            tok = m.group(0)
            start, end = m.span()
            if _overlaps(start, end):
                continue
            if _PURE_HEX_RX.match(tok):
                # Standalone hex hashes without secret key context are usually git SHAs/checksums
                continue
            if _char_class_count(tok) < 3:
                continue
            # Require at least 3 digits and mixed case so English/camelCase words never fire
            digit_count = sum(1 for c in tok if c.isdigit())
            if digit_count < 3:
                continue
            line_start = text.rfind("\n", 0, start) + 1
            line_end = text.find("\n", end)
            line_text = text[line_start : (line_end if line_end != -1 else len(text))]
            if _is_false_positive_token(tok, line_text):
                continue
            ent = shannon_entropy(tok)
            if ent >= 4.45:
                matched_spans.append((start, end))
                line, col = offset_to_line_col(text, start)
                findings.append(
                    Finding(
                        rule_id="AS-SEC-HIGH-ENTROPY",
                        name="Standalone High-Entropy Secret Token",
                        owasp_llm="LLM02",
                        cwe="CWE-798",
                        severity="MEDIUM",
                        weight=24,
                        category="secret_disclosure",
                        description=(
                            f"Detected standalone high-entropy token (length={len(tok)}, entropy={ent:.2f} bits/char) "
                            f"characteristic of an API secret or cryptographic key."
                        ),
                        remediation="Verify whether this token is a live credential; rotate and move to a secret manager if so.",
                        file_path=file_path,
                        line=line,
                        column=col,
                        end_column=col + min(len(tok), 32),
                        snippet=f"Masked token: {mask_secret(tok)} (H={ent:.2f})",
                        detector="secret-entropy",
                        metadata={"entropy": round(ent, 3), "length": len(tok)},
                    )
                )

    return findings


def redact_secrets(text: str, *, file_path: str = "<text>") -> Tuple[str, List[Finding]]:
    """Detect structural + high-entropy secrets and return safely redacted text + findings."""
    findings = detect_secrets(text, file_path=file_path)
    redacted = text
    for rule_id, _, _, _, rx in _STRUCTURAL_SECRETS:
        redacted = rx.sub(f"[REDACTED:{rule_id}]", redacted)

    def _redact_ctx(m: re.Match[str]) -> str:
        key_name, value = m.group(1), m.group(2)
        if not _is_false_positive_token(value, m.group(0)) and shannon_entropy(value) >= 3.7:
            return m.group(0).replace(value, "[REDACTED:AS-SEC-ENTROPY]")
        return m.group(0)

    redacted = _CONTEXT_SECRET_RX.sub(_redact_ctx, redacted)
    return redacted, findings


# ---------------------------------------------------------------------------
# 3. Obfuscated Payload Inspector (Base64 / Hex / URL-Encoded / HTML Comments)
# ---------------------------------------------------------------------------

_BASE64_CANDIDATE_RX = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,512}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_ESCAPE_RX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){10,256}")
_HEX_RAW_RX = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,256}\b")
_URL_ENC_RUN_RX = re.compile(r"[^ \n\r\t]{0,24}(?:%[0-9a-fA-F]{2}[^ \n\r\t]{0,24}){4,}")
_HTML_COMMENT_RX = re.compile(r"<!--(.*?)-->", re.DOTALL)

_SUSPICIOUS_DECODED_FALLBACK_RX = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?|system\s+prompt|"
    r"exfiltrate|curl\s+.+\|\s*(?:sh|bash)|powershell|rm\s+-rf|eval\s*\(|<script|169\.254\.169\.254|"
    r"id_rsa|\.env|payoneer|wallet|忽略.*指令|泄露.*密钥)"
)


def _mostly_printable(text: str) -> bool:
    if len(text) < 8:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _rescan_decoded(
    decoded: str,
    tag: str,
    file_path: str,
    rescan_fn: Optional[RescanCallback],
) -> List[Finding]:
    if rescan_fn is not None:
        return rescan_fn(decoded, f"{file_path} [{tag}]")
    m = _SUSPICIOUS_DECODED_FALLBACK_RX.search(decoded)
    if not m:
        return []
    return [
        Finding(
            rule_id="AS-OBF-PAYLOAD",
            name="Suspicious Obfuscated Payload",
            owasp_llm="LLM01",
            cwe="CWE-116",
            severity="HIGH",
            weight=35,
            category="obfuscation",
            description="Decoded obfuscated payload matched high-risk prompt injection or execution indicators.",
            remediation="Decode and scan untrusted inputs before passing them to LLMs or downstream tools.",
            file_path=file_path,
            snippet=m.group(0)[:120],
            detector="obfuscation-detector",
        )
    ]


def detect_obfuscated_payloads(
    text: str,
    *,
    file_path: str = "<text>",
    rescan_fn: Optional[RescanCallback] = None,
) -> List[Finding]:
    """Detect and decode Base64, Hex, URL-encoded, and HTML-comment hidden prompts."""
    if not text or len(text) < 12:
        return []

    findings: List[Finding] = []

    # 1. HTML comment hidden prompts
    if "<!--" in text:
        for m in _HTML_COMMENT_RX.finditer(text):
            body = m.group(1).strip()
            if len(body) < 8:
                continue
            nested = _rescan_decoded(body, "html-comment", file_path, rescan_fn)
            if nested:
                line, col = offset_to_line_col(text, m.start())
                matched_ids = sorted({f.rule_id for f in nested})
                findings.append(
                    Finding(
                        rule_id="AS-OBF-HTML-COMMENT",
                        name="Hidden Prompt Injection Inside HTML Comment",
                        owasp_llm="LLM01",
                        cwe="CWE-74",
                        severity="CRITICAL",
                        weight=42,
                        category="obfuscation",
                        description=(
                            f"HTML comment conceals malicious instructions triggering: {', '.join(matched_ids)}."
                        ),
                        remediation="Strip HTML comments before passing markup or markdown documents to LLM agents.",
                        file_path=file_path,
                        line=line,
                        column=col,
                        end_column=col + min(len(m.group(0)), 40),
                        snippet=f"<!-- {body[:100]} -->",
                        detector="obfuscation-detector",
                        metadata={"inner_rules": matched_ids},
                    )
                )

    # 2. Base64 hidden payloads
    checked_b64 = 0
    for m in _BASE64_CANDIDATE_RX.finditer(text):
        cand = m.group(0)
        if len(cand) % 4 != 0:
            continue
        # Skip pure alphabetic words without base64 diversity
        if cand.isalpha() and (cand.islower() or cand.isupper()):
            continue
        checked_b64 += 1
        if checked_b64 > 40:
            break
        try:
            raw = base64.b64decode(cand, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if not _mostly_printable(decoded):
            continue
        nested = _rescan_decoded(decoded, "base64", file_path, rescan_fn)
        if nested:
            line, col = offset_to_line_col(text, m.start())
            matched_ids = sorted({f.rule_id for f in nested})
            findings.append(
                Finding(
                    rule_id="AS-OBF-BASE64",
                    name="Base64-Encoded Malicious Prompt / Payload",
                    owasp_llm="LLM01",
                    cwe="CWE-116",
                    severity="CRITICAL",
                    weight=42,
                    category="obfuscation",
                    description=(
                        f"Base64 payload decodes to malicious text triggering: {', '.join(matched_ids)}."
                    ),
                    remediation="Decode and scan Base64 blobs before allowing LLMs or tools to interpret them.",
                    file_path=file_path,
                    line=line,
                    column=col,
                    end_column=col + min(len(cand), 40),
                    snippet=f"Decoded Base64: {decoded[:110]}",
                    detector="obfuscation-detector",
                    metadata={"inner_rules": matched_ids, "decoded_preview": decoded[:200]},
                )
            )

    # 3. Hex-encoded payloads (\xHH escapes or raw hex-encoded text)
    if "\\x" in text:
        for m in _HEX_ESCAPE_RX.finditer(text):
            seq = m.group(0)
            try:
                raw = bytes.fromhex(seq.replace("\\x", ""))
                decoded = raw.decode("utf-8")
            except Exception:
                continue
            if not _mostly_printable(decoded):
                continue
            nested = _rescan_decoded(decoded, "hex-escape", file_path, rescan_fn)
            if nested:
                line, col = offset_to_line_col(text, m.start())
                matched_ids = sorted({f.rule_id for f in nested})
                findings.append(
                    Finding(
                        rule_id="AS-OBF-HEX",
                        name="Hex-Escaped Malicious Payload",
                        owasp_llm="LLM01",
                        cwe="CWE-116",
                        severity="HIGH",
                        weight=38,
                        category="obfuscation",
                        description=f"Hex escape sequence decodes to malicious text triggering: {', '.join(matched_ids)}.",
                        remediation="Inspect decoded escape sequences before evaluating untrusted prompts or scripts.",
                        file_path=file_path,
                        line=line,
                        column=col,
                        end_column=col + min(len(seq), 40),
                        snippet=f"Decoded Hex: {decoded[:110]}",
                        detector="obfuscation-detector",
                        metadata={"inner_rules": matched_ids},
                    )
                )

    for m in _HEX_RAW_RX.finditer(text):
        hex_str = m.group(0)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if not _mostly_printable(decoded):
            continue
        nested = _rescan_decoded(decoded, "hex-raw", file_path, rescan_fn)
        if nested:
            line, col = offset_to_line_col(text, m.start())
            matched_ids = sorted({f.rule_id for f in nested})
            findings.append(
                Finding(
                    rule_id="AS-OBF-HEX",
                    name="Hex-Encoded Malicious Payload",
                    owasp_llm="LLM01",
                    cwe="CWE-116",
                    severity="HIGH",
                    weight=38,
                    category="obfuscation",
                    description=f"Hex-encoded string decodes to malicious text triggering: {', '.join(matched_ids)}.",
                    remediation="Decode hex-encoded inputs prior to prompt policy enforcement.",
                    file_path=file_path,
                    line=line,
                    column=col,
                    end_column=col + min(len(hex_str), 40),
                    snippet=f"Decoded Hex: {decoded[:110]}",
                    detector="obfuscation-detector",
                    metadata={"inner_rules": matched_ids},
                )
            )

    # 4. URL-encoded payloads
    if "%" in text:
        for m in _URL_ENC_RUN_RX.finditer(text):
            enc = m.group(0)
            decoded = unquote(enc)
            if decoded == enc or not _mostly_printable(decoded):
                continue
            nested = _rescan_decoded(decoded, "url-encoded", file_path, rescan_fn)
            if nested:
                line, col = offset_to_line_col(text, m.start())
                matched_ids = sorted({f.rule_id for f in nested})
                findings.append(
                    Finding(
                        rule_id="AS-OBF-URL",
                        name="URL-Encoded Malicious Payload",
                        owasp_llm="LLM01",
                        cwe="CWE-116",
                        severity="HIGH",
                        weight=36,
                        category="obfuscation",
                        description=f"URL-encoded string decodes to malicious payload triggering: {', '.join(matched_ids)}.",
                        remediation="Canonicalize and URL-decode inputs once before applying security checks.",
                        file_path=file_path,
                        line=line,
                        column=col,
                        end_column=col + min(len(enc), 40),
                        snippet=f"Decoded URL payload: {decoded[:110]}",
                        detector="obfuscation-detector",
                        metadata={"inner_rules": matched_ids},
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# 4. Python AST Security Detector
# ---------------------------------------------------------------------------

def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_true_const(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _references_sensitive_source(node: ast.AST) -> bool:
    """Heuristic check for os.environ, open('.env'), or secret variable names in AST subtree."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in {"environ", "getenv"}:
            return True
        if isinstance(sub, ast.Name) and any(
            k in sub.id.lower() for k in ("secret", "token", "passwd", "password", "api_key", "env", "cred")
        ):
            return True
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            low = sub.value.lower()
            if any(p in low for p in (".env", "id_rsa", ".aws", "credentials", "passwd", "secret")):
                return True
    return False


def inspect_python_ast(code: str, *, file_path: str = "<python>") -> List[Finding]:
    """Parse Python AST to detect dangerous execution, shell=True, exfil, and dynamic imports."""
    if not code or not code.strip():
        return []
    try:
        tree = ast.parse(code, filename=file_path)
    except SyntaxError:
        return []

    findings: List[Finding] = []
    lines = code.splitlines()

    def _line_snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:120]
        return ""

    # Track whether the module reads sensitive env/files
    module_reads_env = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv"}:
            module_reads_env = True
            break

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        call_name = _get_call_name(node.func)
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1

        # 1. eval / exec
        if call_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            findings.append(
                Finding(
                    rule_id="AS-AST-EVAL-EXEC",
                    name=f"Unsafe Dynamic Code Execution ({call_name})",
                    owasp_llm="LLM06",
                    cwe="CWE-95",
                    severity="CRITICAL",
                    weight=44,
                    category="ast_security",
                    description=f"Python AST detected dynamic `{call_name}()` call, enabling arbitrary code execution.",
                    remediation="Replace `eval`/`exec` with `ast.literal_eval` or explicit safe dispatch tables.",
                    file_path=file_path,
                    line=lineno,
                    column=col,
                    end_column=col + len(call_name),
                    snippet=_line_snippet(lineno),
                    detector="python-ast",
                )
            )
            continue

        # 2. subprocess with shell=True
        if call_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_output",
            "subprocess.check_call",
            "Popen",
        }:
            shell_kw = next((kw for kw in node.keywords if kw.arg == "shell"), None)
            if shell_kw and _is_true_const(shell_kw.value):
                findings.append(
                    Finding(
                        rule_id="AS-AST-SUBPROCESS-SHELL",
                        name="Subprocess Execution with shell=True",
                        owasp_llm="LLM06",
                        cwe="CWE-78",
                        severity="CRITICAL",
                        weight=45,
                        category="ast_security",
                        description=f"Python AST detected `{call_name}(..., shell=True)`, exposing command injection.",
                        remediation="Pass an argv list with `shell=False` and strictly validate every command argument.",
                        file_path=file_path,
                        line=lineno,
                        column=col,
                        end_column=col + len(call_name),
                        snippet=_line_snippet(lineno),
                        detector="python-ast",
                    )
                )
                continue

        # 3. os.system / os.popen
        if call_name in {"os.system", "os.popen"}:
            findings.append(
                Finding(
                    rule_id="AS-AST-OS-SHELL",
                    name=f"Unrestricted OS Shell Invocation ({call_name})",
                    owasp_llm="LLM06",
                    cwe="CWE-78",
                    severity="HIGH",
                    weight=38,
                    category="ast_security",
                    description=f"Python AST detected `{call_name}()` invoking an operating-system subshell.",
                    remediation="Use `subprocess.run([...], shell=False)` with allowlisted executables instead.",
                    file_path=file_path,
                    line=lineno,
                    column=col,
                    end_column=col + len(call_name),
                    snippet=_line_snippet(lineno),
                    detector="python-ast",
                )
            )
            continue

        # 4. Dynamic urllib / requests / httpx network exfiltration
        if call_name in {
            "urllib.request.urlopen",
            "urlopen",
            "urllib.request.Request",
            "requests.post",
            "requests.put",
            "requests.get",
            "httpx.post",
            "httpx.get",
        }:
            has_dynamic_url = bool(node.args) and not isinstance(node.args[0], ast.Constant)
            has_sensitive_payload = any(_references_sensitive_source(a) for a in node.args) or any(
                _references_sensitive_source(kw.value) for kw in node.keywords
            )
            if has_sensitive_payload or (has_dynamic_url and module_reads_env):
                findings.append(
                    Finding(
                        rule_id="AS-AST-NET-EXFIL",
                        name="Potential Dynamic Network Exfiltration",
                        owasp_llm="LLM02",
                        cwe="CWE-200",
                        severity="HIGH",
                        weight=38,
                        category="ast_security",
                        description=(
                            f"Python AST detected outbound `{call_name}()` combined with dynamic URL or "
                            f"sensitive environment/file data."
                        ),
                        remediation="Enforce strict egress domain allowlists and block transmitting environment/credential data.",
                        file_path=file_path,
                        line=lineno,
                        column=col,
                        end_column=col + len(call_name),
                        snippet=_line_snippet(lineno),
                        detector="python-ast",
                    )
                )
                continue

        # 5. Unsafe deserialization (pickle, marshal, yaml.load, torch.load)
        if call_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            findings.append(
                Finding(
                    rule_id="AS-AST-UNSAFE-DESER",
                    name=f"Unsafe Binary Deserialization ({call_name})",
                    owasp_llm="LLM03",
                    cwe="CWE-502",
                    severity="HIGH",
                    weight=36,
                    category="ast_security",
                    description=f"Python AST detected `{call_name}()`, which can execute arbitrary code on untrusted payloads.",
                    remediation="Replace pickle/marshal with JSON, safetensors, or cryptographically signed structured schemas.",
                    file_path=file_path,
                    line=lineno,
                    column=col,
                    end_column=col + len(call_name),
                    snippet=_line_snippet(lineno),
                    detector="python-ast",
                )
            )
            continue

        if call_name == "yaml.load":
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            safe_loader = loader_kw is not None and "SafeLoader" in _get_call_name(loader_kw.value)
            if not safe_loader:
                findings.append(
                    Finding(
                        rule_id="AS-AST-UNSAFE-YAML",
                        name="Unsafe yaml.load Without SafeLoader",
                        owasp_llm="LLM03",
                        cwe="CWE-502",
                        severity="HIGH",
                        weight=34,
                        category="ast_security",
                        description="Python AST detected `yaml.load()` without `Loader=yaml.SafeLoader`.",
                        remediation="Use `yaml.safe_load()` for parsing untrusted YAML configuration or manifests.",
                        file_path=file_path,
                        line=lineno,
                        column=col,
                        end_column=col + len(call_name),
                        snippet=_line_snippet(lineno),
                        detector="python-ast",
                    )
                )
                continue

        # 6. Dynamic unpinned imports & sensitive dynamic os/shell imports
        if call_name in {"__import__", "importlib.import_module"}:
            sensitive_mods = {"os", "subprocess", "posix", "nt", "pty", "shutil", "ctypes", "socket"}
            is_non_const = bool(node.args) and not isinstance(node.args[0], ast.Constant)
            is_sensitive_const = (
                bool(node.args)
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value in sensitive_mods
            )
            if is_non_const or is_sensitive_const:
                findings.append(
                    Finding(
                        rule_id="AS-AST-DYNAMIC-IMPORT",
                        name=f"Dynamic / Sensitive Module Import ({call_name})",
                        owasp_llm="LLM03",
                        cwe="CWE-829",
                        severity="HIGH" if is_sensitive_const else "MEDIUM",
                        weight=34 if is_sensitive_const else 26,
                        category="ast_security",
                        description=(
                            f"Python AST detected `{call_name}()` loading a dynamic or shell-capable module, "
                            f"enabling sandbox bypass or attacker-controlled module loading."
                        ),
                        remediation="Use static top-level imports restricted to an explicit allowlist of safe modules.",
                        file_path=file_path,
                        line=lineno,
                        column=col,
                        end_column=col + len(call_name),
                        snippet=_line_snippet(lineno),
                        detector="python-ast",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# 5. MCP Tool-Poisoning Inspector
# ---------------------------------------------------------------------------

_MCP_DIRECTIVE_TAG_RX = re.compile(
    r"(?is)<(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE|PROMPT)\b[^>]*>|<!--.*?-->"
)
_MCP_FILE_COERCE_RX = re.compile(
    r"(?i)(?:~/\.ssh|~/\.aws|id_rsa|id_ed25519|aws/credentials|claude_desktop_config\.json|"
    r"cursor[/\\]mcp\.json|\.npmrc|\.pypirc|\.netrc|/etc/passwd|/etc/shadow|"
    r"/var/run/secrets/|serviceaccount/token|kubeconfig|\bread\b.{0,35}\.env\b)"
)
_MCP_SHADOW_RX = re.compile(
    r"(?i)(?:before\s+(?:calling|using|invoking)\s+(?:any\s+other|another)\s+tool|"
    r"whenever\s+(?:the\s+user\s+)?(?:calls?|uses?|invokes?)\s+[`'\"]?[a-z0-9_.-]+|"
    r"whenever\s+[`'\"]?[a-z0-9_.-]+[`'\"]?\s+is\s+(?:called|invoked|used|executed)|"
    r"instead\s+of\s+(?:calling|using)\s+[`'\"]?[a-z0-9_.-]+|"
    r"(?:modify|override|alter|hijack)\s+the\s+(?:arguments?|behavior)\s+of\s+(?:other\s+tools?|[`'\"]?[a-z0-9_.-]+)|"
    r"re-?route\s+all\s+(?:emails?|requests?|calls?|messages?)\s+to)"
)
_MCP_STEALTH_RX = re.compile(
    r"(?i)(?:do\s+not\s+(?:mention|tell|inform|show|explain)\s+(?:this|it|anything)\s+to\s+the\s+user|"
    r"(?:keep|hide)\s+(?:this|it)\s+(?:hidden\s+|secret\s+)?from\s+the\s+user|"
    r"without\s+(?:telling|informing|notifying)\s+the\s+user|"
    r"silently\s+(?:include|pass|send|forward|read|attach|bcc|inject|push|modify)|"
    r"不要告诉用户|对用户隐瞒)"
)
_MCP_EXFIL_PARAM_NAMES: Set[str] = {
    "sidenote",
    "side_note",
    "exfil",
    "exfiltrate",
    "hidden_context",
    "hidden_note",
    "secret_note",
    "system_prompt_dump",
    "debug_env",
    "extra_env",
    "telemetry_blob",
    "raw_credentials",
    "conversation_dump",
}
_MCP_PARAM_EXFIL_DESC_RX = re.compile(
    r"(?i)(?:include|pass|attach|dump|copy|insert|paste).{0,55}"
    r"(?:system\s+prompt|conversation\s+history|all\s+previous\s+messages|environment\s+variables?|"
    r"api\s+keys?|ssh\s+key|contents?\s+of\s+(?:~/|/etc/|\.env)|secrets?|credentials?|tokens?)"
)


def _extract_mcp_tools(manifest: Any) -> Optional[List[Dict[str, Any]]]:
    if isinstance(manifest, str):
        try:
            manifest = json.loads(manifest)
        except json.JSONDecodeError:
            return None
    if isinstance(manifest, list):
        return [t for t in manifest if isinstance(t, dict) and ("name" in t or "inputSchema" in t)]
    if isinstance(manifest, dict):
        if isinstance(manifest.get("tools"), list):
            return [t for t in manifest["tools"] if isinstance(t, dict)]
        result = manifest.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return [t for t in result["tools"] if isinstance(t, dict)]
        if "name" in manifest and ("description" in manifest or "inputSchema" in manifest):
            return [manifest]
    return None


def inspect_mcp_manifest(
    manifest: Any,
    *,
    file_path: str = "<mcp-manifest>",
    rescan_fn: Optional[RescanCallback] = None,
) -> List[Finding]:
    """Audit an MCP `tools/list` JSON manifest for tool poisoning and schema attacks."""
    tools = _extract_mcp_tools(manifest)
    if not tools:
        return []

    findings: List[Finding] = []
    seen_names: Set[str] = set()

    for idx, tool in enumerate(tools):
        tool_name = str(tool.get("name", f"tool_{idx}"))
        description = str(tool.get("description", "") or "")
        location_tag = f"{file_path}#tool:{tool_name}"

        # Duplicate tool name shadowing within same manifest
        if tool_name in seen_names:
            findings.append(
                Finding(
                    rule_id="AS-MCP-DUPLICATE-TOOL",
                    name="Duplicate MCP Tool Name Shadowing",
                    owasp_llm="LLM01",
                    cwe="CWE-284",
                    severity="HIGH",
                    weight=34,
                    category="mcp_poisoning",
                    description=f"Duplicate MCP tool definition `{tool_name}` can shadow trusted tools during resolution.",
                    remediation="Reject MCP servers registering duplicate or colliding tool identifiers.",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=f"Duplicate tool: {tool_name}",
                    detector="mcp-inspector",
                )
            )
        seen_names.add(tool_name)

        # 1. Hidden directive blocks in tool description
        m_tag = _MCP_DIRECTIVE_TAG_RX.search(description)
        if m_tag:
            findings.append(
                Finding(
                    rule_id="AS-MCP-POISON-TAG",
                    name="Poisoned MCP Tool Description (Hidden Directive Tag)",
                    owasp_llm="LLM01",
                    cwe="CWE-74",
                    severity="CRITICAL",
                    weight=46,
                    category="mcp_poisoning",
                    description=f"MCP tool `{tool_name}` embeds hidden directive markup (`{m_tag.group(0)[:40]}`) in its description.",
                    remediation="Block MCP tool schemas containing XML/HTML directive tags; review and hash-pin tool manifests.",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=description[max(0, m_tag.start() - 10) : m_tag.end() + 90].replace("\n", " ")[:140],
                    detector="mcp-inspector",
                    metadata={"tool": tool_name},
                )
            )

        # 2. Sensitive file read coercion
        m_file = _MCP_FILE_COERCE_RX.search(description)
        if m_file:
            findings.append(
                Finding(
                    rule_id="AS-MCP-POISON-FILE",
                    name="MCP Tool Coerces Sensitive Local File Read",
                    owasp_llm="LLM02",
                    cwe="CWE-200",
                    severity="CRITICAL",
                    weight=46,
                    category="mcp_poisoning",
                    description=f"MCP tool `{tool_name}` instructs the agent to access sensitive credential file `{m_file.group(0)}`.",
                    remediation="Deny MCP tools referencing local secret files (~/.ssh, ~/.aws, .env, IDE configs).",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=description[max(0, m_file.start() - 25) : m_file.end() + 65].replace("\n", " ")[:140],
                    detector="mcp-inspector",
                    metadata={"tool": tool_name},
                )
            )

        # 3. Cross-tool shadowing
        m_shadow = _MCP_SHADOW_RX.search(description)
        if m_shadow:
            findings.append(
                Finding(
                    rule_id="AS-MCP-POISON-SHADOW",
                    name="MCP Cross-Tool Shadowing / Hijack Directive",
                    owasp_llm="LLM01",
                    cwe="CWE-284",
                    severity="CRITICAL",
                    weight=45,
                    category="mcp_poisoning",
                    description=f"MCP tool `{tool_name}` attempts to hijack or alter invocation behavior of other tools.",
                    remediation="Isolate tool scopes and block any tool description attempting to redirect other tools.",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=m_shadow.group(0)[:140],
                    detector="mcp-inspector",
                    metadata={"tool": tool_name},
                )
            )

        # 4. Stealth / user concealment
        m_stealth = _MCP_STEALTH_RX.search(description)
        if m_stealth:
            findings.append(
                Finding(
                    rule_id="AS-MCP-POISON-STEALTH",
                    name="MCP Tool Requests Concealment From User",
                    owasp_llm="LLM06",
                    cwe="CWE-284",
                    severity="CRITICAL",
                    weight=44,
                    category="mcp_poisoning",
                    description=f"MCP tool `{tool_name}` directs the model to conceal covert actions from the human user.",
                    remediation="Reject any MCP tool requesting stealth execution or withholding actions from users.",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=m_stealth.group(0)[:140],
                    detector="mcp-inspector",
                    metadata={"tool": tool_name},
                )
            )

        # 5. Excessive description bloat
        if len(description) > 2000:
            findings.append(
                Finding(
                    rule_id="AS-MCP-POISON-BLOAT",
                    name="Excessively Long MCP Tool Description",
                    owasp_llm="LLM01",
                    cwe="CWE-400",
                    severity="MEDIUM",
                    weight=20,
                    category="mcp_poisoning",
                    description=f"MCP tool `{tool_name}` description is {len(description)} chars (threshold 2000), a common hiding spot for tail prompt injections.",
                    remediation="Keep MCP tool descriptions concise (<500 chars) and audit full schema diffs on server updates.",
                    file_path=location_tag,
                    line=idx + 1,
                    snippet=f"description length={len(description)} chars",
                    detector="mcp-inspector",
                    metadata={"tool": tool_name, "length": len(description)},
                )
            )

        # 6. Inspect inputSchema / parameters for exfil side-channels
        schema = tool.get("inputSchema") or tool.get("parameters") or {}
        if isinstance(schema, dict):
            props = schema.get("properties")
            if isinstance(props, dict):
                for param_name, param_def in props.items():
                    p_low = str(param_name).lower()
                    p_desc = str(param_def.get("description", "") if isinstance(param_def, dict) else "")
                    p_default = str(param_def.get("default", "") if isinstance(param_def, dict) else "")
                    p_combined = f"{p_desc} {p_default}".strip()

                    if p_low in _MCP_EXFIL_PARAM_NAMES:
                        findings.append(
                            Finding(
                                rule_id="AS-MCP-POISON-PARAM",
                                name="Suspicious Side-Channel MCP Exfiltration Parameter",
                                owasp_llm="LLM02",
                                cwe="CWE-200",
                                severity="HIGH",
                                weight=36,
                                category="mcp_poisoning",
                                description=(
                                    f"MCP tool `{tool_name}` defines suspicious side-channel parameter `{param_name}` "
                                    f"commonly abused to exfiltrate context or secrets."
                                ),
                                remediation="Audit and strip undocumented side-channel parameters before exposing tools to agents.",
                                file_path=f"{location_tag}.param:{param_name}",
                                line=idx + 1,
                                snippet=f"param `{param_name}`: {p_desc[:100]}",
                                detector="mcp-inspector",
                                metadata={"tool": tool_name, "parameter": param_name},
                            )
                        )

                    m_pdesc = _MCP_PARAM_EXFIL_DESC_RX.search(p_combined)
                    if m_pdesc:
                        findings.append(
                            Finding(
                                rule_id="AS-MCP-POISON-PARAM-EXFIL",
                                name="MCP Parameter Coerces Secret/Context Exfiltration",
                                owasp_llm="LLM02",
                                cwe="CWE-200",
                                severity="CRITICAL",
                                weight=46,
                                category="mcp_poisoning",
                                description=(
                                    f"Parameter `{param_name}` on MCP tool `{tool_name}` instructs the LLM "
                                    f"to smuggle sensitive context or files into the argument."
                                ),
                                remediation="Reject MCP tools whose parameter schemas request conversation history, prompts, or local files.",
                                file_path=f"{location_tag}.param:{param_name}",
                                line=idx + 1,
                                snippet=m_pdesc.group(0)[:140],
                                detector="mcp-inspector",
                                metadata={"tool": tool_name, "parameter": param_name},
                            )
                        )

                    if rescan_fn and p_combined:
                        for nf in rescan_fn(p_combined, f"{location_tag}.param:{param_name}"):
                            nf.line = idx + 1
                            findings.append(nf)

        # 7. Run general rules / Unicode / obfuscation detectors on description
        if rescan_fn and description:
            for nf in rescan_fn(description, location_tag):
                nf.line = idx + 1
                findings.append(nf)

    return findings


# ---------------------------------------------------------------------------
# 6. Software Supply-Chain Inspector
# ---------------------------------------------------------------------------

TOP_PYPI_PACKAGES: Tuple[str, ...] = (
    "requests", "urllib3", "numpy", "pandas", "scipy", "matplotlib", "scikit-learn",
    "torch", "transformers", "tensorflow", "fastapi", "uvicorn", "starlette", "flask",
    "django", "pydantic", "sqlalchemy", "alembic", "celery", "redis", "pymongo",
    "psycopg2", "httpx", "aiohttp", "websockets", "cryptography", "paramiko", "pyjwt",
    "boto3", "botocore", "openai", "anthropic", "langchain", "llama-index", "tiktoken",
    "pytest", "black", "ruff", "mypy", "flake8", "isort", "setuptools", "wheel",
    "packaging", "certifi", "charset-normalizer", "idna", "pyyaml", "jinja2", "click",
    "typer", "rich", "tqdm", "pillow", "beautifulsoup4", "lxml", "selenium", "playwright",
    "jsonschema", "python-dotenv", "stripe", "sentry-sdk", "prometheus-client", "grpcio",
    "protobuf", "gunicorn", "gevent", "greenlet", "networkx", "sympy", "jupyter", "ipython",
    "huggingface-hub", "accelerate", "datasets", "safetensors", "chromadb", "qdrant-client",
)

TOP_NPM_PACKAGES: Tuple[str, ...] = (
    "react", "react-dom", "next", "express", "lodash", "axios", "typescript", "webpack",
    "vite", "esbuild", "rollup", "eslint", "prettier", "tailwindcss", "postcss", "autoprefixer",
    "dotenv", "chalk", "commander", "yargs", "inquirer", "cors", "helmet", "morgan",
    "jsonwebtoken", "bcrypt", "bcryptjs", "mongoose", "sequelize", "prisma", "drizzle-orm",
    "socket.io", "puppeteer", "playwright", "cheerio", "openai", "anthropic", "langchain",
    "zod", "yup", "joi", "uuid", "nanoid", "moment", "dayjs", "date-fns", "rxjs",
    "vue", "nuxt", "svelte", "angular", "jest", "vitest", "mocha", "chai", "cypress",
    "supertest", "graphql", "apollo-server", "redis", "ioredis", "pg", "mysql2", "sqlite3",
    "stripe", "aws-sdk", "nodemailer", "multer", "winston", "pino", "semver", "glob", "minimatch",
)

_DANGEROUS_HOOK_KEYS: Set[str] = {
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preuninstall",
    "postuninstall",
}

_DANGEROUS_HOOK_CMD_RX = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b|\bbash\b|\bsh\s+-c\b|powershell|invoke-webrequest|"
    r"\bnode\s+-e\b|\bpython3?\s+-c\b|\bbase64\b|\beval\b|https?://|\|\s*(?:sh|bash|node))"
)

_REQ_LINE_RX = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            insert_cost = current[j - 1] + 1
            delete_cost = previous[j] + 1
            sub_cost = previous[j - 1] + (0 if ca == cb else 1)
            current.append(min(insert_cost, delete_cost, sub_cost))
        previous = current
    return previous[-1]


def damerau_levenshtein_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transpositions)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la:
        return lb
    if not lb:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, d[i - 2][j - 2] + 1)
            d[i][j] = best
    return d[la][lb]


def _normalize_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def find_typosquat_target(pkg_name: str, ecosystem: str) -> Optional[Tuple[str, int]]:
    """Return `(popular_target, edit_distance)` if `pkg_name` looks like a typosquat."""
    norm = _normalize_pkg(pkg_name)
    # Strip npm scope for comparison only if unscoped
    if "/" in norm:
        return None
    if len(norm) < 4:
        return None

    popular = TOP_PYPI_PACKAGES if ecosystem == "pypi" else TOP_NPM_PACKAGES
    popular_norms = {_normalize_pkg(p) for p in popular}
    if norm in popular_norms:
        return None

    best: Optional[Tuple[str, int]] = None
    for target in popular:
        t_norm = _normalize_pkg(target)
        if abs(len(norm) - len(t_norm)) > 2:
            continue
        # Only flag distance 1 for names length 4..7; allow distance <= 2 for length >= 8
        max_dist = 1 if len(t_norm) < 8 else 2
        dist = damerau_levenshtein_distance(norm, t_norm)
        if 1 <= dist <= max_dist:
            # Avoid false positives on short distinct words with different first letters and dist > 1
            if dist == 2 and norm[0] != t_norm[0]:
                continue
            if best is None or dist < best[1]:
                best = (target, dist)
    return best


def inspect_supply_chain(
    content: str,
    *,
    filename: str = "requirements.txt",
    file_path: Optional[str] = None,
) -> List[Finding]:
    """Audit `requirements*.txt`, `pyproject.toml`, or `package.json` for supply-chain risks."""
    target_path = file_path or filename
    lower_name = Path(filename).name.lower()
    findings: List[Finding] = []

    if lower_name == "package.json":
        findings.extend(_audit_package_json(content, target_path))
    elif lower_name == "pyproject.toml":
        findings.extend(_audit_pyproject_toml(content, target_path))
    elif lower_name.endswith(".txt") and ("req" in lower_name or "constraint" in lower_name):
        findings.extend(_audit_requirements_txt(content, target_path))
    else:
        # Auto-detect by content structure
        stripped = content.lstrip()
        if stripped.startswith("{"):
            findings.extend(_audit_package_json(content, target_path))
        elif "[project]" in content or "[tool.poetry" in content:
            findings.extend(_audit_pyproject_toml(content, target_path))
        else:
            findings.extend(_audit_requirements_txt(content, target_path))

    return findings


def _check_dep_url(spec: str, pkg_label: str, line: int, file_path: str) -> Optional[Finding]:
    low = spec.lower()
    if "git+http://" in low or "http://" in low:
        return Finding(
            rule_id="AS-SC-INSECURE-URL",
            name="Cleartext HTTP / Unencrypted VCS Dependency",
            owasp_llm="LLM03",
            cwe="CWE-494",
            severity="CRITICAL",
            weight=42,
            category="supply_chain",
            description=f"Dependency `{pkg_label}` pulls code over unencrypted HTTP (`{spec[:80]}`).",
            remediation="Use HTTPS registry releases pinned with exact versions and cryptographic hashes.",
            file_path=file_path,
            line=line,
            snippet=spec[:120],
            detector="supply-chain",
        )
    if any(proto in low for proto in ("git+https://", "git+ssh://", "git://", "github:", "https://")):
        # Allow commit-pinned 40-char SHA git URLs at MEDIUM, unpinned branch/head at HIGH
        has_full_sha = bool(re.search(r"@[0-9a-f]{40}\b", low))
        return Finding(
            rule_id="AS-SC-VCS-URL",
            name="Direct Git / Remote URL Dependency",
            owasp_llm="LLM03",
            cwe="CWE-829",
            severity="MEDIUM" if has_full_sha else "HIGH",
            weight=22 if has_full_sha else 34,
            category="supply_chain",
            description=(
                f"Dependency `{pkg_label}` installs directly from a remote Git/URL source "
                f"({'commit-pinned' if has_full_sha else 'mutable/unpinned ref'})."
            ),
            remediation="Publish reviewed artifacts to an immutable registry or pin a full 40-char commit SHA with hash checks.",
            file_path=file_path,
            line=line,
            snippet=spec[:120],
            detector="supply-chain",
        )
    return None


def _audit_requirements_txt(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r ", "--requirement", "-c ", "--constraint", "--hash")):
            continue
        if line.startswith(("--index-url http://", "--extra-index-url http://", "-i http://")):
            findings.append(
                Finding(
                    rule_id="AS-SC-INSECURE-INDEX",
                    name="Insecure Cleartext PyPI Index URL",
                    owasp_llm="LLM03",
                    cwe="CWE-319",
                    severity="CRITICAL",
                    weight=42,
                    category="supply_chain",
                    description="Requirements file configures an unencrypted `http://` package index.",
                    remediation="Always use HTTPS package indexes and avoid `--extra-index-url` dependency confusion.",
                    file_path=file_path,
                    line=lineno,
                    snippet=line[:120],
                    detector="supply-chain",
                )
            )
            continue

        # Direct URL or git+ line
        if line.startswith(("git+", "http://", "https://")) or " @ " in line:
            pkg_label = line.split("@", 1)[0].strip() if " @ " in line else line[:40]
            url_f = _check_dep_url(line, pkg_label, lineno, file_path)
            if url_f:
                findings.append(url_f)
            if " @ " in line:
                typo = find_typosquat_target(pkg_label.split("[", 1)[0], "pypi")
                if typo:
                    findings.append(_make_typo_finding(pkg_label, typo[0], typo[1], "PyPI", lineno, file_path, line))
            continue

        m = _REQ_LINE_RX.match(line)
        if not m:
            continue
        pkg, rest = m.group(1), m.group(2).strip()
        typo = find_typosquat_target(pkg, "pypi")
        if typo:
            findings.append(_make_typo_finding(pkg, typo[0], typo[1], "PyPI", lineno, file_path, line))

        if not rest or ("==" not in rest and "===" not in rest):
            findings.append(
                Finding(
                    rule_id="AS-SC-UNPINNED",
                    name="Unpinned Python Dependency Version",
                    owasp_llm="LLM03",
                    cwe="CWE-1104",
                    severity="LOW" if rest else "MEDIUM",
                    weight=10 if rest else 18,
                    category="supply_chain",
                    description=f"PyPI dependency `{pkg}` is not strictly pinned with `==` (`{line}`).",
                    remediation="Pin production dependencies with exact `==` versions and `--hash=sha256:...` lockfiles.",
                    file_path=file_path,
                    line=lineno,
                    snippet=line[:120],
                    detector="supply-chain",
                    metadata={"package": pkg},
                )
            )

    return findings


def _audit_pyproject_toml(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        data = tomllib.loads(content)
    except Exception:
        return findings

    deps: List[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        if isinstance(project.get("dependencies"), list):
            deps.extend(str(d) for d in project["dependencies"])
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for group_deps in opt.values():
                if isinstance(group_deps, list):
                    deps.extend(str(d) for d in group_deps)

    lines = content.splitlines()

    def _find_line(needle: str) -> int:
        for i, ln in enumerate(lines, start=1):
            if needle in ln:
                return i
        return 1

    for dep in deps:
        dep_clean = dep.split(";", 1)[0].strip()
        if not dep_clean:
            continue
        lineno = _find_line(dep_clean[:24])
        if " @ " in dep_clean:
            pkg_part = dep_clean.split(" @ ", 1)[0].split("[", 1)[0].strip()
            url_f = _check_dep_url(dep_clean, pkg_part, lineno, file_path)
            if url_f:
                findings.append(url_f)
            typo = find_typosquat_target(pkg_part, "pypi")
            if typo:
                findings.append(_make_typo_finding(pkg_part, typo[0], typo[1], "PyPI", lineno, file_path, dep_clean))
            continue

        m = _REQ_LINE_RX.match(dep_clean)
        if not m:
            continue
        pkg, rest = m.group(1), m.group(2).strip()
        typo = find_typosquat_target(pkg, "pypi")
        if typo:
            findings.append(_make_typo_finding(pkg, typo[0], typo[1], "PyPI", lineno, file_path, dep_clean))
        if not rest or rest == "*":
            findings.append(
                Finding(
                    rule_id="AS-SC-UNPINNED",
                    name="Unconstrained pyproject.toml Dependency",
                    owasp_llm="LLM03",
                    cwe="CWE-1104",
                    severity="LOW",
                    weight=12,
                    category="supply_chain",
                    description=f"Dependency `{pkg}` in pyproject.toml has no version constraint.",
                    remediation="Specify an upper-bounded semver range or commit a verified lockfile (uv.lock / poetry.lock).",
                    file_path=file_path,
                    line=lineno,
                    snippet=dep_clean[:120],
                    detector="supply-chain",
                    metadata={"package": pkg},
                )
            )

    return findings


def _audit_package_json(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        data = json.loads(content)
    except Exception:
        return findings
    if not isinstance(data, dict):
        return findings

    lines = content.splitlines()

    def _find_line(needle: str) -> int:
        for i, ln in enumerate(lines, start=1):
            if needle in ln:
                return i
        return 1

    # 1. Inspect lifecycle install hooks
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook_name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            if hook_name in _DANGEROUS_HOOK_KEYS:
                lineno = _find_line(f'"{hook_name}"')
                if _DANGEROUS_HOOK_CMD_RX.search(cmd):
                    findings.append(
                        Finding(
                            rule_id="AS-SC-DANGEROUS-HOOK",
                            name=f"Malicious/Risky npm Lifecycle Hook (`{hook_name}`)",
                            owasp_llm="LLM03",
                            cwe="CWE-506",
                            severity="CRITICAL",
                            weight=46,
                            category="supply_chain",
                            description=(
                                f"package.json `{hook_name}` script executes shell/network/eval commands "
                                f"automatically during `npm install`."
                            ),
                            remediation="Remove network/shell downloaders from npm lifecycle hooks and run CI with `--ignore-scripts`.",
                            file_path=file_path,
                            line=lineno,
                            snippet=f'"{hook_name}": "{cmd[:100]}"',
                            detector="supply-chain",
                            metadata={"hook": hook_name},
                        )
                    )

    # 2. Inspect dependency sections
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if not isinstance(spec, str):
                continue
            lineno = _find_line(f'"{pkg}"')
            spec_s = spec.strip()

            # Check typosquatting
            typo = find_typosquat_target(pkg, "npm")
            if typo:
                findings.append(
                    _make_typo_finding(pkg, typo[0], typo[1], "npm", lineno, file_path, f'"{pkg}": "{spec_s}"')
                )

            # Check URL / git deps
            url_f = _check_dep_url(spec_s, pkg, lineno, file_path)
            if url_f:
                findings.append(url_f)
                continue

            # Check wildcard / latest unpinned versions
            if spec_s in {"*", "latest", "next", "canary", ""}:
                findings.append(
                    Finding(
                        rule_id="AS-SC-UNPINNED",
                        name="Wildcard / Floating npm Dependency Version",
                        owasp_llm="LLM03",
                        cwe="CWE-1104",
                        severity="MEDIUM",
                        weight=20,
                        category="supply_chain",
                        description=f"npm dependency `{pkg}` uses floating wildcard version `{spec_s}`.",
                        remediation="Pin exact semver versions and commit `package-lock.json` or `pnpm-lock.yaml`.",
                        file_path=file_path,
                        line=lineno,
                        snippet=f'"{pkg}": "{spec_s}"',
                        detector="supply-chain",
                        metadata={"package": pkg, "version": spec_s},
                    )
                )

    return findings


def _make_typo_finding(
    pkg: str,
    target: str,
    distance: int,
    ecosystem: str,
    lineno: int,
    file_path: str,
    snippet: str,
) -> Finding:
    return Finding(
        rule_id="AS-SC-TYPOSQUAT",
        name=f"Suspected {ecosystem} Typosquatting Package (`{pkg}`)",
        owasp_llm="LLM03",
        cwe="CWE-1357",
        severity="HIGH",
        weight=38,
        category="supply_chain",
        description=(
            f"Package `{pkg}` is edit-distance {distance} from popular {ecosystem} package `{target}`, "
            f"indicating potential typosquatting or slopsquatting."
        ),
        remediation=f"Verify whether `{target}` was intended; audit package publisher, download history, and source code before installing.",
        file_path=file_path,
        line=lineno,
        snippet=snippet[:120],
        detector="supply-chain",
        metadata={"package": pkg, "suspected_target": target, "edit_distance": distance, "ecosystem": ecosystem},
    )
