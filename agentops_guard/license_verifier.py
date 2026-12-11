"""Offline cryptographic license-key verifier for AgentOps Guard Enterprise Bundle.

Unified `PRODUCT_CATALOG.json` format:
  - `AGOPS-ed1.<PAYLOAD_B64URL>.<SIG_B64URL>` (Ed25519 asymmetric public-key verify)
  - `AGOPS-v1.<PAYLOAD_B64URL>.<SIG_B64URL>` (HMAC-SHA256 via env secret)

Zero private keys or signing secrets are ever stored in client files. 100% offline.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

PREFIX = "AGOPS"
PRODUCT_ID = "agentops-guard"

TIER_RANK: Dict[str, int] = {
    "free": 0,
    "team": 1,
    "org": 2,
}

TIER_FEATURES: Dict[str, List[str]] = {
    "free": ["offline-inspect"],
    "team": [
        "offline-inspect",
        "unified-security-and-finops-proxy",
        "agentshield-72-owasp-rules-gate",
        "tokenforge-sqlite-wal-budget-gate",
        "pii-scrubbed-html-telemetry-report",
        "multi-seat-team-license-5",
    ],
    "org": [
        "offline-inspect",
        "unified-security-and-finops-proxy",
        "agentshield-72-owasp-rules-gate",
        "tokenforge-sqlite-wal-budget-gate",
        "pii-scrubbed-html-telemetry-report",
        "org-unlimited-seats",
        "agentshield-pro-enterprise-included",
        "tokenforge-pro-team-included",
        "ci-and-mcp-org-policy-pack",
    ],
}


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


@dataclass
class LicenseStatus:
    valid: bool
    tier: str
    sku: str
    seats: int
    order_ref: str
    algorithm: str
    reason: str
    expires_at: int = 0
    features: List[str] = field(default_factory=list)

    def has_tier(self, required_tier: str) -> bool:
        return self.valid and TIER_RANK.get(self.tier, 0) >= TIER_RANK.get(required_tier.lower(), 99)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "tier": self.tier,
            "sku": self.sku,
            "seats": self.seats,
            "order_ref": self.order_ref,
            "algorithm": self.algorithm,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "features": self.features,
        }


def sign_license_hmac(payload: Dict[str, Any], secret: str, prefix: str = PREFIX) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    p_b64 = _b64u_encode(canonical)
    signing_input = f"{prefix}-v1.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{prefix}-v1.{p_b64}.{_b64u_encode(sig)}"


def sign_license_ed25519(payload: Dict[str, Any], private_key_raw: bytes, prefix: str = PREFIX) -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(private_key_raw)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    p_b64 = _b64u_encode(canonical)
    signing_input = f"{prefix}-ed1.{p_b64}".encode("ascii")
    sig = priv.sign(signing_input)
    return f"{prefix}-ed1.{p_b64}.{_b64u_encode(sig)}"


def verify_license_key(
    key: str,
    *,
    ed25519_public_key_b64: Optional[str] = None,
    hmac_secret: Optional[str] = None,
    now_ts: Optional[int] = None,
) -> LicenseStatus:
    raw = (key or "").strip()
    if not raw:
        return LicenseStatus(False, "free", "", 1, "", "none", "empty_license_key", features=TIER_FEATURES["free"])

    parts = raw.split(".")
    if len(parts) != 3:
        return LicenseStatus(False, "free", "", 0, "", "unknown", "malformed_key_structure")

    head, payload_b64, sig_b64 = parts
    if "-" not in head:
        return LicenseStatus(False, "free", "", 0, "", "unknown", "malformed_key_header")
    prefix, alg = head.split("-", 1)
    if prefix != PREFIX:
        return LicenseStatus(False, "free", "", 0, "", alg, f"wrong_product_prefix:{prefix}")

    try:
        payload = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        sig_bytes = _b64u_decode(sig_b64)
    except Exception:
        return LicenseStatus(False, "free", "", 0, "", alg, "invalid_base64_or_json")

    if not isinstance(payload, dict) or payload.get("product") != PRODUCT_ID:
        return LicenseStatus(False, "free", "", 0, "", alg, "product_mismatch")

    signing_input = f"{head}.{payload_b64}".encode("ascii")
    if alg == "ed1":
        pub_b64 = ed25519_public_key_b64 or os.environ.get("AGENTOPS_LICENSE_PUBKEY_B64", "")
        if not pub_b64:
            return LicenseStatus(False, "free", "", 0, "", alg, "missing_ed25519_public_key")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            pub = Ed25519PublicKey.from_public_bytes(_b64u_decode(pub_b64))
            pub.verify(sig_bytes, signing_input)
        except Exception:
            return LicenseStatus(False, "free", "", 0, "", alg, "invalid_ed25519_signature")
    elif alg == "v1":
        secret = hmac_secret or os.environ.get("AGENTOPS_LICENSE_HMAC_KEY", "")
        if not secret:
            return LicenseStatus(False, "free", "", 0, "", alg, "missing_hmac_verify_key")
        expected = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, sig_bytes):
            return LicenseStatus(False, "free", "", 0, "", alg, "invalid_hmac_signature")
    else:
        return LicenseStatus(False, "free", "", 0, "", alg, f"unsupported_algorithm:{alg}")

    exp = int(payload.get("exp", 0) or 0)
    now = int(now_ts if now_ts is not None else time.time())
    if exp > 0 and now > exp:
        return LicenseStatus(
            False,
            "free",
            str(payload.get("sku", "")),
            0,
            str(payload.get("order_ref", "")),
            alg,
            "license_expired",
            expires_at=exp,
        )

    tier = str(payload.get("tier", "team")).lower()
    if tier not in TIER_RANK or tier == "free":
        return LicenseStatus(False, "free", "", 0, "", alg, f"invalid_tier:{tier}")

    return LicenseStatus(
        valid=True,
        tier=tier,
        sku=str(payload.get("sku", f"agentops-bundle-{tier}")),
        seats=max(1, int(payload.get("seats", 5 if tier == "team" else 999))),
        order_ref=str(payload.get("order_ref", "")),
        algorithm=alg,
        reason="ok",
        expires_at=exp,
        features=list(TIER_FEATURES.get(tier, [])),
    )


def require_tier(
    required_tier: str,
    license_key: Optional[str] = None,
    *,
    ed25519_public_key_b64: Optional[str] = None,
    hmac_secret: Optional[str] = None,
) -> Tuple[bool, LicenseStatus]:
    key = license_key or os.environ.get("AGENTOPS_LICENSE_KEY", "")
    status = verify_license_key(key, ed25519_public_key_b64=ed25519_public_key_b64, hmac_secret=hmac_secret)
    return status.has_tier(required_tier), status
