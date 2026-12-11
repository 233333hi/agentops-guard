"""AgentShield Offline License Verifier.

Implements the global USD catalog specification (`PRODUCT_CATALOG.json`):
  Format:     <PREFIX>-<ALG>.<PAYLOAD_B64URL>.<SIG_B64URL>
  Prefix:     ASHLD  (product: agentshield-pro)
  Algorithms:
    - ed1: Ed25519 asymmetric signature over ASCII bytes of `ASHLD-ed1.<PAYLOAD_B64URL>`
           (offline verification with public key only; ZERO private key in client)
    - v1:  HMAC-SHA256 signature over ASCII bytes of `ASHLD-v1.<PAYLOAD_B64URL>`
           (verified via explicit secret or `AGENTSHIELD_LICENSE_HMAC_SECRET` env var)

Payload fields: ["product", "sku", "tier", "seats", "order_ref", "iat", "exp"]
exp semantics:  0 = perpetual license; >0 = Unix epoch expiry timestamp.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, FrozenSet, Optional, Sequence, Tuple

PRODUCT_ID = "agentshield-pro"
LICENSE_PREFIX = "ASHLD"
REQUIRED_PAYLOAD_FIELDS: Tuple[str, ...] = (
    "product",
    "sku",
    "tier",
    "seats",
    "order_ref",
    "iat",
    "exp",
)

# Public-only verification key can be provided via arg or env var `AGENTSHIELD_ED25519_PUBLIC_KEY`
# (32-byte raw base64url/hex or PEM public key). NEVER store any private key in client code.
ENV_LICENSE_KEY = "AGENTSHIELD_LICENSE_KEY"
ENV_ED25519_PUBLIC_KEY = "AGENTSHIELD_ED25519_PUBLIC_KEY"
ENV_HMAC_SECRET = "AGENTSHIELD_LICENSE_HMAC_SECRET"

_OSS_FEATURES: FrozenSet[str] = frozenset({
    "core-cli-scan",
    "65-plus-owasp-llm-rules",
    "sub-10ms-cli-scanner",
})

_INDIE_FEATURES: FrozenSet[str] = _OSS_FEATURES | frozenset({
    "local-mcp-server",
    "sarif-2-1-0-output",
    "interactive-html-audit-report",
})

_TEAM_FEATURES: FrozenSet[str] = _INDIE_FEATURES | frozenset({
    "all-indie-features",
    "github-action-ci-gate",
    "mcp-tool-poisoning-ast-audit",
    "unicode-homoglyph-and-entropy-detectors",
    "custom-policy-thresholds",
})

_ENTERPRISE_FEATURES: FrozenSet[str] = _TEAM_FEATURES | frozenset({
    "all-team-features",
    "supply-chain-dependency-audit",
    "org-wide-unlimited-seats",
    "sarif-baseline-suppression",
    "ci-exit-code-policy-engine",
})

TIER_FEATURES: Dict[str, FrozenSet[str]] = {
    "oss": _OSS_FEATURES,
    "indie": _INDIE_FEATURES,
    "team": _TEAM_FEATURES,
    "enterprise": _ENTERPRISE_FEATURES,
}

SKU_TO_TIER: Dict[str, str] = {
    "agentshield-indie": "indie",
    "agentshield-team": "team",
    "agentshield-enterprise": "enterprise",
}


@dataclass(frozen=True)
class LicenseStatus:
    """Result of offline license validation."""

    valid: bool
    tier: str
    sku: str
    seats: int
    order_ref: str
    algorithm: str
    iat: int
    exp: int
    reason: str
    features: FrozenSet[str] = field(default_factory=lambda: _OSS_FEATURES)

    def has_feature(self, feature: str) -> bool:
        return feature in self.features

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "product": PRODUCT_ID,
            "tier": self.tier,
            "sku": self.sku,
            "seats": self.seats,
            "order_ref": self.order_ref,
            "algorithm": self.algorithm,
            "iat": self.iat,
            "exp": self.exp,
            "perpetual": self.exp == 0,
            "reason": self.reason,
            "features": sorted(self.features),
        }


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 verification fallback (zero external deps!)
# Used only when `cryptography` package is not installed.
# ---------------------------------------------------------------------------

_ED_Q = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _ED_Q, _ED_BY % _ED_Q, 1, (_ED_BX * _ED_BY) % _ED_Q)


def _ed_point_add(
    p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED_Q
    c = (2 * t1 * t2 * _ED_D) % _ED_Q
    d = (2 * z1 * z2) % _ED_Q
    e = (b - a) % _ED_Q
    f = (d - c) % _ED_Q
    g = (d + c) % _ED_Q
    h = (b + a) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_scalar_mult(
    point: Tuple[int, int, int, int], scalar: int
) -> Tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    addend = point
    while scalar > 0:
        if scalar & 1:
            acc = _ed_point_add(acc, addend)
        addend = _ed_point_add(addend, addend)
        scalar >>= 1
    return acc


def _ed_decode_point(enc: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _ED_Q:
        return None
    x = _ed_xrecover(y)
    if (x * x * (1 + _ED_D * y * y) - (y * y - 1)) % _ED_Q != 0:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _ED_Q - x
    return (x, y, 1, (x * y) % _ED_Q)


def _ed_points_equal(
    p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]
) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _ED_Q != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % _ED_Q != 0:
        return False
    return True


def _ed25519_verify_pure(public_key_raw: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key_raw) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    a_point = _ed_decode_point(public_key_raw)
    r_point = _ed_decode_point(r_bytes)
    if a_point is None or r_point is None:
        return False
    h = int.from_bytes(
        hashlib.sha512(r_bytes + public_key_raw + message).digest(), "little"
    ) % _ED_L
    lhs = _ed_scalar_mult(_ED_B, s)
    rhs = _ed_point_add(r_point, _ed_scalar_mult(a_point, h))
    return _ed_points_equal(lhs, rhs)


def _parse_ed25519_public_key(public_key: bytes | str) -> bytes:
    """Accept raw 32-byte key, base64url/base64, hex, or PEM-encoded Ed25519 public key."""
    if isinstance(public_key, bytes):
        if len(public_key) == 32:
            return public_key
        text = public_key.decode("ascii").strip()
    else:
        text = public_key.strip()

    if text.startswith("-----BEGIN"):
        try:
            from cryptography.hazmat.primitives import serialization

            pub = serialization.load_pem_public_key(text.encode("ascii"))
            return pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        except ImportError:
            # Strip PEM header/footer; SPKI Ed25519 DER ends with the 32-byte raw key
            body = "".join(
                ln.strip() for ln in text.splitlines() if not ln.startswith("-----")
            )
            der = base64.b64decode(body)
            if len(der) >= 32:
                return der[-32:]
            raise ValueError("Invalid Ed25519 PEM public key")

    # 64-char hex
    if len(text) == 64:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass

    raw = _b64url_decode(text)
    if len(raw) == 32:
        return raw
    raise ValueError("Ed25519 public key must be 32 raw bytes, hex, base64url, or PEM")


def _verify_ed25519(public_key: bytes | str, message: bytes, signature: bytes) -> bool:
    try:
        raw_pub = _parse_ed25519_public_key(public_key)
    except Exception:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(raw_pub).verify(signature, message)
        return True
    except ImportError:
        return _ed25519_verify_pure(raw_pub, message, signature)
    except Exception:
        return False


def verify_license(
    license_key: Optional[str] = None,
    *,
    public_key: Optional[bytes | str] = None,
    hmac_secret: Optional[bytes | str] = None,
    now: Optional[int] = None,
) -> LicenseStatus:
    """Verify an AgentShield offline license key (`ASHLD-ed1.*` or `ASHLD-v1.*`).

    Falls back cleanly to Community/OSS status if no license key is configured.
    """
    token = (license_key if license_key is not None else os.environ.get(ENV_LICENSE_KEY, "")).strip()
    if not token:
        return LicenseStatus(
            valid=False,
            tier="oss",
            sku="agentshield-oss-community",
            seats=1,
            order_ref="",
            algorithm="none",
            iat=0,
            exp=0,
            reason="No license key provided; running in Community/OSS core mode.",
            features=_OSS_FEATURES,
        )

    parts = token.split(".")
    if len(parts) != 3:
        return _invalid_status("Malformed license format; expected <PREFIX>-<ALG>.<PAYLOAD>.<SIG>.")

    header, payload_b64, sig_b64 = parts
    if "-" not in header:
        return _invalid_status("Malformed license header; expected ASHLD-ed1 or ASHLD-v1.")

    prefix, alg = header.split("-", 1)
    if prefix != LICENSE_PREFIX:
        return _invalid_status(f"Invalid license prefix `{prefix}`; expected `{LICENSE_PREFIX}`.")
    if alg not in {"ed1", "v1"}:
        return _invalid_status(f"Unsupported license algorithm `{alg}`; expected `ed1` or `v1`.")

    try:
        payload_bytes = _b64url_decode(payload_b64)
        sig_bytes = _b64url_decode(sig_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return _invalid_status("Unable to base64url-decode or parse JSON license payload.")

    if not isinstance(payload, dict):
        return _invalid_status("License payload must be a JSON object.")

    missing = [f for f in REQUIRED_PAYLOAD_FIELDS if f not in payload]
    if missing:
        return _invalid_status(f"License payload missing required fields: {', '.join(missing)}.")

    signing_input = f"{prefix}-{alg}.{payload_b64}".encode("ascii")

    if alg == "ed1":
        pub = public_key if public_key is not None else os.environ.get(ENV_ED25519_PUBLIC_KEY, "")
        if not pub:
            return _invalid_status(
                f"Ed25519 public key required via parameter or `{ENV_ED25519_PUBLIC_KEY}` env var."
            )
        if not _verify_ed25519(pub, signing_input, sig_bytes):
            return _invalid_status("Invalid Ed25519 cryptographic signature.")
    else:
        secret = hmac_secret if hmac_secret is not None else os.environ.get(ENV_HMAC_SECRET, "")
        if not secret:
            return _invalid_status(
                f"HMAC secret required via parameter or `{ENV_HMAC_SECRET}` env var for `v1` keys."
            )
        secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
        expected_sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_sig, sig_bytes):
            return _invalid_status("Invalid HMAC-SHA256 license signature.")

    if payload.get("product") != PRODUCT_ID:
        return _invalid_status(
            f"License product mismatch: got `{payload.get('product')}`, expected `{PRODUCT_ID}`."
        )

    sku = str(payload.get("sku", ""))
    tier = str(payload.get("tier", "")).lower()
    if tier not in {"indie", "team", "enterprise"}:
        tier = SKU_TO_TIER.get(sku, "")
    if tier not in {"indie", "team", "enterprise"}:
        return _invalid_status(f"Unknown license tier `{payload.get('tier')}` / sku `{sku}`.")

    try:
        seats = int(payload["seats"])
        iat = int(payload["iat"])
        exp = int(payload["exp"])
    except (TypeError, ValueError):
        return _invalid_status("License `seats`, `iat`, and `exp` must be integers.")

    if seats < 1:
        return _invalid_status("License seat count must be >= 1.")

    current_ts = int(time.time()) if now is None else int(now)
    if exp != 0 and current_ts > exp:
        return LicenseStatus(
            valid=False,
            tier="oss",
            sku=sku,
            seats=seats,
            order_ref=str(payload["order_ref"]),
            algorithm=alg,
            iat=iat,
            exp=exp,
            reason=f"License expired at Unix timestamp {exp}.",
            features=_OSS_FEATURES,
        )

    return LicenseStatus(
        valid=True,
        tier=tier,
        sku=sku,
        seats=seats,
        order_ref=str(payload["order_ref"]),
        algorithm=alg,
        iat=iat,
        exp=exp,
        reason="Valid commercial license.",
        features=TIER_FEATURES[tier],
    )


def _invalid_status(reason: str) -> LicenseStatus:
    return LicenseStatus(
        valid=False,
        tier="oss",
        sku="agentshield-oss-community",
        seats=1,
        order_ref="",
        algorithm="invalid",
        iat=0,
        exp=0,
        reason=reason,
        features=_OSS_FEATURES,
    )


def build_license_payload(
    *,
    sku: str,
    tier: str,
    seats: int,
    order_ref: str,
    iat: Optional[int] = None,
    exp: int = 0,
    product: str = PRODUCT_ID,
) -> Dict[str, Any]:
    """Construct a canonical sorted-JSON license payload matching PRODUCT_CATALOG.json."""
    return {
        "exp": int(exp),
        "iat": int(time.time()) if iat is None else int(iat),
        "order_ref": str(order_ref),
        "product": str(product),
        "seats": int(seats),
        "sku": str(sku),
        "tier": str(tier).lower(),
    }


def sign_hmac_license(payload: Dict[str, Any], secret: bytes | str) -> str:
    """Sign a license payload as `ASHLD-v1.<PAYLOAD_B64URL>.<SIG_B64URL>` using caller-supplied secret."""
    if not secret:
        raise ValueError("Explicit HMAC secret must be provided by caller.")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(canonical)
    signing_input = f"{LICENSE_PREFIX}-v1.{payload_b64}".encode("ascii")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    sig = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    return f"{LICENSE_PREFIX}-v1.{payload_b64}.{_b64url_encode(sig)}"


def sign_ed25519_license(payload: Dict[str, Any], private_key: Any) -> str:
    """Sign a license payload as `ASHLD-ed1.<PAYLOAD_B64URL>.<SIG_B64URL>` using caller-supplied Ed25519 key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if isinstance(private_key, bytes):
        key_obj = Ed25519PrivateKey.from_private_bytes(private_key)
    elif isinstance(private_key, Ed25519PrivateKey):
        key_obj = private_key
    else:
        raise TypeError("private_key must be an Ed25519PrivateKey or 32 raw bytes.")

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = _b64url_encode(canonical)
    signing_input = f"{LICENSE_PREFIX}-ed1.{payload_b64}".encode("ascii")
    sig = key_obj.sign(signing_input)
    return f"{LICENSE_PREFIX}-ed1.{payload_b64}.{_b64url_encode(sig)}"


def check_feature_entitlement(
    feature: str,
    status: Optional[LicenseStatus] = None,
) -> Tuple[bool, str]:
    """Check whether a feature is unlocked under the active license."""
    active = status if status is not None else verify_license()
    if active.has_feature(feature):
        return True, f"Unlocked under `{active.tier}` tier."
    return (
        False,
        f"Feature `{feature}` requires a commercial license tier (current tier: `{active.tier}`).",
    )
