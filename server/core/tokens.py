from __future__ import annotations

import base64
import hmac
import hashlib
import json
import os
import time
import uuid
from typing import Any, Dict, Tuple


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("utf-8"))


def _get_secret() -> bytes:
    # You MUST set this in environment in real use:
    # set SOAR_TOKEN_SECRET="some-long-random-string"
    sec = os.getenv("SOAR_TOKEN_SECRET", "dev-secret-change-me")
    return sec.encode("utf-8")


def make_token(payload: Dict[str, Any], ttl_seconds: int = 3600) -> str:
    """
    Produces token = b64url(json_payload).b64url(signature)
    Adds exp + nonce automatically.
    """
    p = dict(payload)
    p["exp"] = int(time.time()) + int(ttl_seconds)
    p["nonce"] = uuid.uuid4().hex

    raw = json.dumps(p, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = hmac.new(_get_secret(), raw, hashlib.sha256).digest()
    return f"{_b64url_encode(raw)}.{_b64url_encode(sig)}"


def verify_token(token: str) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Returns (ok, error_message, payload)
    """
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return False, "bad_format", {}

        raw = _b64url_decode(parts[0])
        sig = _b64url_decode(parts[1])

        expected = hmac.new(_get_secret(), raw, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            return False, "bad_signature", {}

        payload = json.loads(raw.decode("utf-8"))

        exp = int(payload.get("exp", 0))
        if exp <= int(time.time()):
            return False, "expired", payload

        if "nonce" not in payload:
            return False, "missing_nonce", payload

        return True, "", payload
    except Exception:
        return False, "verify_exception", {}
