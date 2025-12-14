from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple


# --- If you already have server/core/tokens.py, use that ---
try:
    from server.core.tokens import make_token, verify_token  # type: ignore
except Exception:
    # --- Fallback implementation (JWT-like but simple) ---

    def _b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode("utf-8").rstrip("=")

    def _b64u_dec(s: str) -> bytes:
        pad = "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode((s + pad).encode("utf-8"))

    def _secret() -> str:
        # Keep consistent across alert generation + approve verification
        return os.getenv("SOAR_TOKEN_SECRET", "DEV_ONLY_CHANGE_ME")

    def make_token(payload: Dict[str, Any], expiry_seconds: int = 600) -> str:
        p = dict(payload)
        p["exp"] = int(time.time()) + int(expiry_seconds)
        p["nonce"] = secrets.token_hex(16)

        raw = json.dumps(p, separators=(",", ":"), sort_keys=True).encode("utf-8")
        part = _b64u(raw)

        sig = hmac.new(_secret().encode("utf-8"), part.encode("utf-8"), hashlib.sha256).digest()
        token = f"{part}.{_b64u(sig)}"
        return token

    def verify_token(token: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        try:
            part, sig = token.split(".", 1)
        except ValueError:
            return False, None, "bad_format"

        expected = hmac.new(_secret().encode("utf-8"), part.encode("utf-8"), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64u(expected), sig):
            return False, None, "bad_signature"

        try:
            payload = json.loads(_b64u_dec(part).decode("utf-8"))
        except Exception:
            return False, None, "bad_payload"

        exp = int(payload.get("exp", 0))
        if exp and time.time() > exp:
            return False, None, "expired"

        return True, payload, "ok"
