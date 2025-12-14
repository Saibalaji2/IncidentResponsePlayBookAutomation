# server/core/email_gate.py
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional


_LAST_EMAIL_TS: float = 0.0


@dataclass
class EmailGateDecision:
    allowed: bool
    reason: str
    now: float
    last: float
    cooldown: int


def check_email_gate(email_enabled: bool, cooldown_seconds: int) -> EmailGateDecision:
    global _LAST_EMAIL_TS
    now = time.time()
    last = _LAST_EMAIL_TS
    cd = int(cooldown_seconds or 0)

    if not email_enabled:
        return EmailGateDecision(False, "disabled", now, last, cd)

    if cd > 0 and (now - last) < cd:
        return EmailGateDecision(False, "cooldown", now, last, cd)

    # allow and consume
    _LAST_EMAIL_TS = now
    return EmailGateDecision(True, "allowed", now, last, cd)
