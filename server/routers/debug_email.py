from __future__ import annotations

import time
from fastapi import APIRouter
from server.services.email_service import EmailService

router = APIRouter()

def _dlog(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{ts} [DEBUG_EMAIL] {msg}", flush=True)

@router.post("/debug/send-test-email")
def send_test_email():
    _dlog("endpoint hit")
    s = EmailService()
    ok, msg = s.send_text("SOAR DEBUG TEST", "If you received this, backend email path is working.")
    _dlog(f"result ok={ok} msg={msg}")
    return {"ok": ok, "msg": msg}
