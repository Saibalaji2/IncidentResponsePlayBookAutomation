# server/routers/alerts.py
from fastapi import APIRouter
from server.core.models import AlertModel
from server.core.case_manager import create_case_from_alert
from server.main import get_settings
from server.services.email_service import EmailService
from server.core.tokens import make_approval_token
import time

router = APIRouter()

_LAST_EMAIL_TS = 0.0


@router.post("/alerts")
async def receive_alert(alert: AlertModel):
    global _LAST_EMAIL_TS

    # ---------------------
    # FIRST: Print raw alert
    # ---------------------
    print("\n--- DEBUG ALERT ROUTER START ---", flush=True)
    print("RAW ALERT RECEIVED:", alert.dict(), flush=True)
    print("--- DEBUG END (raw alert) ---\n", flush=True)

    # ---------------------
    # Load settings FIRST
    # ---------------------
    settings = get_settings()

    # NOW you can debug settings
    print("\n--- DEBUG SETTINGS ---", flush=True)
    print("email_enabled =", settings.get("email_enabled"), flush=True)
    print("email_threshold =", settings.get("email_threshold"), flush=True)
    print("cooldown_seconds =", settings.get("cooldown_seconds"), flush=True)
    print("alert.score =", getattr(alert, "score", None), flush=True)
    print("--- DEBUG END (settings) ---\n", flush=True)

    print("[ALERTS] >>> /alerts hit", flush=True)
    print(f"[ALERTS] id={alert.id} host={alert.host}", flush=True)

    # ---------------------------------
    # Extract email-related settings
    # ---------------------------------
    email_enabled = bool(settings.get("email_enabled", False))
    threshold = int(settings.get("email_threshold", 9999))
    cooldown = int(settings.get("cooldown_seconds", 600))

    score = int(getattr(alert, "score", 0))

    print(f"[EMAIL] settings: enabled={email_enabled} threshold={threshold} cooldown={cooldown}", flush=True)
    print(f"[EMAIL] alert score={score}", flush=True)

    # ---------------------------------
    # Create case (your existing logic)
    # ---------------------------------
    case = create_case_from_alert(alert.dict())
    print(f"[ALERTS] case created case_id={case.get('case_id')}", flush=True)

    # ---------------------------------
    # Create approval token
    # ---------------------------------
    token = make_approval_token(alert_id=alert.id, host=alert.host, action="isolate")
    print(f"[ALERTS] token generated: {token}", flush=True)

    # ---------------------------------
    # EMAIL DECISION LOGIC
    # ---------------------------------
    if not email_enabled:
        print("[EMAIL] SKIP: email_enabled=False", flush=True)

    elif score < threshold:
        print(f"[EMAIL] SKIP: score {score} < threshold {threshold}", flush=True)

    else:
        now = time.time()
        since = now - _LAST_EMAIL_TS
        print(f"[EMAIL] cooldown check: since_last={since:.1f}s need>={cooldown}s", flush=True)

        if since < cooldown:
            print("[EMAIL] SKIP: cooldown active", flush=True)

        else:
            _LAST_EMAIL_TS = now
            approval_link = f"http://127.0.0.1:9000/api/approve?token={token}"

            subject = f"SOAR Alert Approval Required ({alert.alert_type})"
            body = (
                f"Host: {alert.host}\n"
                f"Alert ID: {alert.id}\n"
                f"Type: {alert.alert_type}\n"
                f"Score: {score}\n\n"
                f"Approve Action:\n{approval_link}\n"
            )

            print("[EMAIL] ENTER: sending email...", flush=True)
            ok, msg = EmailService().send_approval_email(subject, body)
            print(f"[EMAIL] RESULT: ok={ok}, msg={msg}", flush=True)

    return {
        "status": "received",
        "case_id": case.get("case_id"),
        "approval_token": token
    }
