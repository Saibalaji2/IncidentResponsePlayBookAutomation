# server/routers/alerts.py
from fastapi import APIRouter
from server.core.models import AlertModel
from server.core.case_manager import create_case_from_alert
from server.services.email_service import send_approval_email
from server.core.token_utils import make_token
import os

router = APIRouter()

@router.post('/alerts')
async def receive_alert(alert: AlertModel):
    case = create_case_from_alert(alert.dict())
    expiry = int(os.getenv('APPROVAL_EXPIRY_SECONDS', '600'))
    token_payload = {'alert_id': alert.alert_id, 'host': alert.host, 'action': 'isolate'}
    token = make_token(token_payload, expiry_seconds=expiry)
    try:
        send_approval_email(to_address=None, host=alert.host, alert=alert.dict(), token=token)
    except Exception:
        pass
    return {'status': 'received', 'case_id': case['case_id'], 'approval_token': token}
