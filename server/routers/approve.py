# server/routers/approve.py
from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse
from server.core.token_utils import verify_token
from server.core.datastore import token_used, mark_token_used, add_command
from server.services.command_builder import build_command_for_approval
from server.core.case_manager import add_action_to_case

router = APIRouter()

@router.get('/approve', response_class=HTMLResponse)
async def approve(token: str = Query(..., description='Signed approval token')):
    ok, payload_or_reason = verify_token(token)
    if not ok:
        return HTMLResponse(f'<html><body><h3>Approval error: {payload_or_reason}</h3></body></html>', status_code=400)
    payload = payload_or_reason
    nonce = payload.get('nonce')
    if token_used(nonce):
        return HTMLResponse('<html><body><h3>Token already used.</h3></body></html>', status_code=400)
    mark_token_used(nonce)
    cmd = build_command_for_approval(payload)
    add_command(cmd)
    case_id = payload.get('case_id')
    if case_id:
        add_action_to_case(case_id, 'user', 'approved', {'token_nonce': nonce})
    return HTMLResponse('<html><body><h3>Approval received — action queued for your host.</h3></body></html>')
