# server/services/command_builder.py
import uuid
from server.core.token_utils import make_token
import os

def build_command_for_approval(payload: dict):
    cmd_id = str(uuid.uuid4())
    host = payload.get('host')
    action = payload.get('action', 'isolate')
    args = payload.get('args', {})
    expiry = int(os.getenv('APPROVAL_EXPIRY_SECONDS', '600'))
    signed = make_token({'cmd_id': cmd_id, 'host': host, 'action': action}, expiry_seconds=expiry)
    cmd = {
        'id': cmd_id,
        'host': host,
        'action': action,
        'args': args,
        'signed': signed,
        'delivered': False
    }
    return cmd
