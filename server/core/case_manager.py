# server/core/case_manager.py
import uuid
from datetime import datetime
from server.core.datastore import create_case, append_timeline, save_alert

def create_case_from_alert(alert: dict):
    case_id = 'CASE-' + str(uuid.uuid4())[:8]
    case_obj = {
        'case_id': case_id,
        'created_at': datetime.utcnow().isoformat() + 'Z',
        'status': 'pending_approval',
        'alerts': [alert['alert_id']],
        'timeline': [
            {'ts': datetime.utcnow().isoformat() + 'Z', 'actor': 'system', 'action': 'case_created', 'detail': {'alert_id': alert['alert_id']}}
        ]
    }
    save_alert(alert)
    create_case(case_id, case_obj)
    return case_obj

def add_action_to_case(case_id, actor, action, detail=None):
    entry = {'ts': datetime.utcnow().isoformat() + 'Z', 'actor': actor, 'action': action, 'detail': detail or {}}
    append_timeline(case_id, entry)
