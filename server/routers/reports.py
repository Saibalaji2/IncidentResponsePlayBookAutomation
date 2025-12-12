# server/routers/reports.py
from fastapi import APIRouter
from server.core.models import ReportModel
from server.core.case_manager import add_action_to_case

router = APIRouter()

@router.post('/report')
async def post_report(report: ReportModel):
    detail = {'cmd_id': report.cmd_id, 'result': report.result}
    case_id = None
    try:
        if isinstance(report.result, dict):
            case_id = report.result.get('case_id')
    except Exception:
        case_id = None

    if case_id:
        add_action_to_case(case_id, 'agent', 'command_result', detail)
    return {'status': 'ok'}
