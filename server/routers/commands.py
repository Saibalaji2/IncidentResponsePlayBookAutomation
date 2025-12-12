# server/routers/commands.py
from fastapi import APIRouter, Query
from server.core.datastore import get_pending_commands_for_host

router = APIRouter()

@router.get('/commands')
async def get_commands(host: str = Query(..., description='Hostname of the agent')):
    cmds = get_pending_commands_for_host(host)
    return {'commands': cmds}
