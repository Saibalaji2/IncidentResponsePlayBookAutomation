# server/core/models.py
from pydantic import BaseModel
from typing import Any, Dict, Optional

class AlertModel(BaseModel):
    alert_id: str
    host: str
    type: str
    severity: str
    evidence: Optional[Dict[str, Any]] = {}

class CommandModel(BaseModel):
    id: str
    host: str
    action: str
    args: Optional[Dict[str, Any]] = {}
    signed: Optional[str] = None
    delivered: Optional[bool] = False

class ReportModel(BaseModel):
    host: str
    cmd_id: str
    result: Dict[str, Any]
