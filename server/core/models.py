from __future__ import annotations

from typing import Any, Dict, Optional
from pydantic import BaseModel, Field

from server.core.settings import Settings, SuppressionRules


class AlertIn(BaseModel):
    host: str
    alert_type: str
    severity: str = "medium"
    title: Optional[str] = None
    description: Optional[str] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)
    correlation_key: Optional[str] = None
    source: str = "sysmon"
    event_id: Optional[str] = None


class AlertOut(BaseModel):
    id: str
    case_id: str
    host: str
    alert_type: str
    severity: str
    score: int
    confidence: float
    status: str

    title: str
    description: str
    evidence: Dict[str, Any]

    correlation_key: str
    source: str
    event_id: Optional[str] = None

    created_at: str
    updated_at: Optional[str] = None

    approval_token: Optional[str] = None
    approval_url: Optional[str] = None

    label: Optional[str] = None

    # Phase 5 ML fields (optional)
    ml_tp_probability: Optional[float] = None
    ml_decision: Optional[str] = None  # "auto_suppressed" | "allowed" | None


class AlertListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AlertOut]


class SettingsOut(BaseModel):
    settings: Settings
    suppression: SuppressionRules


class SettingsUpdateIn(BaseModel):
    email_enabled: Optional[bool] = None
    email_threshold: Optional[int] = Field(None, ge=0, le=100)
    cooldown_seconds: Optional[int] = Field(None, ge=0, le=86400)
    approval_threshold: Optional[int] = Field(None, ge=0, le=100)
    auto_triage_below: Optional[int] = Field(None, ge=0, le=100)
    ml_enabled: Optional[bool] = None
    ml_auto_suppress_below_tp: Optional[float] = Field(None, ge=0.0, le=1.0)


class SuppressionUpdateIn(BaseModel):
    allow_process_paths: Optional[list[str]] = None
    allow_parent_paths: Optional[list[str]] = None
    allow_users: Optional[list[str]] = None
    ignore_ips: Optional[list[str]] = None
    ignore_alert_types: Optional[list[str]] = None


class LabelIn(BaseModel):
    label: str = Field(..., description="true_positive|false_positive|benign|duplicate")
    suppress_mode: Optional[str] = None  # process|parent|user|ip|type


class CommandOut(BaseModel):
    id: str
    host: str
    action: str
    args: Dict[str, Any]
    status: str
    created_at: str
    delivered_at: Optional[str] = None
    executed_at: Optional[str] = None
    result: Optional[Dict[str, Any]] = None


class MLStatusOut(BaseModel):
    available: bool
    loaded: bool
    info: Dict[str, Any]


class MLTrainOut(BaseModel):
    ok: bool
    reason: Optional[str] = None
    trained_at: Optional[str] = None
    samples_total: Optional[int] = None
    samples_used: Optional[int] = None
