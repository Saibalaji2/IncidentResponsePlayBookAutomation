from __future__ import annotations

from pydantic import BaseModel, Field


class Settings(BaseModel):
    # Email control
    email_enabled: bool = True
    email_threshold: int = Field(80, ge=0, le=100)
    cooldown_seconds: int = Field(600, ge=0, le=86400)

    # Noise control
    approval_threshold: int = Field(60, ge=0, le=100)
    auto_triage_below: int = Field(35, ge=0, le=100)

    # ML control (Phase 5)
    ml_enabled: bool = False
    # Auto-suppress if TP probability is below this threshold (e.g., 0.20)
    ml_auto_suppress_below_tp: float = Field(0.20, ge=0.0, le=1.0)


class SuppressionRules(BaseModel):
    allow_process_paths: list[str] = []
    allow_parent_paths: list[str] = []
    allow_users: list[str] = []
    ignore_ips: list[str] = []
    ignore_alert_types: list[str] = []
