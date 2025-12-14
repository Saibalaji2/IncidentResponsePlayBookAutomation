from __future__ import annotations

from typing import Any, Dict, Tuple

SEV_ORDER = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def normalize_severity(sev: str) -> str:
    s = (sev or "medium").strip().lower()
    return s if s in SEV_ORDER else "medium"


def score_alert(alert_type: str, severity: str, evidence: Dict[str, Any]) -> Tuple[int, float]:
    """
    Deterministic scoring to reduce false positives.
    Phase 2: basic correlation-aware heuristics (no ML yet).
    Returns (score 0..100, confidence 0..1)
    """
    sev = normalize_severity(severity)
    base = {"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 90}[sev]

    ev = evidence or {}
    image = str(ev.get("image") or ev.get("process_path") or "").lower()
    cmd = str(ev.get("command_line") or "").lower()
    parent = str(ev.get("parent_image") or "").lower()
    user = str(ev.get("user") or ev.get("username") or "").lower()

    score = base

    # Stronger signals
    suspicious_path_tokens = ["\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\"]
    lolbins = ["powershell", "cmd.exe", "rundll32", "regsvr32", "mshta", "wscript", "cscript", "bitsadmin", "certutil"]

    if any(t in image for t in suspicious_path_tokens):
        score += 15

    if any(t in cmd for t in lolbins):
        score += 15

    # Office -> script is high risk
    if parent.endswith("\\winword.exe") or parent.endswith("\\excel.exe"):
        if any(x in cmd for x in ["powershell", "cmd.exe", "mshta", "wscript", "cscript"]):
            score += 20

    # brute force: score grows with count
    if alert_type == "brute_force":
        failures = int(ev.get("failures", 0) or 0)
        if failures >= 10:
            score += 10
        if failures >= 25:
            score += 10
        # extra if success-after-fail correlation exists
        if ev.get("success_after_fail") is True:
            score += 15

    # yara match is high confidence
    if alert_type == "yara_match":
        score = max(score, 85)

    score = max(0, min(100, score))

    # Confidence heuristic
    confidence = 0.50
    if score >= 85:
        confidence = 0.80
    elif score >= 70:
        confidence = 0.65
    elif score <= 30:
        confidence = 0.35

    # mild confidence bump if user is SYSTEM
    if user == "system":
        confidence = min(0.9, confidence + 0.05)

    return score, confidence
