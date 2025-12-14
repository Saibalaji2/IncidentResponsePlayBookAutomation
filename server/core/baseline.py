# server/core/baseline.py
"""
Baseline / prevalence suppression logic.

If an alert pattern repeats frequently in a short time window, it's probably noise.
After N repeats in W seconds, auto-suppress to reduce false positives.
"""
from __future__ import annotations

from typing import Dict, Any, Tuple

from server.core.datastore import DataStore


def baseline_decision(store: DataStore, alert: Dict[str, Any]) -> Tuple[bool, str, int]:
    """
    Returns (should_suppress, reason, count_in_window)

    Uses settings:
      - baseline_enabled
      - baseline_threshold
      - baseline_window_seconds
    """
    settings = store.settings()
    if not settings.get("baseline_enabled", True):
        return False, "", 0

    key = (alert or {}).get("correlation_key") or ""
    if not key:
        return False, "", 0

    window = int(settings.get("baseline_window_seconds", 3600))
    threshold = int(settings.get("baseline_threshold", 10))

    count = store.baseline_record_hit(key, window_seconds=window)

    # If analyst explicitly labeled TP, never suppress by baseline
    label = (alert or {}).get("label") or ""
    if str(label).lower() == "true_positive":
        return False, "true_positive_override", count

    if count >= threshold:
        return True, "baseline_common", count

    return False, "", count
