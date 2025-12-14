# agent/utils/dedupe.py
"""
Persistent dedupe store.

This prevents sending the same *pattern* repeatedly (reduces false positives / spam).

Implementation:
- Stores signature -> expiry epoch seconds in agent/data/seen_alerts.json
- cleanup() runs on each read to remove expired entries
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict

SEEN_PATH = Path(__file__).parent.parent / "data" / "seen_alerts.json"
SEEN_PATH.parent.mkdir(parents=True, exist_ok=True)

DEFAULT_TTL = 60 * 60  # 1 hour

def _load() -> Dict[str, float]:
    try:
        raw = SEEN_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
        if isinstance(data, dict):
            out: Dict[str, float] = {}
            for k, v in data.items():
                try:
                    out[str(k)] = float(v)
                except Exception:
                    continue
            return out
    except Exception:
        pass
    return {}

def _save(d: Dict[str, float]) -> None:
    try:
        SEEN_PATH.write_text(json.dumps(d, indent=2, sort_keys=True), encoding="utf-8")
    except Exception:
        pass

def cleanup(d: Dict[str, float]) -> Dict[str, float]:
    now = time.time()
    expired = [k for k, exp in d.items() if exp <= now]
    for k in expired:
        d.pop(k, None)
    return d

def is_seen(sig: str) -> bool:
    d = _load()
    cleanup(d)
    return sig in d

def mark_seen(sig: str, ttl: int = DEFAULT_TTL) -> None:
    d = _load()
    cleanup(d)
    d[str(sig)] = float(time.time() + int(ttl))
    _save(d)
