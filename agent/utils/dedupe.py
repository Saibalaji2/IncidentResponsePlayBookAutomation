# agent/utils/dedupe.py
import json
import time
from pathlib import Path
from typing import Dict

SEEN_PATH = Path(__file__).parent.parent / "data" / "seen_alerts.json"
SEEN_PATH.parent.mkdir(parents=True, exist_ok=True)

# default TTL for seen signatures (seconds)
DEFAULT_TTL = 60 * 60  # 1 hour


def _load() -> Dict[str, float]:
    try:
        raw = SEEN_PATH.read_text(encoding="utf-8")
        d = json.loads(raw)
        # ensure dict vals are floats
        return {k: float(v) for k, v in d.items()}
    except Exception:
        return {}


def _save(d: Dict[str, float]):
    try:
        SEEN_PATH.write_text(json.dumps(d), encoding="utf-8")
    except Exception:
        pass


def cleanup(d: Dict[str, float]):
    now = time.time()
    removed = []
    for k, v in list(d.items()):
        if v <= now:
            d.pop(k, None)
            removed.append(k)
    if removed:
        _save(d)


def is_seen(sig: str) -> bool:
    """
    Return True if signature is recently seen (not expired).
    """
    d = _load()
    cleanup(d)
    return sig in d


def mark_seen(sig: str, ttl: int = DEFAULT_TTL):
    """
    Mark signature as seen for `ttl` seconds.
    """
    d = _load()
    expiry = time.time() + ttl
    d[sig] = expiry
    _save(d)
