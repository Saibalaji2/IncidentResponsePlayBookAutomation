from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Dict, Optional

log = logging.getLogger("soar.agent.seen_cache")

_LOCK = threading.Lock()
_CACHE: Dict[str, float] = {}

_DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "seen_cache.json"


def _now() -> float:
    return time.time()


def _ensure_parent(p: Path) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)


def _load_from_disk(path: Path) -> None:
    global _CACHE
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            _CACHE = {str(k): float(v) for k, v in data.items()}
    except Exception as e:
        log.warning("seen_cache load failed (%s). ignoring.", e)


def _save_to_disk(path: Path) -> None:
    try:
        _ensure_parent(path)
        path.write_text(json.dumps(_CACHE), encoding="utf-8")
    except Exception as e:
        log.debug("seen_cache save failed (%s). ignoring.", e)


def _get_path(custom_path: Optional[str] = None) -> Path:
    return Path(custom_path) if custom_path else _DEFAULT_PATH


def is_seen(
    signature: str,
    ttl_seconds: Optional[int] = None,
    ttl: Optional[int] = None,
    cache_path: Optional[str] = None,
    **kwargs,
) -> bool:
    """
    Return True if signature was seen within TTL.

    Compatibility:
      - New call: is_seen(sig, ttl_seconds=300)
      - Old call: is_seen(sig, ttl=300) or is_seen(sig, 300)
    """
    # Debug line (helps you confirm correct file is loaded)
    # (kept very light — logs once per call at debug level)
    if kwargs:
        log.debug("is_seen called with extra kwargs=%s (ignored)", kwargs)

    if not signature:
        return False

    # Prefer ttl_seconds; fall back to ttl; default = 300
    if ttl_seconds is None:
        ttl_seconds = ttl if ttl is not None else 300

    path = _get_path(cache_path)

    with _LOCK:
        if not _CACHE:
            _load_from_disk(path)

        last = _CACHE.get(signature)
        if last is None:
            return False

        if ttl_seconds <= 0:
            return True

        return (_now() - last) <= float(ttl_seconds)


def mark_seen(signature: str, cache_path: Optional[str] = None) -> None:
    if not signature:
        return

    path = _get_path(cache_path)

    with _LOCK:
        if not _CACHE:
            _load_from_disk(path)

        _CACHE[signature] = _now()
        _save_to_disk(path)


def purge_expired(ttl_seconds: int = 3600, cache_path: Optional[str] = None) -> int:
    global _CACHE
    path = _get_path(cache_path)

    with _LOCK:
        if not _CACHE:
            _load_from_disk(path)

        if ttl_seconds <= 0:
            return 0

        cutoff = _now() - float(ttl_seconds)
        before = len(_CACHE)
        _CACHE = {k: v for k, v in _CACHE.items() if v >= cutoff}
        removed = before - len(_CACHE)

        _save_to_disk(path)
        return removed


def clear(cache_path: Optional[str] = None) -> None:
    global _CACHE
    path = _get_path(cache_path)

    with _LOCK:
        _CACHE = {}
        try:
            if path.exists():
                path.unlink()
        except Exception:
            pass


# Import-time debug (so you can confirm the right module is being used)
try:
    import inspect

    log.info("seen_cache loaded from: %s", __file__)
    log.info("is_seen signature: %s", inspect.signature(is_seen))
except Exception:
    pass
