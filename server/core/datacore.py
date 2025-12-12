# server/core/datastore.py
"""
Simple JSON-backed datastore for cases, alerts, commands, and timeline.
Thread-safe with simple lock.
"""

import json
import threading
from pathlib import Path
import os

DATASTORE_PATH = os.getenv("DATASTORE_PATH", str(Path(__file__).parent.parent / "data_store.json"))
_lock = threading.Lock()

# default structure
DEFAULT_STORE = {
    "cases": {},        # case_id -> case dict
    "alerts": {},       # alert_id -> alert dict
    "commands": [],     # list of command dicts
    "tokens_used": []   # list of used token nonces
}

def _load_store():
    p = Path(DATASTORE_PATH)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_STORE, f, indent=2)
    with open(p, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except Exception:
            return DEFAULT_STORE.copy()

def _write_store(store):
    p = Path(DATASTORE_PATH)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(store, f, indent=2)

def save_alert(alert_dict):
    with _lock:
        store = _load_store()
        store["alerts"][alert_dict["alert_id"]] = alert_dict
        _write_store(store)

def create_case(case_id, case_obj):
    with _lock:
        store = _load_store()
        store["cases"][case_id] = case_obj
        _write_store(store)

def append_timeline(case_id, entry):
    with _lock:
        store = _load_store()
        case = store["cases"].get(case_id, {})
        timeline = case.get("timeline", [])
        timeline.append(entry)
        case["timeline"] = timeline
        store["cases"][case_id] = case
        _write_store(store)

def add_command(cmd):
    with _lock:
        store = _load_store()
        store["commands"].append(cmd)
        _write_store(store)

def get_pending_commands_for_host(host):
    """
    Return commands with host==host and delivered==False, and mark them delivered True.
    """
    with _lock:
        store = _load_store()
        pending = []
        for c in store["commands"]:
            if c.get("host") == host and not c.get("delivered", False):
                pending.append(c)
                c["delivered"] = True
        _write_store(store)
        return pending

def mark_token_used(nonce):
    with _lock:
        store = _load_store()
        if "tokens_used" not in store:
            store["tokens_used"] = []
        store["tokens_used"].append(nonce)
        _write_store(store)

def token_used(nonce):
    with _lock:
        store = _load_store()
        return nonce in store.get("tokens_used", [])
