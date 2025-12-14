# server/core/datastore.py
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


DEFAULT_SETTINGS: Dict[str, Any] = {
    "email_enabled": True,
    "email_threshold": 80,
    "cooldown_seconds": 600,
    "approval_threshold": 60,
    "auto_triage_below": 35,
    "ml_enabled": False,
    "ml_threshold": 0.70,
    "baseline_enabled": True,
    "baseline_threshold": 10,
    "baseline_window_seconds": 3600,
}

DEFAULT_STORE: Dict[str, Any] = {
    "alerts": [],
    "commands": [],
    "cases": {},
    "tokens_used": [],
    "suppression_rules": [],
    "settings": DEFAULT_SETTINGS.copy(),
    "baseline": {
        "enabled": True,
        "threshold": DEFAULT_SETTINGS["baseline_threshold"],
        "window_seconds": DEFAULT_SETTINGS["baseline_window_seconds"],
        "stats": {},
    },
}


@dataclass
class DataStore:
    path: Path
    # IMPORTANT: use RLock (re-entrant) to avoid deadlocks when methods call other methods.
    _lock: threading.RLock = field(default_factory=threading.RLock)
    _data: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._data = self._load_or_create()
        self._migrate_shapes_if_needed()
        self._save()

    def _load_or_create(self) -> Dict[str, Any]:
        if not self.path.exists():
            self.path.write_text(json.dumps(DEFAULT_STORE, indent=2), encoding="utf-8")
            return json.loads(json.dumps(DEFAULT_STORE))

        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return json.loads(json.dumps(DEFAULT_STORE))

            merged = json.loads(json.dumps(DEFAULT_STORE))
            merged.update(raw)

            # merge settings safely
            s = DEFAULT_SETTINGS.copy()
            if isinstance(raw.get("settings"), dict):
                s.update(raw["settings"])
            merged["settings"] = s

            # merge baseline safely
            b = merged.get("baseline", {})
            if not isinstance(b, dict):
                b = json.loads(json.dumps(DEFAULT_STORE["baseline"]))
            if "stats" not in b or not isinstance(b["stats"], dict):
                b["stats"] = {}
            merged["baseline"] = b

            return merged
        except Exception:
            return json.loads(json.dumps(DEFAULT_STORE))

    def _save(self) -> None:
        # write atomically-ish: write direct is ok for your use; keep it simple
        self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")

    def _migrate_shapes_if_needed(self) -> None:
        """
        Fixes the crash you saw: dict has no attribute append
        Converts old dict-based storage into list-based storage.
        """
        if isinstance(self._data.get("alerts"), dict):
            self._data["alerts"] = list(self._data["alerts"].values())
        if not isinstance(self._data.get("alerts"), list):
            self._data["alerts"] = []

        if isinstance(self._data.get("commands"), dict):
            self._data["commands"] = list(self._data["commands"].values())
        if not isinstance(self._data.get("commands"), list):
            self._data["commands"] = []

        if not isinstance(self._data.get("cases"), dict):
            self._data["cases"] = {}

        if not isinstance(self._data.get("tokens_used"), list):
            self._data["tokens_used"] = []

        if not isinstance(self._data.get("suppression_rules"), list):
            self._data["suppression_rules"] = []

        # settings merge
        if not isinstance(self._data.get("settings"), dict):
            self._data["settings"] = DEFAULT_SETTINGS.copy()
        else:
            s = DEFAULT_SETTINGS.copy()
            s.update(self._data["settings"])
            self._data["settings"] = s

        # baseline merge
        if not isinstance(self._data.get("baseline"), dict):
            self._data["baseline"] = json.loads(json.dumps(DEFAULT_STORE["baseline"]))
        else:
            b = self._data["baseline"]
            if "stats" not in b or not isinstance(b["stats"], dict):
                b["stats"] = {}
            b.setdefault("enabled", bool(self._data["settings"].get("baseline_enabled", True)))
            b.setdefault("threshold", int(self._data["settings"].get("baseline_threshold", 10)))
            b.setdefault("window_seconds", int(self._data["settings"].get("baseline_window_seconds", 3600)))
            self._data["baseline"] = b

    # ---------------- Alerts ----------------

    def add_alert(self, alert: Dict[str, Any]) -> None:
        with self._lock:
            self._migrate_shapes_if_needed()
            self._data["alerts"].append(alert)
            self._save()

    def get_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            for a in self._data["alerts"]:
                if a.get("id") == alert_id or a.get("alert_id") == alert_id:
                    return a
            return None

    def update_alert(self, alert_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            for i, a in enumerate(self._data["alerts"]):
                if a.get("id") == alert_id or a.get("alert_id") == alert_id:
                    a.update(updates)
                    a["updated_at"] = utc_now_iso()
                    self._data["alerts"][i] = a
                    self._save()
                    return a
            return None

    def list_alerts(self, limit: int = 200, offset: int = 0,
                    host: Optional[str] = None, status: Optional[str] = None) -> Tuple[int, List[Dict[str, Any]]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            alerts = list(self._data["alerts"])
            alerts.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            if host:
                alerts = [a for a in alerts if a.get("host") == host]
            if status:
                alerts = [a for a in alerts if a.get("status") == status]
            total = len(alerts)
            return total, alerts[offset: offset + limit]

    # ---------------- Commands ----------------

    def add_command(self, cmd: Dict[str, Any]) -> None:
        with self._lock:
            self._migrate_shapes_if_needed()
            self._data["commands"].append(cmd)
            self._save()

    def list_commands(self, limit: int = 200, offset: int = 0, host: Optional[str] = None) -> Tuple[int, List[Dict[str, Any]]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            cmds = list(self._data["commands"])
            cmds.sort(key=lambda x: x.get("created_at", ""), reverse=True)
            if host:
                cmds = [c for c in cmds if c.get("host") == host]
            total = len(cmds)
            return total, cmds[offset: offset + limit]

    def get_pending_commands_for_host(self, host: str) -> List[Dict[str, Any]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            out: List[Dict[str, Any]] = []
            for c in self._data["commands"]:
                if c.get("host") == host and c.get("status") in (None, "pending"):
                    c["status"] = "delivered"
                    c["delivered_at"] = utc_now_iso()
                    out.append(c)
            self._save()
            return out

    def report_command(self, cmd_id: str, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            for i, c in enumerate(self._data["commands"]):
                if c.get("id") == cmd_id:
                    c["status"] = "executed"
                    c["executed_at"] = utc_now_iso()
                    c["result"] = result
                    self._data["commands"][i] = c
                    self._save()
                    return c
            return None

    # ---------------- Settings ----------------

    def get_settings(self) -> Dict[str, Any]:
        with self._lock:
            self._migrate_shapes_if_needed()
            return dict(self._data["settings"])

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._migrate_shapes_if_needed()
            s = DEFAULT_SETTINGS.copy()
            s.update(self._data["settings"])
            s.update(updates or {})
            self._data["settings"] = s

            # keep baseline config synced
            b = self._data["baseline"]
            b["enabled"] = bool(s.get("baseline_enabled", True))
            b["threshold"] = int(s.get("baseline_threshold", 10))
            b["window_seconds"] = int(s.get("baseline_window_seconds", 3600))
            b.setdefault("stats", {})
            self._data["baseline"] = b

            self._save()
            return dict(s)

    # ---------------- Suppression rules ----------------

    def add_suppression_rule(self, mode: str, value: str, reason: str = "") -> Dict[str, Any]:
        with self._lock:
            self._migrate_shapes_if_needed()
            rule = {"mode": mode, "value": value, "reason": reason, "created_at": utc_now_iso()}
            self._data["suppression_rules"].append(rule)
            self._save()
            return rule

    def get_suppression_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._migrate_shapes_if_needed()
            return list(self._data["suppression_rules"])

    # ---------------- Token replay protection ----------------

    def token_used(self, nonce: str) -> bool:
        with self._lock:
            self._migrate_shapes_if_needed()
            return nonce in self._data["tokens_used"]

    def mark_token_used(self, nonce: str) -> None:
        with self._lock:
            self._migrate_shapes_if_needed()
            self._data["tokens_used"].append(nonce)
            self._save()

    # ---------------- Baseline ----------------

    def baseline_reset(self) -> None:
        with self._lock:
            self._migrate_shapes_if_needed()
            self._data["baseline"]["stats"] = {}
            self._save()

    def baseline_update_and_get_count(self, correlation_key: str) -> int:
        with self._lock:
            self._migrate_shapes_if_needed()
            now = utc_now_iso()
            stats = self._data["baseline"]["stats"]
            ent = stats.get(correlation_key)
            if not ent:
                ent = {"count": 1, "first_seen": now, "last_seen": now}
            else:
                ent["count"] = int(ent.get("count", 0)) + 1
                ent["last_seen"] = now
            stats[correlation_key] = ent
            self._data["baseline"]["stats"] = stats
            self._save()
            return int(ent["count"])

    def baseline_status(self, top_n: int = 10) -> Dict[str, Any]:
        # IMPORTANT: NO nested locking here; read settings directly while holding one lock.
        with self._lock:
            self._migrate_shapes_if_needed()
            s = dict(self._data["settings"])
            b = self._data["baseline"]
            stats = b.get("stats", {})
            items = [{"correlation_key": k,
                      "count": int(v.get("count", 0)),
                      "last_seen": v.get("last_seen"),
                      "first_seen": v.get("first_seen")}
                     for k, v in stats.items()]
            items.sort(key=lambda x: x["count"], reverse=True)
            return {
                "enabled": bool(s.get("baseline_enabled", True)),
                "threshold": int(s.get("baseline_threshold", 10)),
                "window_seconds": int(s.get("baseline_window_seconds", 3600)),
                "top": items[:top_n],
            }
