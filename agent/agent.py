"""
SOAR Endpoint Agent (Windows)

- Reads Sysmon/Security events (SysmonReader if available, otherwise EventReader fallback)
- Runs detectors -> alerts
- Deduplicates alerts (seen_cache OR dedupe fallback)
- Sends alerts to backend (/alerts)
- Polls backend for commands (/commands?host=...) and executes PS1 playbooks
- Reports playbook results back to backend (/commands/<id>/report)
- Optionally streams logs to UI bridge (/logs) if configured

Written to be BACKWARD-COMPATIBLE with multiple versions of your project and avoid:
- SysmonReader(... poll_interval=...) unexpected keyword
- ProcessMonitorDetector(...) takes no arguments
- is_seen(... ttl_seconds=...) unexpected keyword
- Missing python playbook modules (we execute PS1 playbooks instead)
"""

from __future__ import annotations

import json
import logging
import os
import platform
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import inspect
except Exception:  # pragma: no cover
    inspect = None  # type: ignore


# -----------------------------
# Config
# -----------------------------

@dataclass
class AgentConfig:
    backend_url: str = "http://127.0.0.1:8000"
    api_key: str = ""
    host: str = "TESTHOST"

    detection_poll_seconds: float = 5.0
    commands_poll_seconds: float = 2.0

    dedupe_enabled: bool = True
    dedupe_ttl_seconds: int = 300

    ui_log_url: Optional[str] = None
    detectors: Dict[str, Any] = None  # type: ignore
    playbook_dir: Optional[str] = None

    @staticmethod
    def from_file(path: Path) -> "AgentConfig":
        cfg = AgentConfig()
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                raw = {}
        else:
            raw = {}

        cfg.backend_url = str(
            os.environ.get("SOAR_BACKEND_URL")
            or raw.get("server_url")
            or raw.get("backend_url")
            or cfg.backend_url
        ).rstrip("/")

        cfg.api_key = str(os.environ.get("SOAR_API_KEY") or raw.get("api_key") or cfg.api_key)

        cfg.host = str(
            os.environ.get("SOAR_HOST")
            or raw.get("host_name")
            or raw.get("host")
            or platform.node()
            or cfg.host
        )

        cfg.detection_poll_seconds = float(
            raw.get("poll_interval_seconds", raw.get("poll_interval", cfg.detection_poll_seconds))
        )
        cfg.commands_poll_seconds = float(raw.get("commands_poll_seconds", cfg.commands_poll_seconds))

        dedupe_raw = raw.get("dedupe", {}) if isinstance(raw.get("dedupe", {}), dict) else {}
        cfg.dedupe_enabled = bool(dedupe_raw.get("enabled", True))
        cfg.dedupe_ttl_seconds = int(dedupe_raw.get("ttl_seconds", dedupe_raw.get("ttl", cfg.dedupe_ttl_seconds)))

        cfg.ui_log_url = os.environ.get("SOAR_UI_LOG_URL") or raw.get("ui_log_url") or raw.get("ui_log_endpoint")

        cfg.detectors = raw.get("detectors", {}) if isinstance(raw.get("detectors", {}), dict) else {}
        cfg.playbook_dir = raw.get("playbook_dir")
        return cfg


# -----------------------------
# Logging
# -----------------------------

def setup_logging(level: str = "INFO") -> None:
    lvl = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )


class _SafeHTTPLogHandler(logging.Handler):
    """Optional log streamer to UI bridge. Never breaks agent if it fails."""

    def __init__(self, url: str, api_key: str = "", timeout: float = 2.0) -> None:
        super().__init__()
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        try:
            import requests  # type: ignore
            self._requests = requests
        except Exception:
            self._requests = None

    def emit(self, record: logging.LogRecord) -> None:
        if not self._requests:
            return
        try:
            msg = self.format(record)
            payload = {"ts": time.time(), "level": record.levelname, "message": msg, "logger": record.name}
            headers = {"Content-Type": "application/json"}
            if self.api_key:
                headers["x-api-key"] = self.api_key
            self._requests.post(self.url, json=payload, headers=headers, timeout=self.timeout)
        except Exception:
            return


# -----------------------------
# Compatibility helpers
# -----------------------------

def _call_compat(fn, *args, **kwargs):
    """Call a function while gracefully ignoring unexpected kwargs."""
    if inspect is None:
        return fn(*args, **kwargs)
    try:
        sig = inspect.signature(fn)
        filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
        return fn(*args, **filtered)
    except Exception:
        return fn(*args, **kwargs)


def _construct_reader(cfg: AgentConfig):
    """Build SysmonReader if available, otherwise EventReader fallback."""
    try:
        from agent.utils.sysmon_reader import SysmonReader  # type: ignore

        kwargs = {
            "poll_interval": cfg.detection_poll_seconds,
            "poll_interval_seconds": cfg.detection_poll_seconds,
            "poll": cfg.detection_poll_seconds,
        }
        reader = _call_compat(SysmonReader, **kwargs)
        logging.info("Using SysmonReader (%s)", getattr(reader, "__class__", type(reader)).__name__)
        return reader
    except Exception as e:
        logging.debug("SysmonReader not available or init failed: %s", e)

    try:
        from agent.utils.event_reader import EventReader  # type: ignore

        kwargs = {
            "poll_interval": cfg.detection_poll_seconds,
            "poll_interval_seconds": cfg.detection_poll_seconds,
            "poll": cfg.detection_poll_seconds,
        }
        reader = _call_compat(EventReader, **kwargs)
        logging.info("Using EventReader (%s)", getattr(reader, "__class__", type(reader)).__name__)
        return reader
    except Exception as e:
        logging.error("No event reader available. (%s)", e)
        raise


def _get_dedupe_functions():
    """Return (is_seen, mark_seen) from seen_cache OR dedupe."""
    try:
        from agent.utils.seen_cache import is_seen, mark_seen  # type: ignore
        return is_seen, mark_seen
    except Exception:
        pass

    try:
        from agent.utils.dedupe import is_seen, mark_seen  # type: ignore
        return is_seen, mark_seen
    except Exception as e:
        logging.warning("No dedupe module found. Dedupe disabled. (%s)", e)

        def _false(*_a, **_k):  # type: ignore
            return False

        def _noop(*_a, **_k):  # type: ignore
            return None

        return _false, _noop


# -----------------------------
# Detectors loading
# -----------------------------

def _init_detectors(cfg: AgentConfig):
    dets = []

    try:
        from agent.detectors.brute_force import BruteForceDetector  # type: ignore
        dets.append(BruteForceDetector())
    except Exception as e:
        logging.warning("BruteForceDetector not loaded: %s", e)

    try:
        from agent.detectors.process_monitor import ProcessMonitorDetector  # type: ignore
        proc_cfg = cfg.detectors.get("process_monitor", {}) if cfg.detectors else {}
        suspicious_parents = proc_cfg.get("suspicious_parents", [])
        allowlist_names = proc_cfg.get("allowlist_process_names", [])
        try:
            dets.append(ProcessMonitorDetector(
                suspicious_parents=suspicious_parents,
                allowlist_process_names=allowlist_names
            ))
        except TypeError:
            dets.append(ProcessMonitorDetector())
    except Exception as e:
        logging.warning("ProcessMonitorDetector not loaded: %s", e)

    try:
        from agent.detectors.malware_watch import MalwareWatchDetector  # type: ignore
        mal_cfg = cfg.detectors.get("malware_watch", {}) if cfg.detectors else {}
        try:
            dets.append(MalwareWatchDetector(yara_rules_dir=mal_cfg.get("yara_rules_dir")))
        except TypeError:
            dets.append(MalwareWatchDetector())
    except Exception as e:
        logging.warning("MalwareWatchDetector not loaded: %s", e)

    try:
        from agent.detectors.process_memory import ProcessMemoryDetector  # type: ignore
        mem_cfg = cfg.detectors.get("process_memory", {}) if cfg.detectors else {}
        try:
            dets.append(ProcessMemoryDetector(threshold_mb=int(mem_cfg.get("threshold_mb", 200))))
        except TypeError:
            dets.append(ProcessMemoryDetector())
    except Exception as e:
        logging.warning("ProcessMemoryDetector not loaded: %s", e)

    logging.info("Detectors loaded: %s", [d.__class__.__name__ for d in dets])
    return dets


# -----------------------------
# Playbooks (PS1 only)
# -----------------------------

def _playbook_path(cfg: AgentConfig, name: str) -> Path:
    if cfg.playbook_dir:
        base = Path(cfg.playbook_dir)
    else:
        base = Path(__file__).resolve().parent / "playbooks"
    return base / name


def _run_powershell(ps1: Path, args: List[str]) -> Tuple[bool, str]:
    if not ps1.exists():
        return False, f"playbook not found: {ps1}"
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1), *args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        out = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        return (p.returncode == 0), out.strip()
    except Exception as e:
        return False, f"playbook execution error: {e}"


def execute_playbook(cfg: AgentConfig, action: str, args: Dict[str, Any]) -> Dict[str, Any]:
    action = (action or "").lower()
    mapping = {
        "isolate": "isolate.ps1",
        "isolate_host": "isolate.ps1",
        "dump_memory": "dump_memory.ps1",
        "memory_dump": "dump_memory.ps1",
    }
    if action not in mapping:
        return {"ok": False, "error": f"unknown action '{action}'", "action": action, "args": args}

    ps1 = _playbook_path(cfg, mapping[action])
    ps_args: List[str] = []
    ok, output = _run_powershell(ps1, ps_args)
    return {"ok": ok, "action": action, "playbook": str(ps1), "output": output, "args": args}


# -----------------------------
# Backend Client
# -----------------------------

def _make_client(cfg: AgentConfig):
    from agent.utils.http_client import HttpClient  # type: ignore
    return HttpClient(cfg.backend_url, api_key=cfg.api_key)


def _normalize_alert_payload(cfg: AgentConfig, alert: Dict[str, Any]) -> Dict[str, Any]:
    payload = dict(alert)

    if "alert_id" not in payload and "id" in payload:
        payload["alert_id"] = payload["id"]

    if "type" not in payload and "alert_type" in payload:
        payload["type"] = payload["alert_type"]

    if "alert_type" not in payload and "type" in payload:
        payload["alert_type"] = payload["type"]

    payload.setdefault("host", cfg.host)
    payload.setdefault("source", "sysmon")
    payload.setdefault("created_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    payload.setdefault("alert_id", f"agent_{int(time.time())}")
    payload.setdefault("type", payload.get("alert_type", "unknown"))
    payload.setdefault("severity", payload.get("severity", "low"))
    payload.setdefault("description", payload.get("description", payload.get("title", "alert")))
    payload.setdefault("evidence", payload.get("evidence", {}))
    payload.setdefault("score", payload.get("score", 50))
    payload.setdefault("confidence", payload.get("confidence", 0.5))
    return payload


# -----------------------------
# Core loops
# -----------------------------

def detection_loop(cfg: AgentConfig, reader, detectors, client) -> None:
    is_seen, mark_seen = _get_dedupe_functions()
    logging.info("Detection loop started (poll=%.2fs)", cfg.detection_poll_seconds)

    while True:
        try:
            events = reader.read_events() if hasattr(reader, "read_events") else reader.read()
            for ev in events:
                all_alerts: List[Dict[str, Any]] = []

                for det in detectors:
                    try:
                        res = det.detect(ev) if hasattr(det, "detect") else []
                        if res:
                            all_alerts.extend(res)
                    except Exception as de:
                        logging.exception("Detector %s failed: %s", det.__class__.__name__, de)

                if not all_alerts:
                    continue

                for alert in all_alerts:
                    if not isinstance(alert, dict):
                        continue

                    # signature for dedupe (keep simple + stable)
                    evd = alert.get("evidence") if isinstance(alert.get("evidence"), dict) else {}
                    signature = "|".join([
                        str(cfg.host),
                        str(alert.get("type", alert.get("alert_type", ""))),
                        str(evd.get("image", "")),
                        str(evd.get("filename", "")),
                        str(alert.get("description", ""))[:80],
                    ])

                    if cfg.dedupe_enabled:
                        # IMPORTANT: positional call (avoids keyword mismatch across versions)
                        try:
                            if is_seen(signature, cfg.dedupe_ttl_seconds):
                                continue
                        except TypeError:
                            if is_seen(signature):
                                continue

                    payload = _normalize_alert_payload(cfg, alert)
                    try:
                        resp = client.send_alert(payload)
                        logging.info("ALERT sent id=%s type=%s resp=%s",
                                     payload.get("alert_id"),
                                     payload.get("type"),
                                     getattr(resp, "get", lambda *_: "ok")("status", "received"))
                    except Exception as se:
                        logging.exception("send_alert failed: %s", se)
                        continue

                    if cfg.dedupe_enabled:
                        try:
                            mark_seen(signature)
                        except Exception:
                            pass

        except Exception:
            logging.exception("Reader failed. Retrying...")
            time.sleep(max(1.0, cfg.detection_poll_seconds))


def commands_loop(cfg: AgentConfig, client) -> None:
    logging.info("Commands loop started (poll=%.2fs)", cfg.commands_poll_seconds)

    while True:
        try:
            cmds = client.poll_commands(cfg.host)
            items = cmds.get("items", []) if isinstance(cmds, dict) else (cmds or [])
            if not items:
                time.sleep(cfg.commands_poll_seconds)
                continue

            for cmd in items:
                try:
                    command_id = cmd.get("id") or cmd.get("command_id")
                    action = cmd.get("action")
                    args = cmd.get("args") or {}
                    if not command_id or not action:
                        continue

                    logging.info("CMD received id=%s action=%s", command_id, action)
                    result = execute_playbook(cfg, action, args)

                    report = {
                        "host": cfg.host,
                        "action": action,
                        "ok": bool(result.get("ok")),
                        "result": result,
                        "reported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    try:
                        client.report_command(command_id, report)
                        logging.info("CMD reported id=%s ok=%s", command_id, report["ok"])
                    except Exception:
                        logging.exception("report_command failed")
                except Exception:
                    logging.exception("Error handling command")
        except Exception:
            logging.exception("poll_commands failed")

        time.sleep(cfg.commands_poll_seconds)


# -----------------------------
# Main
# -----------------------------

def main() -> int:
    base = Path(__file__).resolve().parent
    cfg_path = base / "config.json"
    cfg = AgentConfig.from_file(cfg_path)

    setup_logging(os.environ.get("SOAR_LOG_LEVEL", "INFO"))
    logging.info("Agent starting host=%s backend=%s", cfg.host, cfg.backend_url)

    if cfg.ui_log_url:
        try:
            h = _SafeHTTPLogHandler(cfg.ui_log_url, api_key=cfg.api_key)
            h.setLevel(logging.INFO)
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            logging.getLogger().addHandler(h)
            logging.info("UI log streaming enabled -> %s", cfg.ui_log_url)
        except Exception as e:
            logging.warning("UI log streaming init failed: %s", e)

    reader = _construct_reader(cfg)
    detectors = _init_detectors(cfg)
    client = _make_client(cfg)

    t1 = threading.Thread(target=detection_loop, name="detection_loop", args=(cfg, reader, detectors, client), daemon=True)
    t2 = threading.Thread(target=commands_loop, name="commands_loop", args=(cfg, client), daemon=True)
    t1.start()
    t2.start()

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        logging.info("Agent stopping (Ctrl+C)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
