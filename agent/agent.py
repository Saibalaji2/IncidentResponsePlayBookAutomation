# agent/agent.py
"""
Main agent loop with robust logging (console + HTTP UI bridge) and verbose debug output.
Drop-in replacement for your existing agent/agent.py. Back up original before replacing.
"""

import time
import json
import os
import threading
import subprocess
import sys
import hashlib
import logging
import logging.handlers
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

# --------------------------------------------------------------------
# Flexible imports so this works in BOTH modes
# --------------------------------------------------------------------
try:
    from agent.utils.http_client import send_alert, poll_commands, post_report
    from agent.utils.event_reader import EventReader
    from agent.detectors.brute_force import BruteForceDetector
    from agent.detectors.process_monitor import ProcessMonitorDetector
    from agent.detectors.malware_watch import MalwareWatchDetector
    from agent.detectors.process_memory import ProcessMemoryDetector
    from agent.utils.dedupe import is_seen, mark_seen
except ImportError:
    CUR_DIR = Path(__file__).parent
    if str(CUR_DIR) not in sys.path:
        sys.path.insert(0, str(CUR_DIR))
    from utils.http_client import send_alert, poll_commands, post_report
    from utils.event_reader import EventReader
    from detectors.brute_force import BruteForceDetector
    from detectors.process_monitor import ProcessMonitorDetector
    from detectors.malware_watch import MalwareWatchDetector
    from detectors.process_memory import ProcessMemoryDetector
    from utils.dedupe import is_seen, mark_seen

# --------------------------------------------------------------------
# Config
# --------------------------------------------------------------------
BASE_DIR = Path(__file__).parent
CONFIG_PATH = BASE_DIR / "config.json"

if not CONFIG_PATH.exists():
    raise FileNotFoundError(f"Missing config.json at {CONFIG_PATH}")

with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    CONFIG = json.load(f)

SERVER_URL = CONFIG.get("server_url", "http://localhost:8000")
HOSTNAME = CONFIG.get("host_name", "TESTHOST")
POLL_INTERVAL = CONFIG.get("poll_interval_seconds", 5)
EVENTS_FALLBACK = CONFIG.get("events_fallback_path", str(BASE_DIR / "events" / "sample_events.json"))
UI_LOG_URL = CONFIG.get("ui_log_url", "http://127.0.0.1:9000/logs")  # where to post handler logs

# detectors config
brute_cfg = CONFIG.get("detection", {}).get("bruteforce", {})
process_cfg = CONFIG.get("detection", {}).get("process_monitor", {})
mem_cfg = CONFIG.get("detection", {}).get("process_memory", {})

brute_detector = BruteForceDetector(window_seconds=brute_cfg.get("window_seconds", 300),
                                    threshold=brute_cfg.get("threshold", 10))
process_detector = ProcessMonitorDetector(suspicious_parents=process_cfg.get("suspicious_parents", []))
malware_detector = MalwareWatchDetector()
process_memory_detector = ProcessMemoryDetector(threshold_mb=mem_cfg.get("threshold_mb", 200))

event_reader = EventReader(fallback_path=EVENTS_FALLBACK)

# --------------------------------------------------------------------
# Logging setup (console + HTTP -> UI bridge)
# --------------------------------------------------------------------
logger = logging.getLogger("agent")
logger.setLevel(logging.DEBUG)

# console handler
ch = logging.StreamHandler(sys.stdout)
ch.setLevel(logging.DEBUG)
fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
ch.setFormatter(fmt)
logger.addHandler(ch)

# HTTP log handler that posts JSON to the UI bridge endpoint
class RetryHTTPHandler(logging.handlers.HTTPHandler):
    def __init__(self, host, url, method="POST", timeout=3):
        super().__init__(host, url, method=method)
        self.timeout = timeout

    def mapLogRecord(self, record):
        # Build JSON payload: include message, level, logger, time and extra if present
        payload = {
            "time": datetime.utcnow().isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "line": getattr(record, "lineno", None),
        }
        # include any record.args or extra fields if dict
        if isinstance(record.args, dict):
            payload["extra"] = record.args
        return payload

    def emit(self, record):
        import requests
        data = self.mapLogRecord(record)
        headers = {"Content-Type": "application/json"}
        # try with small retry loop
        for attempt in range(1, 4):
            try:
                requests.post(f"http://{self.host}{self.url}", json=data, timeout=self.timeout, headers=headers)
                return
            except Exception as e:
                # on failure, sleep briefly and retry; but avoid spamming
                try:
                    msg = f"HTTPLogHandler attempt {attempt} failed: {e}"
                    # write to console handler to make sure we see it locally
                    sys.stdout.write(msg + "\n")
                except Exception:
                    pass
                time.sleep(0.3 * attempt)
        # give up silently after 3 attempts

# parse host+path from UI_LOG_URL (expected http://host:port/path)
try:
    from urllib.parse import urlparse
    p = urlparse(UI_LOG_URL)
    http_host = p.netloc
    http_path = p.path
    http_handler = RetryHTTPHandler(http_host, http_path)
    http_handler.setLevel(logging.INFO)
    http_handler.setFormatter(fmt)
    logger.addHandler(http_handler)
    logger.info("HTTPLogHandler attached -> %s", UI_LOG_URL)
except Exception as e:
    logger.exception("Failed to attach HTTPLogHandler: %s", e)

# --------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------
def event_signature(ev: dict) -> str:
    for k in ("record_id", "EventRecordID", "RecordId", "EventRecordId"):
        if ev.get(k):
            return str(ev.get(k))
    keys = ["event_id", "timecreated", "id", "xml", "message"]
    m = hashlib.sha1()
    try:
        minimal = {k: ev.get(k) for k in keys if ev.get(k) is not None}
        m.update(json.dumps(minimal, sort_keys=True, default=str).encode("utf-8"))
        return m.hexdigest()
    except Exception:
        return hashlib.sha1(json.dumps(ev, sort_keys=True, default=str).encode("utf-8")).hexdigest()

# small helper to dump safe preview of dict
def preview_dict(d: dict, max_chars: int = 200) -> dict:
    out = {}
    for k, v in d.items():
        s = repr(v)
        out[k] = (s[:max_chars] + "...") if len(s) > max_chars else s
    return out

# --------------------------------------------------------------------
# Detection loop (verbose logging)
# --------------------------------------------------------------------
def detection_loop():
    logger.info("starting detection loop")
    last_heartbeat = time.time()
    while True:
        try:
            events = event_reader.read_new_events()
            if not events:
                # heartbeat log every 30s so UI shows agent alive
                if time.time() - last_heartbeat > 30:
                    logger.info("heartbeat: no new events (agent alive on %s)", HOSTNAME)
                    last_heartbeat = time.time()
                time.sleep(0.5)
                continue

            for ev in events:
                ev_id = ev.get("event_id") or ev.get("Id") or ev.get("id") or ev.get("EventID", "?")
                src = ev.get("source") or ev.get("source_name") or "?"
                t = ev.get("timecreated") or ev.get("TimeCreated") or "?"
                logger.info("EVENT id=%s source=%s time=%s", ev_id, src, t)
                # small key preview
                try:
                    keys_preview = preview_dict({k: ev.get(k) for k in list(ev.keys())[:8]})
                    logger.debug("event keys preview: %s", keys_preview)
                except Exception:
                    logger.debug("event preview failed")

                alerts: List[Dict[str, Any]] = []

                # brute force
                try:
                    a = brute_detector.process_event(ev) or []
                    logger.debug("brute_detector returned %d alerts", len(a))
                    alerts.extend(a)
                except Exception as e:
                    logger.exception("brute_detector exception: %s", e)

                # process monitor
                try:
                    a = process_detector.process_event(ev) or []
                    logger.debug("process_detector returned %d alerts", len(a))
                    alerts.extend(a)
                except Exception as e:
                    logger.exception("process_detector exception: %s", e)

                # malware watch
                try:
                    a = malware_detector.process_event(ev) or []
                    logger.debug("malware_detector returned %d alerts", len(a))
                    alerts.extend(a)
                except Exception as e:
                    logger.exception("malware_detector exception: %s", e)

                # process memory detector (separate)
                try:
                    a = process_memory_detector.process_event(ev) or []
                    logger.debug("process_memory_detector returned %d alerts", len(a))
                    alerts.extend(a)
                except Exception as e:
                    logger.exception("process_memory_detector exception: %s", e)

                if not alerts:
                    logger.debug("no alerts generated for this event")
                    continue

                for alert in alerts:
                    try:
                        if not isinstance(alert, dict):
                            logger.warning("detector produced non-dict alert -> skip: %r", alert)
                            continue

                        alert['host'] = HOSTNAME
                        alert.setdefault('evidence', {})
                        alert['evidence'].setdefault('detected_at', datetime.utcnow().isoformat() + 'Z')

                        ev_sig = event_signature(ev)
                        sig = f"{ev_sig}:{alert.get('type')}"
                        logger.debug("alert sig='%s' alert_id='%s' type='%s'", sig, alert.get('alert_id'), alert.get('type'))

                        try:
                            seen = is_seen(sig)
                            logger.debug("is_seen('%s') -> %s", sig, seen)
                        except Exception as e:
                            logger.exception("is_seen error: %s", e)
                            seen = False

                        if seen:
                            logger.info("skipping alert (deduped): %s", sig)
                            continue

                        try:
                            mark_seen(sig)
                            logger.debug("mark_seen succeeded for %s", sig)
                        except Exception as e:
                            logger.exception("mark_seen error: %s", e)

                        payload_preview = {
                            "alert_id": alert.get("alert_id"),
                            "type": alert.get("type"),
                            "severity": alert.get("severity"),
                            "description": alert.get("description"),
                        }
                        logger.info("sending alert: %s %s", alert.get("alert_id"), alert.get("type"))
                        logger.debug("send_alert -> payload preview: %s", payload_preview)

                        try:
                            send_alert(SERVER_URL, alert)
                            logger.info("send_alert success for %s", alert.get("alert_id") or sig)
                        except Exception as e:
                            logger.exception("send_alert raised: %s", e)
                            # try to continue
                    except Exception as e:
                        logger.exception("handling-one-alert error: %s", e)
            # avoid busy loop
            time.sleep(0.2)
        except Exception as e:
            logger.exception("detection loop error: %s", e)
            time.sleep(2)

# --------------------------------------------------------------------
# Command loop
# --------------------------------------------------------------------
def execute_command(cmd: dict) -> dict:
    action = cmd.get("action")
    args = cmd.get("args", {}) or {}
    playbook_dir = BASE_DIR / "playbooks"
    result = {"status": "error", "action": action, "output": None}

    try:
        if action == "isolate":
            pid = args.get("pid") or args.get("process_id")
            image = args.get("image") or args.get("exe") or args.get("process_image")
            script = playbook_dir / "isolate.ps1"
            cmdline = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
            if pid:
                cmdline += ["-pid", str(pid)]
            elif image:
                cmdline += ["-image", str(image)]
            proc = subprocess.run(cmdline, capture_output=True, text=True)
            result["status"] = "ok" if proc.returncode == 0 else "failed"
            result["output"] = proc.stdout + proc.stderr

        elif action == "block_ip":
            ip = args.get("ip")
            if not ip:
                result["status"] = "failed"; result["output"] = "missing ip argument"
            else:
                script = playbook_dir / "block_ip.ps1"
                cmdline = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), ip]
                proc = subprocess.run(cmdline, capture_output=True, text=True)
                result["status"] = "ok" if proc.returncode == 0 else "failed"
                result["output"] = proc.stdout + proc.stderr

        elif action == "collect_artifacts":
            outdir = args.get("outdir", "")
            script = playbook_dir / "collect_artifacts.ps1"
            cmdline = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
            if outdir:
                cmdline.append(outdir)
            proc = subprocess.run(cmdline, capture_output=True, text=True)
            result["status"] = "ok" if proc.returncode == 0 else "failed"
            result["output"] = proc.stdout + proc.stderr

        elif action == "revert_isolation":
            script = playbook_dir / "revert_isolation.ps1"
            cmdline = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
            proc = subprocess.run(cmdline, capture_output=True, text=True)
            result["status"] = "ok" if proc.returncode == 0 else "failed"
            result["output"] = proc.stdout + proc.stderr

        else:
            result["status"] = "unknown_action"; result["output"] = f"action {action} not supported"

    except FileNotFoundError as e:
        result["status"] = "failed"; result["output"] = f"playbook not found: {e}"
    except Exception as e:
        result["status"] = "failed"; result["output"] = str(e)

    logger.info("executed command %s -> status=%s", cmd.get("id"), result.get("status"))
    if result.get("output"):
        logger.debug("playbook output: %s", (result.get("output") or "")[:2000])
    return result

def command_loop():
    logger.info("starting command poll loop server=%s host=%s", SERVER_URL, HOSTNAME)
    while True:
        try:
            commands = poll_commands(SERVER_URL, HOSTNAME)
            if commands:
                for cmd in commands:
                    logger.info("received command: %s", cmd)
                    result = execute_command(cmd)
                    try:
                        post_report(SERVER_URL, HOSTNAME, cmd.get("id"), result)
                    except Exception as e:
                        logger.exception("failed to post report: %s", e)
            time.sleep(POLL_INTERVAL)
        except Exception as e:
            logger.exception("command loop error: %s", e)
            time.sleep(5)

# --------------------------------------------------------------------
# Main
# --------------------------------------------------------------------
if __name__ == "__main__":
    logger.info("starting agent. Server: %s Host: %s", SERVER_URL, HOSTNAME)
    t1 = threading.Thread(target=detection_loop, daemon=True, name="detection_loop")
    t2 = threading.Thread(target=command_loop, daemon=True, name="command_loop")
    t1.start(); t2.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("exiting")
        sys.exit(0)
