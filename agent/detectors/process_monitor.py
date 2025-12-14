# agent/detectors/process_monitor.py
from __future__ import annotations
import os
import re
import time
import logging
from typing import Any, Dict, List, Optional

from agent.utils.seen_cache import is_seen, mark_seen

log = logging.getLogger("agent.process_monitor")


def _extract_sysmon_field(xml: str, field_name: str) -> str:
    if not xml:
        return ""
    pattern = rf"<Data\s+Name=[\"']{re.escape(field_name)}[\"']>(.*?)</Data>"
    m = re.search(pattern, xml, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        return ""
    v = m.group(1)
    v = (
        v.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&apos;", "'")
    )
    return v.strip()


def _norm(p: str) -> str:
    try:
        return os.path.normcase(os.path.normpath(p))
    except Exception:
        return p or ""


def _base(p: str) -> str:
    try:
        return os.path.basename(p).lower()
    except Exception:
        return ""


class ProcessMonitorDetector:
    """
    Sysmon Event ID 1 (ProcessCreate)

    Alerts when a process executes from TEMP/AppData (common malware behavior),
    while suppressing known benign processes.
    """

    def __init__(
        self,
        allowlist_process_names: Optional[List[str]] = None,
        suspicious_parents: Optional[List[str]] = None,
        cooldown_seconds: int = 600,
        debug: bool = False,
    ) -> None:
        self.cooldown_seconds = int(cooldown_seconds)
        self.debug = bool(debug)

        self.allowlist_process_names = [x.lower() for x in (allowlist_process_names or [
            "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe",
            "explorer.exe",
            "teams.exe", "discord.exe", "slack.exe",
            "onedrive.exe",
        ])]

        # if parent is suspicious, score increases
        self.suspicious_parents = [x.lower() for x in (suspicious_parents or [
            "powershell.exe", "pwsh.exe",
            "cmd.exe",
            "wscript.exe", "cscript.exe",
            "mshta.exe",
        ])]

    def _dbg(self, msg: str) -> None:
        if self.debug:
            log.info("[PROC][DBG] %s", msg)

    def detect(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        try:
            if str(event.get("source", "")).lower() != "sysmon":
                return []
            if str(event.get("event_id", "")).strip() != "1":
                return []

            xml = event.get("xml", "") or ""
            image = _extract_sysmon_field(xml, "Image")
            parent = _extract_sysmon_field(xml, "ParentImage")
            cmdline = _extract_sysmon_field(xml, "CommandLine")

            image_n = _norm(image)
            parent_n = _norm(parent)
            img_bn = _base(image_n)
            par_bn = _base(parent_n)

            if not image_n:
                return []

            # allowlist common benign process names
            if img_bn in self.allowlist_process_names:
                return []

            # rule: execution from TEMP/AppData is suspicious
            is_temp_exec = (
                r"\appdata\local\temp" in image_n
                or r"\appdata\roaming" in image_n
                or r"\appdata\local" in image_n
            )
            if not is_temp_exec:
                return []

            # dedupe by (image path + parent name)
            sig = f"proctemp:{image_n}|{par_bn}"
            if is_seen(sig, ttl_seconds=self.cooldown_seconds):
                return []
            mark_seen(sig)

            score = 60
            severity = "medium"
            if par_bn in self.suspicious_parents:
                score = 75
                severity = "high"

            rid = event.get("record_id")
            rid_part = str(rid) if rid else str(int(time.time() * 1000))
            alert_id = f"proc_susp_temp_{rid_part}"

            self._dbg(f"ALERT image={image_n} parent={parent_n}")

            return [{
                "alert_id": alert_id,
                "type": "suspicious_process",
                "severity": severity,
                "score": score,
                "description": f"Process executed from user-writable location: {image} (parent={parent or 'unknown'})",
                "evidence": {
                    "image": image,
                    "parent": parent,
                    "cmdline": cmdline,
                    "record_id": rid,
                    "detected_at": event.get("timecreated") or "",
                },
                "source": "sysmon",
                "event_id": "1",
            }]

        except Exception as e:
            log.exception("ProcessMonitorDetector failed: %s", e)
            return []
