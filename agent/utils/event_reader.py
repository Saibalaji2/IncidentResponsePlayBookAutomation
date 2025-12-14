from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


def _run_powershell_json(cmd: str, timeout: int = 20) -> Any:
    """
    Runs PowerShell and returns parsed JSON output.
    """
    ps = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        cmd,
    ]
    p = subprocess.run(ps, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout or "").strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        # Sometimes PS prints extra lines; try to salvage the last JSON object/array
        j = out.rfind("{")
        a = out.rfind("[")
        idx = max(j, a)
        if idx >= 0:
            try:
                return json.loads(out[idx:])
            except Exception:
                return None
        return None


def _ensure_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _safe_str(v: Any) -> str:
    if v is None:
        return ""
    return str(v)


@dataclass
class EventReader:
    """
    Sysmon Event Reader.

    - Reads from Windows Event Log: Microsoft-Windows-Sysmon/Operational
    - Uses RecordId to avoid duplicates
    - Returns list of event dicts:
        {
          "event_id": "1",
          "timecreated": "2025-12-13T17:27:22Z",
          "source": "sysmon",
          "xml": "<Event ...>...</Event>",
          "data": { "Image": "...", "CommandLine": "...", ... },
          "record_id": 12345
        }
    """
    fallback_path: Optional[str] = None
    poll_interval: float = 1.0
    log_name: str = "Microsoft-Windows-Sysmon/Operational"
    max_events: int = 64

    def __post_init__(self) -> None:
        self._last_record_id: int = 0
        self._fallback_fp: Optional[Any] = None
        if self.fallback_path:
            p = Path(self.fallback_path)
            if p.exists():
                # fallback file is JSONL or one-json-per-line events
                self._fallback_fp = p.open("r", encoding="utf-8", errors="ignore")

    def _read_from_fallback(self) -> List[Dict[str, Any]]:
        if not self._fallback_fp:
            return []
        out: List[Dict[str, Any]] = []
        # read a small chunk per call
        for _ in range(self.max_events):
            line = self._fallback_fp.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                if isinstance(ev, dict):
                    ev.setdefault("source", "sysmon")
                    out.append(ev)
            except Exception:
                continue
        return out

    def _read_from_sysmon(self) -> List[Dict[str, Any]]:
        # We fetch recent N events and filter by RecordId > last_record_id.
        # Also we only care about some Sysmon IDs (you can expand later).
        ps_cmd = rf"""
$ErrorActionPreference='SilentlyContinue';
$log = '{self.log_name}';
$max = {int(self.max_events)};
$events = Get-WinEvent -LogName $log -MaxEvents $max |
  Select-Object RecordId, Id, TimeCreated, ProviderName,
    @{{Name='Xml';Expression={{ $_.ToXml() }}}};
$events | ConvertTo-Json -Depth 5
""".strip()

        data = _run_powershell_json(ps_cmd, timeout=25)
        items = _ensure_list(data)

        out: List[Dict[str, Any]] = []
        # Sort ascending by RecordId so we advance properly
        def _rid(x: Any) -> int:
            try:
                return int(x.get("RecordId", 0))
            except Exception:
                return 0

        items.sort(key=_rid)

        for it in items:
            if not isinstance(it, dict):
                continue

            try:
                record_id = int(it.get("RecordId", 0))
            except Exception:
                record_id = 0

            if record_id <= self._last_record_id:
                continue

            event_id = _safe_str(it.get("Id"))
            timecreated = _safe_str(it.get("TimeCreated"))
            xml = _safe_str(it.get("Xml"))

            ev = {
                "event_id": event_id,
                "timecreated": timecreated,
                "source": "sysmon",
                "xml": xml,
                "data": self._extract_eventdata(xml),
                "record_id": record_id,
            }
            out.append(ev)

            if record_id > self._last_record_id:
                self._last_record_id = record_id

        return out

    def _extract_eventdata(self, xml_text: str) -> Dict[str, str]:
        """
        Lightweight XML parsing without external libs.
        We parse <EventData><Data Name="X">VALUE</Data>...</EventData>
        """
        if not xml_text:
            return {}

        # Fast string-based parse (good enough for Sysmon event XML)
        # If XML parsing fails, detectors can still use `xml`.
        data: Dict[str, str] = {}

        try:
            # crude but effective: split by '<Data Name='
            parts = xml_text.split("<Data Name=")
            for p in parts[1:]:
                # p begins with "'FieldName'>value</Data>"
                q1 = p.find("'")
                q2 = p.find("'", q1 + 1)
                if q1 < 0 or q2 < 0:
                    continue
                name = p[q1 + 1 : q2]
                # after that, find > ... </Data>
                gt = p.find(">", q2)
                end = p.find("</Data>", gt + 1)
                if gt < 0 or end < 0:
                    continue
                value = p[gt + 1 : end].strip()
                if name:
                    data[name] = value
        except Exception:
            return {}

        return data

    def read_new_events(self) -> List[Dict[str, Any]]:
        """
        Main API used by agent.py
        """
        # fallback mode first if configured
        if self._fallback_fp:
            out = self._read_from_fallback()
            time.sleep(self.poll_interval)
            return out

        out = self._read_from_sysmon()
        # do NOT sleep here if you already sleep in agent loop,
        # but keeping it tiny helps if someone calls reader in tight loop
        return out
