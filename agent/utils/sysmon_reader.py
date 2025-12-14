# agent/utils/sysmon_reader.py
"""
SysmonReader (Windows) - consistent reader API for agent.py

Agent expects:
- reader.read_events()  -> List[dict]
- or reader.read()      -> List[dict]  (compat)

This implementation:
- uses PowerShell Get-WinEvent
- grabs last N events, filters out already-seen RecordId
- returns normalized dict objects suitable for detectors
"""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any, Dict, List, Optional


log = logging.getLogger("agent.sysmon_reader")


class SysmonReader:
    def __init__(
        self,
        log_name: str = "Microsoft-Windows-Sysmon/Operational",
        event_ids: Optional[List[int]] = None,
        max_events: int = 50,
        poll_interval: float = 5.0,
    ) -> None:
        self.log_name = log_name
        self.event_ids = event_ids or [1, 3, 11]  # process create, network connect, file create
        self.max_events = int(max_events)
        self.poll_interval = float(poll_interval)

        # We track newest RecordId we've processed
        self._last_record_id: int = 0

    def read_events(self, max_events: Optional[int] = None) -> List[Dict[str, Any]]:
        """
        Return newly seen Sysmon events since last call.
        """
        n = int(max_events or self.max_events)
        if n <= 0:
            n = 50

        ps = self._build_powershell(n)

        try:
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                text=True,
                stderr=subprocess.STDOUT,
            ).strip()
        except FileNotFoundError:
            log.error("PowerShell not found. SysmonReader only works on Windows with PowerShell.")
            return []
        except subprocess.CalledProcessError as e:
            log.error("PowerShell Get-WinEvent failed:\n%s", getattr(e, "output", str(e)))
            return []

        if not out:
            return []

        try:
            data = json.loads(out)
        except Exception:
            log.error("Failed to parse PowerShell JSON output. Raw:\n%s", out[:2000])
            return []

        # PowerShell may return a dict if single item
        if isinstance(data, dict):
            events = [data]
        elif isinstance(data, list):
            events = data
        else:
            return []

        # Normalize + filter new record ids
        new_events: List[Dict[str, Any]] = []
        max_seen = self._last_record_id

        # Get-WinEvent returns newest first; we reverse for chronological processing
        for ev in reversed(events):
            rid = int(ev.get("record_id") or 0)
            if rid <= self._last_record_id:
                continue

            if rid > max_seen:
                max_seen = rid

            new_events.append(
                {
                    "source": "sysmon",
                    "event_id": str(ev.get("event_id") or ""),
                    "timecreated": str(ev.get("timecreated") or ""),
                    "record_id": rid,
                    "xml": ev.get("xml") or "",
                    "data": ev.get("data") or {},
                }
            )

        self._last_record_id = max_seen
        return new_events

    # Compatibility for older agent code paths
    def read(self) -> List[Dict[str, Any]]:
        return self.read_events()

    def _build_powershell(self, max_events: int) -> str:
        """
        Returns a PowerShell command that outputs JSON list of events.

        We intentionally fetch last N events (newest) and filter in Python using RecordId.
        """
        ids = ",".join(str(int(x)) for x in self.event_ids)

        # Important: no Python .format() used here; we keep it as a raw string.
        ps = f"""
$ErrorActionPreference = 'Stop';
$log = '{self.log_name}';
$ids = @({ids});
$max = {int(max_events)};

$events = Get-WinEvent -LogName $log -MaxEvents $max |
    Where-Object {{ $ids -contains $_.Id }} |
    Select-Object @{{
        Name='record_id'; Expression={{ $_.RecordId }}
    }}, @{{
        Name='event_id'; Expression={{ $_.Id }}
    }}, @{{
        Name='timecreated'; Expression={{ ($_.TimeCreated).ToString('o') }}
    }}, @{{
        Name='xml'; Expression={{ $_.ToXml() }}
    }};

# Output JSON (array)
$events | ConvertTo-Json -Depth 4
""".strip()

        return ps
