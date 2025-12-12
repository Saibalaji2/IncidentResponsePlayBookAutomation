# agent/utils/event_reader.py
"""
Defensive EventReader for Sysmon (fixed PowerShell command building).

This file is diagnostic and robust:
 - avoids calling XML parser on non-XML
 - handles PowerShell JSON / object output
 - prints helpful diagnostics on parse failures
 - IMPORTANT: corrected construction of the PowerShell command string
   so Python does not mistake PowerShell's { } for format placeholders.
"""

import json
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta, timezone
import xml.etree.ElementTree as ET
import traceback

_PS_CANDIDATES = ["powershell", "powershell.exe", "pwsh", "pwsh.exe"]


def _find_powershell_cmd():
    for cmd in _PS_CANDIDATES:
        try:
            p = subprocess.run([cmd, "-NoProfile", "-Command", "echo ok"],
                               capture_output=True, text=True, timeout=3)
            if p.returncode == 0 and "ok" in (p.stdout or "").lower():
                return cmd
        except Exception:
            continue
    return None


def _safe_xml_parse(xml_text: str) -> Optional[ET.Element]:
    if not xml_text or not isinstance(xml_text, str):
        return None
    s = xml_text.strip()
    if not s.startswith("<"):
        return None
    try:
        return ET.fromstring(s)
    except Exception:
        return None


def _parse_sysmon_xml(xml_text: str) -> Optional[Dict[str, Any]]:
    elem = _safe_xml_parse(xml_text)
    if elem is None:
        return None

    def _find(parent, tag):
        r = parent.find(tag)
        if r is not None:
            return r
        ns_tag = "{http://schemas.microsoft.com/win/2004/08/events/event}" + tag
        return parent.find(ns_tag)

    event_id = None
    timecreated = None
    data = {}
    system = _find(elem, "System")
    if system is not None:
        ev_el = _find(system, "EventID")
        if ev_el is not None and ev_el.text:
            try:
                event_id = int(ev_el.text)
            except Exception:
                event_id = None
        time_el = _find(system, "TimeCreated")
        if time_el is not None:
            st = time_el.attrib.get("SystemTime") or time_el.attrib.get("systemTime")
            if st:
                timecreated = st if st.endswith("Z") else st + "Z"
    eventdata = _find(elem, "EventData")
    if eventdata is not None:
        for d in eventdata.findall("Data"):
            name = d.attrib.get("Name") or d.attrib.get("name")
            val = d.text or ""
            if name:
                data[name] = val
        if not data:
            i = 0
            for d in eventdata.findall("Data"):
                data[f"data_{i}"] = d.text or ""
                i += 1

    return {
        "event_id": event_id,
        "timecreated": timecreated,
        "data": data,
        "xml": xml_text,
        "source": "sysmon",
    }


def _parse_iso_utc_to_naive(iso_str: str):
    if not iso_str:
        return None
    s = iso_str.strip()
    if s.endswith("Z"):
        s = s[:-1]
    if "." in s:
        base, frac = s.split(".", 1)
        frac_digits = "".join(ch for ch in frac if ch.isdigit())
        frac_digits = (frac_digits + "000000")[:6]
        s2 = f"{base}.{frac_digits}"
    else:
        s2 = s
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(s2)
        dt = dt.replace(tzinfo=timezone.utc).astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except Exception:
        try:
            from datetime import datetime, timezone
            dt = datetime.strptime(s2, "%Y-%m-%dT%H:%M:%S")
            dt = dt.replace(tzinfo=timezone.utc).astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            return None


class EventReader:
    def __init__(self, fallback_path: Optional[str] = None, poll_interval: int = 1):
        self.fallback_path = Path(fallback_path) if fallback_path else None
        self.poll_interval = float(poll_interval)
        self.last_time = (datetime.utcnow() - timedelta(seconds=5))
        self.powershell_cmd = _find_powershell_cmd()
        if not self.powershell_cmd and not self.fallback_path:
            print("[EventReader] WARNING: no PowerShell found and no fallback_path provided.")
        self._fallback_index = 0

    def _debug_print(self, title: str, obj: Any, exc: Optional[Exception] = None):
        print("\n[EventReader][DIAG]", title)
        print("  time:", datetime.utcnow().isoformat() + "Z")
        print("  type:", type(obj).__name__)
        try:
            s = obj if isinstance(obj, str) else json.dumps(obj)
        except Exception:
            try:
                s = repr(obj)
            except Exception:
                s = "<unprintable>"
        snippet = s[:1200] + ("..." if len(s) > 1200 else "")
        print("  snippet:", snippet)
        if exc is not None:
            print("  exception:", repr(exc))
            print("  traceback:\n", traceback.format_exc())

    def get_events(self, lookback_seconds: int = 300, max_events: int = 200) -> List[Dict[str, Any]]:
        """
        Robust reading: fetch the latest `max_events` from the Sysmon channel (no StartTime filter),
        then parse and filter by time in Python. This avoids PowerShell FilterHashtable start-time issues.
        """
        # fallback file path (developer mode)
        if self.fallback_path and self.fallback_path.exists():
            try:
                raw = self.fallback_path.read_text(encoding="utf-8")
                arr = json.loads(raw)
                out = []
                for item in arr:
                    if isinstance(item, str):
                        parsed = _parse_sysmon_xml(item)
                        if parsed:
                            out.append(parsed)
                    elif isinstance(item, dict):
                        ev = {
                            "event_id": item.get("EventID") or item.get("event_id") or None,
                            "timecreated": item.get("TimeCreated") or item.get("timecreated") or None,
                            "data": item.get("EventData") or item.get("data") or {},
                            "xml": None,
                            "source": "sysmon",
                        }
                        out.append(ev)
                return out
            except Exception as e:
                self._debug_print("fallback read error", (self.fallback_path, ), e)
                return []

        if not self.powershell_cmd:
            return []

        # --- simpler PowerShell command: fetch N recent events from the channel, no StartTime ---
        ps_command = (
            f"Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents {max_events} "
            f"| ForEach-Object {{ $_.ToXml() }} | ConvertTo-Json -Compress"
        )

        try:
            p = subprocess.run([self.powershell_cmd, "-NoProfile", "-Command", ps_command],
                               capture_output=True, text=True, timeout=20)
        except Exception as e:
            self._debug_print("powershell exec exception", ps_command, e)
            return []

        if p.returncode != 0:
            # Helpful diagnostics when PowerShell returns error
            self._debug_print("powershell returned non-zero", {"stderr": (p.stderr or "")[:4000]}, None)
            return []

        stdout = (p.stdout or "").strip()
        if not stdout:
            return []

        try:
            parsed = json.loads(stdout)
        except Exception as e:
            self._debug_print("json.loads(stdout) failed", stdout, e)
            return []

        items = parsed if isinstance(parsed, list) else [parsed]
        events = []
        for idx, item in enumerate(items):
            try:
                # same parsing logic as before: detect XML blobs or JSON objects
                if isinstance(item, dict):
                    found_xml = None

                    def recurse_find(o):
                        nonlocal found_xml
                        if found_xml:
                            return
                        if isinstance(o, str):
                            s = o.strip()
                            if s.startswith("<"):
                                found_xml = s
                                return
                            if s.startswith("{") or s.startswith("["):
                                try:
                                    j = json.loads(s)
                                    recurse_find(j)
                                    return
                                except Exception:
                                    pass
                        elif isinstance(o, dict):
                            for v in o.values():
                                if found_xml:
                                    return
                                recurse_find(v)
                        elif isinstance(o, list):
                            for v in o:
                                if found_xml:
                                    return
                                recurse_find(v)

                    recurse_find(item)
                    if found_xml:
                        parsed_ev = _parse_sysmon_xml(found_xml)
                        if parsed_ev:
                            events.append(parsed_ev)
                            continue
                    ev = {
                        "event_id": item.get("EventID") or item.get("event_id") or None,
                        "timecreated": item.get("TimeCreated") or item.get("timecreated") or None,
                        "data": item.get("EventData") or item.get("data") or {},
                        "xml": None,
                        "source": "sysmon",
                    }
                    events.append(ev)
                    continue

                if isinstance(item, str):
                    s = item.strip()
                    if s.startswith("<"):
                        parsed_ev = _parse_sysmon_xml(s)
                        if parsed_ev:
                            events.append(parsed_ev)
                            continue
                        else:
                            self._debug_print(f"xml-like string failed to parse (index {idx})", s, None)
                            continue
                    if s.startswith("{") or s.startswith("["):
                        try:
                            nested = json.loads(s)
                        except Exception as e:
                            self._debug_print(f"json-in-string decode failed (index {idx})", s, e)
                            continue
                        if isinstance(nested, list):
                            for ni in nested:
                                items.insert(idx + 1, ni)
                            continue
                        else:
                            items.insert(idx + 1, nested)
                            continue
                    self._debug_print(f"skipping non-xml string (index {idx})", s, None)
                    continue

                self._debug_print(f"skipping unsupported type (index {idx})", item, None)
                continue

            except Exception as e:
                self._debug_print(f"exception while processing item index {idx}", item, e)
                continue

        # --- filter by time (lookback_seconds) ---
        cutoff = datetime.utcnow() - timedelta(seconds=lookback_seconds)
        filtered = []
        for ev in events:
            tstr = ev.get("timecreated")
            tdt = _parse_iso_utc_to_naive(tstr) or None
            if tdt and tdt >= cutoff:
                filtered.append(ev)
        return filtered


    def read_new_events(self) -> List[Dict[str, Any]]:
        try:
            evs = self.get_events()
            new_events = []
            max_time = None
            for ev in evs:
                tstr = ev.get("timecreated")
                tdt = _parse_iso_utc_to_naive(tstr) or datetime.utcnow()
                if max_time is None or tdt > max_time:
                    max_time = tdt
                if tdt > self.last_time:
                    new_events.append(ev)
            if max_time is not None:
                self.last_time = max_time + timedelta(microseconds=1)
            return new_events
        except Exception as e:
            self._debug_print("read_new_events top-level exception", None, e)
            return []
